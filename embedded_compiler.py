"""Compile a source project with the Bun runtime inside a trusted executable.

The executable supplies both the compiler and the runtime for the result. A
separate copy runs a replacement entrypoint that calls Bun.build(). Its compiler
uses the unchanged executable copy as compile.executablePath. Compilation creates
fresh bytecode and module metadata; it does not reuse the input's JavaScript
caches. Reading or repacking an executable never invokes this module implicitly.
"""
from collections import namedtuple
import json
import math
import os
from pathlib import Path
import signal
import struct
import subprocess
import sys
import tempfile

import bun_handler as h

CompileResult = namedtuple('CompileResult', 'executable runtime_version runtime_revision diagnostics')


class EmbeddedCompileError(RuntimeError):
    """The embedded compiler could not produce a validated executable."""


_BOOTSTRAP = r'''
const fs = await import("node:fs/promises");
const config = JSON.parse(await fs.readFile(process.env.BUN_HANDLER_BUILD_CONFIG, "utf8"));
const report = {runtimeVersion:Bun.version, runtimeRevision:Bun.revision};
function diagnostic(message) {
  const p=message.position;
  return (p ? `${p.file}:${p.line}:${p.column}: ` : "") + String(message.message || message);
}
try {
  process.chdir(config.workingDirectory);
  if (config.moduleFiles) {
    const jsLoaders=config.loaders.javascript;
    const sources=config.moduleFiles.filter(m=>Object.hasOwn(jsLoaders,m.loader));
    const sourceFiles=new Map(sources.map(m=>[m.path,m]));
    const names=new Set(config.moduleFiles.map(m=>m.name));
    const loaders=new Map(config.moduleFiles.map(m=>[m.path,m.loader]));
    const {isBuiltin}=await import("node:module");
    const {posix}=await import("node:path");
    const originalDependencies=new Map();
    for (const module of sources.filter(m=>m.originalSource)) {
      const dependencies=new Set();
      const originalText=await Bun.file(module.originalSource).text();
      const inspected=await Bun.build({entrypoints:[module.originalSource], target:"bun", format:"esm",
        write:false, throw:false, minify:false, plugins:[{name:"original-imports",setup(build) {
          build.onResolve({filter:/.*/}, args=>{
            if (args.importer) { dependencies.add(args.path); return {path:args.path,external:true}; }
          });
          build.onLoad({filter:/.*/}, args=>{
            if (args.path===module.originalSource) return {contents:originalText,loader:jsLoaders[module.loader]};
          });
        }}]});
      if (!inspected.success) throw new Error("cannot inspect original imports of "+module.name+": "+inspected.logs.map(diagnostic).join("\n"));
      originalDependencies.set(module.path,dependencies);
    }
    config.options.plugins=[{name:"bun-handler-embedded-files",setup(build) {
      build.onResolve({filter:/.*/}, args=>{
        const module=sourceFiles.get(args.importer);
        if (!module) return;
        // Unchanged dependencies retain their original runtime resolution. New
        // imports in an edit must name graph entries, builtins or absolute files.
        const previous=originalDependencies.get(module.path);
        if (previous && !previous.has(args.path) && !isBuiltin(args.path)) {
          const diskFile=posix.isAbsolute(args.path) && !args.path.startsWith("/$bunfs/");
          if (!diskFile) {
            let resolved;
            try { resolved=Bun.resolveSync(args.path,posix.dirname(module.name)); } catch {}
            if (!names.has(resolved)) throw new Error("cannot add unresolved graph dependency "+JSON.stringify(args.path)+" in "+module.name);
          }
        }
        // Every original module remains a separate entrypoint. Only imports
        // from the generated resource entrypoint are bundled into this build.
        return {path:args.path,external:true};
      });
      build.onLoad({filter:/.*/}, async args=>{
        const loader=loaders.get(args.path);
        if (loader===config.loaders.file) return {loader:"file",contents:new Uint8Array(await Bun.file(args.path).arrayBuffer())};
        if (loader===config.loaders.text) return {loader:"text",contents:await Bun.file(args.path).text()};
        if (Object.hasOwn(jsLoaders,loader)) return {loader:jsLoaders[loader],contents:await Bun.file(args.path).text()};
      });
    }}];
  }
  const result = await Bun.build(config.options);
  report.success = result.success;
  report.diagnostics = result.logs.map(diagnostic);
} catch (error) {
  report.success = false;
  report.diagnostics = [String(error), ...Array.from(error.errors || [], diagnostic)];
}
await fs.writeFile(process.env.BUN_HANDLER_BUILD_REPORT, JSON.stringify(report));
if (!report.success) process.exitCode = 1;
'''


def _compile_argv(image):
    return bytes(image.blob[image.compile_argv_off:image.compile_argv_off + image.compile_argv_len])


def _runtime_options(image):
    """Represent the input's runtime options through Bun.build's compile API."""
    options = {
        'autoloadDotenv': not bool(image.flags & h.BUN_FLAG_DISABLE_DEFAULT_ENV_FILES),
        'autoloadBunfig': not bool(image.flags & h.BUN_FLAG_DISABLE_AUTOLOAD_BUNFIG),
        'autoloadTsconfig': not bool(image.flags & h.BUN_FLAG_DISABLE_AUTOLOAD_TSCONFIG),
        'autoloadPackageJson': not bool(image.flags & h.BUN_FLAG_DISABLE_AUTOLOAD_PACKAGE_JSON),
    }
    if image.compile_argv_len:
        try:
            # Bun stores this as one argument string. Passing that string as one
            # execArgv item avoids guessing its quoting rules; validate the emitted
            # bytes below before returning an executable.
            options['execArgv'] = [_compile_argv(image).decode('utf-8')]
        except UnicodeDecodeError as error:
            raise EmbeddedCompileError('embedded runtime arguments are not UTF-8') from error
    if image.runtime_options is not None:
        flags, value = image.runtime_options
        jit = struct.unpack('<f', struct.pack('<I', value))[0]
        # Bun's compile API writes this record only for HAS_JIT_POLICY
        # with a finite scale above its default 1. Other representations cannot
        # round-trip byte-for-byte through that API.
        if flags != h.BUN_RUNTIME_HAS_JIT_POLICY or not math.isfinite(jit) or jit <= 1:
            raise EmbeddedCompileError('the build API cannot preserve these runtime-option bytes')
        options['jitPolicy'] = jit
    return options


def _build_options(options, image, runtime_path, output_path):
    if not isinstance(options, dict):
        raise EmbeddedCompileError('build options must be a JSON object')
    try:
        result = json.loads(json.dumps(options, allow_nan=False))
    except (TypeError, ValueError) as error:
        raise EmbeddedCompileError('build options must contain JSON values') from error
    entrypoints = result.get('entrypoints')
    if not isinstance(entrypoints, list) or not entrypoints or any(
            not isinstance(p, str) or not p for p in entrypoints):
        raise EmbeddedCompileError('entrypoints must be a nonempty list of file paths')
    for key in ('compile', 'outdir', 'outfile'):
        if key in result:
            raise EmbeddedCompileError(f'{key} is set by the embedded compiler, not the build options')
    if result.get('target', 'bun') != 'bun':
        raise EmbeddedCompileError('compiling an executable requires target bun')
    if result.get('bytecode', True) is not True:
        raise EmbeddedCompileError('compiling with this command requires bytecode true')
    if result.get('format', 'esm') not in ('esm', 'cjs'):
        raise EmbeddedCompileError('format must be esm or cjs')
    result.update(target='bun', bytecode=True, throw=False)
    result.setdefault('format', 'esm')
    result['compile'] = dict(_runtime_options(image), executablePath=str(runtime_path),
                             outfile=str(output_path))
    return result


_TEMPLATE_HELP = ('Use an original, unmodified executable as the runtime. For graph edits, '
                  'extract the edited source and run recompile on the original with --source edited.js.')


def _template_error(reason, details):
    return EmbeddedCompileError('unsupported compiler template: ' + reason + '. ' +
                                _TEMPLATE_HELP + '\nLayout: ' + details)


def _validate_template_layout(image):
    """Check the replaceable-payload layout used by Bun's Linux x64 writer.

    Public source: oven-sh/bun commit 38acc2018d047cc7bcd0b5cfd2869bee169d7f5f,
    src/exe_format/elf.rs:214-514, :563-567 and :575-579. The exact private
    revisions inside Claude are unavailable. Native tests establish the page
    alignment refusals. Table placement and header-width checks follow the
    public source and unexecuted synthetic tests. This does not change the
    normal source repacker's broader accepted ELF layouts.
    """
    section, elf = image.bun_section, image.elf
    # The public writer steps through native ELF64 structs, not e_*entsize.
    if elf.e_phentsize != 56 or elf.e_shentsize != 64:
        raise _template_error('the executable uses header sizes this Bun writer does not support',
                              f'program headers are {elf.e_phentsize} bytes, expected 56; '
                              f'section headers are {elf.e_shentsize} bytes, expected 64')
    try:
        segment = h._validate_elf_patch_layout(elf, section, for_resize=True)
    except h.BunFormatError as error:
        raise _template_error('the embedded payload cannot be replaced in this ELF layout', str(error)) from error
    page_size = 4096  # Bun uses 4 KiB for the x64 ELF architecture accepted here.
    linked_end = max((s['vaddr'] + s['size'] for s in elf.sections
                      if s['index'] != section['index'] and s['flags'] & h.ELF_SHF_ALLOC
                      and not (s['type'] == h.ELF_SHT_NOBITS and s['flags'] & h.ELF_SHF_TLS)), default=0)
    rounded_size = (section['size'] + page_size - 1) // page_size * page_size
    segment_end = segment['vaddr'] + segment['memsz']
    highest_end = max(s['vaddr'] + s['memsz'] for s in elf.segments if s['type'] == h.ELF_PT_LOAD)
    file_end = segment['foff'] + segment['filesz']
    checks = (
        # Elf64 already checks the table's end against the file size.
        # Bun moves this entire table with the tail after the writable LOAD.
        (elf.e_shoff >= file_end,
         'the section-header table starts before the file tail that Bun needs to move',
         f'section table offset=0x{elf.e_shoff:x}; containing LOAD file end=0x{file_end:x}'),
        (image.section_header_size == 8 and
         struct.unpack_from('<Q', image.data, section['foff'])[0] == section['size'] - 8,
         'the embedded payload does not have the length header this Bun writer expects',
         'expected an eight-byte length followed by exactly that many bytes'),
        (section['vaddr'] % page_size == 0,
         'the embedded payload does not start at a memory-page boundary',
         f'.bun virtual start=0x{section["vaddr"]:x}; page size={page_size}'),
        (0 <= section['vaddr'] - linked_end < page_size,
         'the embedded payload is not placed immediately after the linked sections',
         f'.bun virtual start=0x{section["vaddr"]:x}; linked-section end=0x{linked_end:x}'),
        (segment_end == highest_end,
         'another loadable segment extends beyond the embedded payload segment',
         f'containing LOAD end=0x{segment_end:x}; highest LOAD end=0x{highest_end:x}'),
        (section['vaddr'] + rounded_size == segment_end,
         "the payload's final page does not end where its memory segment ends",
         f'payload page end=0x{section["vaddr"] + rounded_size:x}; containing LOAD end=0x{segment_end:x}'),
    )
    for valid, reason, details in checks:
        if not valid:
            raise _template_error(reason, details)


def _environment(work):
    """Give the compiler temporary state rather than the caller's Claude settings."""
    directories = {}
    for name in ('home', 'config', 'cache', 'data', 'state', 'runtime', 'tmp', 'bin'):
        p = work / name
        p.mkdir(mode=0o700)
        directories[name] = str(p)
    for command in ('ssh', 'gh'):
        stub = work / 'bin' / command
        stub.write_text('#!/bin/sh\nprintf "%s\n" "$0 $*" >> "$BUN_HANDLER_STUB_LOG"\nexit 1\n')
        stub.chmod(0o700)
    env = {
        'HOME': directories['home'], 'CLAUDE_CONFIG_DIR': directories['config'],
        'XDG_CONFIG_HOME': directories['config'], 'XDG_CACHE_HOME': directories['cache'],
        'XDG_DATA_HOME': directories['data'], 'XDG_STATE_HOME': directories['state'],
        'XDG_RUNTIME_DIR': directories['runtime'], 'TMPDIR': directories['tmp'],
        'PATH': directories['bin'] + os.pathsep + os.defpath,
        'LANG': 'C.UTF-8', 'TERM': 'dumb', 'DBUS_SESSION_BUS_ADDRESS': 'disabled:',
        'BUN_HANDLER_STUB_LOG': str(work / 'stub-calls.log'),
        'CLAUDE_CODE_DISABLE_OFFICIAL_MARKETPLACE_AUTOINSTALL': '1',
        'CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC': '1', 'DISABLE_TELEMETRY': '1',
        'DISABLE_AUTOUPDATER': '1', 'GIT_SSH_COMMAND': 'false', 'GIT_ALLOW_PROTOCOL': 'file',
        'ANTHROPIC_BASE_URL': 'http://127.0.0.1:9',
        'NO_PROXY': 'localhost,127.0.0.1,::1', 'no_proxy': 'localhost,127.0.0.1,::1',
    }
    for key in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        env[key] = 'http://127.0.0.1:9'
    return env


def _run_bootstrap(bootstrap, env, stdout_path, stderr_path, timeout):
    with stdout_path.open('wb') as stdout, stderr_path.open('wb') as stderr:
        process = subprocess.Popen([str(bootstrap)], env=env, cwd='/', stdin=subprocess.DEVNULL,
                                   stdout=stdout, stderr=stderr, start_new_session=True)
        try:
            try:
                return process.wait(timeout=timeout)
            except subprocess.TimeoutExpired as error:
                raise EmbeddedCompileError(f'embedded compiler exceeded {timeout:g} seconds') from error
        finally:
            # A compiler or macro can leave descendants after its own exit.
            # The group was created by this Popen; stop it on every return path.
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait()


def compile_with_embedded_runtime(runtime_data, options, *, working_directory=None, timeout=300):
    """Return a CompileResult built with the native runtime in runtime_data.

    This function executes a modified copy of a trusted Linux x64 executable.
    options is a JSON-compatible Bun.build configuration; entrypoints and other
    relative paths are resolved from working_directory, or the caller's cwd.
    The function sets target, bytecode, output paths and runtime options itself.
    It preserves the native runtime and the input's represented runtime options.
    It does not rebuild the input application unless options names that source
    project, and it does not execute the resulting application. Unsupported
    binaries, compiler failures and invalid output raise EmbeddedCompileError.
    Every output JavaScript module must have bytecode. Bun applies its project
    build defaults, including NODE_ENV substitution unless the caller's define
    options preserve that read; free __dirname/__filename can embed project paths.
    Invalid Python argument types/values and filesystem errors use their standard
    TypeError, ValueError and OSError exceptions.
    """
    try:
        return _compile_runtime(runtime_data, options, working_directory, timeout)
    except (h.BunFormatError, NotImplementedError) as error:
        raise EmbeddedCompileError(str(error)) from error


def _compile_runtime(runtime_data, options, working_directory, timeout,
                     module_files=None, entry_name='claude'):
    """Shared implementation for project compilation and graph recompilation.

    module_files maps original embedded names to materialized paths and loaders;
    originalSource, when present, names the unedited source for dependency checks.
    These records enable the graph rebuilder's resolver. entry_name is the virtual entry's
    basename. Project builds use 'claude' because the reader recognizes Claude
    entry names; graph builds supply the original basename to preserve it.
    """
    if sys.platform != 'linux' or os.uname().machine.lower() not in ('x86_64', 'amd64'):
        raise EmbeddedCompileError('embedded compilation currently runs on Linux x64')
    if not isinstance(timeout, (int, float)) or isinstance(timeout, bool):
        raise EmbeddedCompileError('timeout must be a finite positive number of seconds')
    try:
        timeout = float(timeout)
    except OverflowError as error:
        raise EmbeddedCompileError('timeout must be a finite positive number of seconds') from error
    if not math.isfinite(timeout) or timeout <= 0:
        raise EmbeddedCompileError('timeout must be a finite positive number of seconds')
    try:
        data = h._immutable_bytes(runtime_data, 'runtime executable')
        image = h.BunImage(data)
        if image.elf is None:
            raise EmbeddedCompileError('embedded compilation requires a Linux ELF runtime')
        entrypoint = image.entrypoint_module()
        image.source_modules()
        _validate_template_layout(image)
    except (h.BunFormatError, NotImplementedError) as error:
        raise EmbeddedCompileError(str(error)) from error
    directory = Path(working_directory or os.getcwd()).resolve()
    if not directory.is_dir():
        raise EmbeddedCompileError(f'working directory does not exist: {directory}')
    with tempfile.TemporaryDirectory(prefix='bun-handler-compiler-') as temporary:
        work = Path(temporary).resolve()
        runtime = work / 'template'
        bootstrap = work / 'compiler'
        output_dir = work / 'output'
        output_dir.mkdir()
        executable = output_dir / entry_name
        build_options = _build_options(options, image, runtime, executable)
        # Use the unchanged input as the output template. Replacing the
        # bootstrap entry can change its ELF layout, which Bun's writer rejects.
        h._write_new_executable(runtime, data)
        source = _BOOTSTRAP
        if entrypoint['module_format'] == 2:
            source = ('// @bun @bun-cjs\n'
                      '(function(exports,require,module,__filename,__dirname){'
                      '(async()=>{' + source + '})().catch(e=>{console.error(e);process.exitCode=1});'
                      '})')
        replacement = h.repack_module_sources(
            data, [(entrypoint['index'], entrypoint['name_bytes'], source.encode())],
            expected_sha256=None)
        h._write_new_executable(bootstrap, replacement)
        del replacement
        config_path, report_path = work / 'build.json', work / 'report.json'
        config_path.write_text(json.dumps({'workingDirectory': str(directory), 'options': build_options,
                                           'moduleFiles': module_files,
                                           'loaders': {'javascript': h.BUN_JS_LOADERS,
                                                       'file': h.BUN_LOADER_FILE, 'text': h.BUN_LOADER_TEXT}}))
        env = _environment(work)
        env.update(BUN_HANDLER_BUILD_CONFIG=str(config_path), BUN_HANDLER_BUILD_REPORT=str(report_path))
        stdout_path, stderr_path = work / 'stdout', work / 'stderr'
        code = _run_bootstrap(bootstrap, env, stdout_path, stderr_path, timeout)
        stderr = stderr_path.read_text(errors='replace')
        try:
            report = json.loads(report_path.read_text())
        except (OSError, ValueError) as error:
            raise EmbeddedCompileError(f'compiler exit {code} without a readable report: {stderr}') from error
        if not isinstance(report, dict):
            raise EmbeddedCompileError('compiler report must be an object')
        diagnostics = report.get('diagnostics')
        if not isinstance(diagnostics, list) or any(not isinstance(d, str) for d in diagnostics):
            raise EmbeddedCompileError('compiler diagnostics must be a list of strings')
        if code != 0 or report.get('success') is not True:
            message = f'compiler exit {code}: ' + '\n'.join(diagnostics) + '\n' + stderr
            if 'BunSectionAlreadyWritten' in message:
                message = ('The embedded ELF writer rejected the template layout. ' + _TEMPLATE_HELP +
                           '\nCompiler report: ' + message)
            raise EmbeddedCompileError(message)
        if not executable.is_file():
            raise EmbeddedCompileError('compiler reported success without an executable')
        built = executable.read_bytes()
        try:
            result = h.BunImage(built)
            h._verify_reference_container(result, image)
            modules = result.source_modules()
            missing_bytecode = [m['name_str'] for m in modules if not m['bytecode'][1]]
            if missing_bytecode:
                messages = ''.join('\nbuild diagnostic: ' + diagnostic for diagnostic in diagnostics)
                raise EmbeddedCompileError('compiler did not generate bytecode for: ' +
                                           ', '.join(missing_bytecode) + messages)
            if (result.flags & h.BUN_AUTOLOAD_FLAGS) != (image.flags & h.BUN_AUTOLOAD_FLAGS):
                raise EmbeddedCompileError('compiler changed runtime autoload settings')
            if result.runtime_options_bytes != image.runtime_options_bytes:
                raise EmbeddedCompileError('compiler changed runtime-option bytes')
            if _compile_argv(result) != _compile_argv(image):
                raise EmbeddedCompileError('compiler changed embedded runtime arguments')
        except (h.BunFormatError, NotImplementedError) as error:
            raise EmbeddedCompileError(f'invalid compiler output: {error}') from error
        version, revision = report.get('runtimeVersion'), report.get('runtimeRevision')
        if not isinstance(version, str) or not version or not isinstance(revision, str) or not revision:
            raise EmbeddedCompileError('compiler report omitted its runtime version or revision')
        return CompileResult(built, version, revision, tuple(diagnostics))
