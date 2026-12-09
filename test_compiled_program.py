"""Read-only compiled-program graphs; synthetic engine images are never executed."""
import contextlib
import io
import struct
import tempfile
import unittest
from pathlib import Path

import bun_handler as h
from test_bun_handler import _module, _build_bun_blob, build_bun_elf
from test_bun_windows import build_bun_pe
from test_graph_flags_278 import add_records as add_prelinked_records
from test_linked_bytecode import linked_fixture
from test_tweakcc_recovery import rebuild_fixture


IMAGE = b'BUNAOT01' + b'opaque-engine-data'.ljust(119, b'!') + b'\0'


def compiled_fixture(*, width=52, wrapper=8, pe=False, populated=False,
                     program_flags=0, suffix=b'', packages=None, aliases=None,
                     earlier_records=False, linked=False):
    modules = [
        _module('/$bunfs/root/cli', b'console.log("stored");' if populated else b'',
                module_format=1),
        _module('/$bunfs/root/worker.js', b'', module_format=1),
        _module('/$bunfs/root/addon.node', b'asset-bytes', loader=10, side=1),
    ]
    kwargs = dict(compile_argv=b'--smol', flags=0x16f,
                  builtin_bytecode=[(1, b'cache')], startup_module_count=1)
    if pe:
        for module in modules:
            module['name'] = module['name'].replace(b'/$bunfs/root/', b'B:/~BUN/root/')
        base = build_bun_pe(cert=False, section_header_size=wrapper)
        i = h.BunImage(base)
        blob = _build_bun_blob(modules, width, i._runtime_blob_vaddr(),
                               trailing_pad=False, entry_point_id=0, **kwargs)
        data = h._repack_blob(base, blob, wrapper)
    else:
        data = build_bun_elf(modules, module_struct_size=width,
                             section_header_size=wrapper, **kwargs)
    if earlier_records:
        data, _ = add_prelinked_records(data)
    if linked:
        data = linked_fixture(pe=pe, width=width, wrapper=wrapper)
    i = h.BunImage(data)
    payload = bytearray(i.blob[:i.modules_off])
    payload.extend(b'\0' * (-(i.section_header_size + len(payload)) % 8))
    image = len(payload)
    payload.extend(IMAGE)
    paths = []
    for index in range(2):
        pointers = []
        for path in (f'src/entry{index}.js'.encode(), f'/$bunfs/root/entry{index}.js'.encode()):
            pointers.append((len(payload), len(path)))
            payload.extend(path + b'\0')
        paths.append(pointers)
    new_table = len(payload)
    payload.extend(i.blob[i.modules_off:i.optional_tail_end])
    record = len(payload)
    payload.extend(struct.pack('<IIII', image, len(IMAGE), 2, program_flags))
    for index, (source, _) in enumerate(paths):
        payload.extend(struct.pack('<IIII', index, index + 10, *source))
    order = len(payload)
    payload.extend(struct.pack('<II', 0, 1))
    module_paths = len(payload)
    for _, module in paths:
        payload.extend(struct.pack('<II', *module))
    packages_at = len(payload)
    payload.extend(packages if packages is not None else struct.pack('<II', 0, 0))
    aliases_at = len(payload)
    payload.extend(aliases if aliases is not None else struct.pack('<I', 0))
    payload.extend(suffix)
    record_end = len(payload)
    argv = len(payload)
    payload.extend(i.blob[i.optional_tail_end:i.offsets_off])
    alignment = h._required_container_shift_alignment(
        i.container, i.bun_section['foff'] + i.bun_section['size'])
    payload.extend(b'\0' * (-(len(payload) - i.offsets_off) % alignment))
    end = len(payload)
    payload.extend(struct.pack('<QIIIIII', end, new_table, i.modules_len,
        i.entry_point_id, argv, i.compile_argv_len, i.flags | 0x4000))
    payload.extend(i.blob[i.offsets_off + 32:])
    result = h._repack_blob(data, payload, i.section_header_size)
    return result, dict(image=image, record=record, record_end=record_end,
        order=order, paths=paths, module_paths=module_paths,
        packages=packages_at, aliases=aliases_at, table=new_table)


def mutate(data, offset, fmt, *values):
    i = h.BunImage(data)
    out = bytearray(data)
    struct.pack_into(fmt, out, i.bun_section['foff'] + i.section_header_size + offset, *values)
    return bytes(out)


class CompiledProgramTests(unittest.TestCase):
    def setUp(self):
        self.data, self.meta = compiled_fixture()
        self.image = h.BunImage(self.data)

    def reject(self, data, pattern, error=h.BunFormatError):
        with self.assertRaisesRegex(error, pattern):
            h.BunImage(data)
        self.assertFalse(h.can_handle(data))

    def test_flag_values(self):
        self.assertEqual(h.BUN_FLAG_HAS_COMPILED_PROGRAM, 0x4000)
        self.assertEqual(h.BUN_KNOWN_FLAGS, 0x7fff)

    def test_source_graph_has_no_compiled_image(self):
        data = build_bun_elf([_module('/$bunfs/root/cli', b'valid source')])
        self.assertIsNone(h.BunImage(data).compiled_program_image)
        self.assertEqual(h.extract_js(data), b'valid source')
        self.assertEqual(h.repack_unchanged(data), data)

    def test_image_record_inventory_and_assets(self):
        i = self.image
        self.assertEqual(i.compiled_program, (self.meta['image'], len(IMAGE)))
        self.assertEqual(i.compiled_program_record_off, self.meta['record'])
        self.assertEqual(i.compiled_program_record_end, self.meta['record_end'])
        self.assertEqual(i.compiled_program_source_path_order, (0, 1))
        self.assertEqual(i.compiled_program_entries, (
            dict(file_index=0, module_id=10, source_path='src/entry0.js', module_path='/$bunfs/root/entry0.js'),
            dict(file_index=1, module_id=11, source_path='src/entry1.js', module_path='/$bunfs/root/entry1.js')))
        self.assertEqual(i.read_field(i.modules[2], 'contents'), b'asset-bytes')
        self.assertEqual(len(i.modules), 3)

    def test_image_is_read_only_without_copy(self):
        view = self.image.compiled_program_image
        self.assertIsInstance(view, memoryview)
        self.assertTrue(view.readonly)
        self.assertIs(view.obj, self.image.data)
        self.assertEqual(bytes(view), IMAGE)
        with self.assertRaises(TypeError):
            view[0] = 0
        with self.assertRaises(AttributeError):
            self.image.compiled_program_image = b'changed'

    def test_mutable_input_is_snapshotted(self):
        original = bytearray(self.data)
        image = h.BunImage(original)
        original[:] = b'\0' * len(original)
        self.assertEqual(bytes(image.compiled_program_image), IMAGE)

    def test_container_and_record_forms(self):
        for pe in (False, True):
            for width in (36, 52):
                for wrapper in (4, 8):
                    with self.subTest(pe=pe, width=width, wrapper=wrapper):
                        data, _ = compiled_fixture(pe=pe, width=width, wrapper=wrapper)
                        i = h.BunImage(data)
                        self.assertEqual(bytes(i.compiled_program_image), IMAGE)
                        self.assertEqual(i.read_field(i.modules[2], 'contents'), b'asset-bytes')
                        self.assertFalse(h.can_handle(data))

    def test_all_earlier_optional_records_still_parse(self):
        data, meta = compiled_fixture(earlier_records=True)
        i = h.BunImage(data)
        self.assertEqual(i.runtime_options, (2, 0x41000000))
        self.assertEqual(i.prelinked_module_files, (0, 1))
        self.assertEqual(i.compiled_program_record_off, meta['record'])

    def test_linked_payload_record_precedes_program(self):
        data, meta = compiled_fixture(linked=True)
        i = h.BunImage(data)
        self.assertEqual(i.linked_bytecode_record_off + h.BUN_LINKED_BYTECODE_RECORD_SIZE,
                         meta['record'])
        self.assertEqual(bytes(i.compiled_program_image), IMAGE)

    def test_source_methods_refuse_even_if_source_bytes_exist(self):
        for populated in (False, True):
            data, _ = compiled_fixture(populated=populated)
            i = h.BunImage(data)
            for action in (i.source_modules, i.extract_js, lambda: i.read_source(i.modules[0]),
                           lambda: h.extract_js(data), lambda: h.extract_js_with_digest(data)):
                with self.subTest(populated=populated, action=action):
                    with self.assertRaisesRegex(NotImplementedError, 'compiled-program.*read-only'):
                        action()
            self.assertFalse(h.can_handle(data))

    def test_all_writer_and_recovery_paths_refuse(self):
        data, i = self.data, self.image
        rebuilt = rebuild_fixture(data)
        for action in (
            lambda: h.repack_with_js(data, b''),
            lambda: h.repack_unchanged(data),
            lambda: h.repack_module_sources(data, [], expected_sha256=None),
            lambda: h._apply_blob_edits(i, {}),
            lambda: h._apply_blob_edits(i, {(2, 'contents'): b'changed asset'}),
            lambda: h.compact_with_reference(data, data),
            lambda: h.recover_tweakcc(data),
            lambda: h.recover_tweakcc(data, data),
            lambda: h.extract_tweakcc_js(data),
            lambda: h.recover_tweakcc(rebuilt),
            lambda: h.recover_tweakcc(rebuilt, data),
            lambda: h.extract_tweakcc_js(rebuilt),
        ):
            with self.subTest(action=action):
                with self.assertRaisesRegex(NotImplementedError, 'compiled-program.*read-only'):
                    action()

    def test_empty_image(self):
        self.reject(mutate(self.data, self.meta['record'] + 4, '<I', 0), 'image is empty')

    def test_unknown_image_signature(self):
        self.reject(mutate(self.data, self.meta['image'], '<8s', b'BUNAOT02'),
                    'image signature', NotImplementedError)

    def test_image_bounds_and_alignment(self):
        for off, length, pattern in (
            (self.image.modules_off, 128, 'before the module table'),
            (0xffffff00, 256, 'before the module table'),
            (self.meta['image'] + 1, len(IMAGE), 'aligned'),
            (self.meta['image'], len(IMAGE) - 1, 'aligned'),
        ):
            with self.subTest(off=off, length=length):
                self.reject(mutate(self.data, self.meta['record'], '<II', off, length), pattern)

    def test_entry_count_bounds(self):
        for count in (4, 0xffffffff):
            self.reject(mutate(self.data, self.meta['record'] + 8, '<I', count), 'entry count')

    def test_known_and_unknown_program_flags(self):
        for flags in (1, 8, 512, 1 | 8 | 512):
            data, _ = compiled_fixture(program_flags=flags)
            self.assertEqual(h.BunImage(data).compiled_program_flags, flags)
        for flags in (2, 0x4000, 0x80000000):
            self.reject(mutate(self.data, self.meta['record'] + 12, '<I', flags),
                        'unknown flag bits', NotImplementedError)

    def test_unknown_outer_flag(self):
        self.reject(mutate(self.data, self.image.offsets_off + 28, '<I', self.image.flags | 0x8000),
                    'unknown flag bits 0x8000', NotImplementedError)

    def test_file_index_must_be_ordered_unique_and_in_range(self):
        for first, second in ((0, 0), (1, 0), (0, 3), (0xffffffff, 1)):
            bad = mutate(self.data, self.meta['record'] + 16, '<I', first)
            # mutate() intentionally parses a valid input, so write both words in
            # one copy when the first mutation already makes the graph invalid.
            out = bytearray(bad)
            absolute = self.image.bun_section['foff'] + self.image.section_header_size
            struct.pack_into('<I', out, absolute + self.meta['record'] + 32, second)
            self.reject(bytes(out), 'file indices')

    def test_module_ids_may_repeat(self):
        data = mutate(self.data, self.meta['record'] + 36, '<I', 10)
        self.assertEqual([e['module_id'] for e in h.BunImage(data).compiled_program_entries], [10, 10])

    def test_source_order_must_be_permutation(self):
        for order in ((0, 0), (0, 2), (0xffffffff, 1)):
            self.reject(mutate(self.data, self.meta['order'], '<II', *order), 'permutation')
        data = mutate(self.data, self.meta['order'], '<II', 1, 0)
        self.assertEqual(h.BunImage(data).compiled_program_source_path_order, (1, 0))

    def test_pointed_paths_validate_bounds_nul_and_utf8(self):
        for pointer in (self.meta['record'] + 24, self.meta['module_paths']):
            for off, length, pattern in (
                (0xffffffff, 1, 'before the module table'),
                (self.image.modules_off - 1, 1, 'before the module table'),
                (self.meta['image'], 8, 'NUL-terminated'),
            ):
                with self.subTest(pointer=pointer, off=off):
                    self.reject(mutate(self.data, pointer, '<II', off, length), pattern)
        path_off, _ = self.meta['paths'][0][0]
        self.reject(mutate(self.data, path_off, '<B', 0), 'contains NUL')
        self.reject(mutate(self.data, path_off, '<B', 255), 'not UTF-8')

    def test_empty_pointed_path_still_owns_terminator(self):
        off, length = self.meta['paths'][0][0]
        data = mutate(self.data, self.meta['record'] + 24, '<II', off + length, 0)
        self.assertEqual(h.BunImage(data).compiled_program_entries[0]['source_path'], '')

    def test_image_and_paths_conflict_with_other_regions(self):
        self.reject(mutate(self.data, self.meta['record'] + 24, '<II',
                           self.meta['image'] + len(IMAGE) - 1, 0), 'regions overlap')
        # Point at an existing allocated name. Its UTF-8 and terminator validate,
        # then the shared region checker rejects the ownership conflict.
        self.reject(mutate(self.data, self.meta['record'] + 24, '<II',
                           *self.image.modules[0]['name']), 'regions overlap')
        self.reject(mutate(self.data, self.meta['record'] + 24, '<II',
                           *self.meta['paths'][0][1]), 'regions overlap')

    def test_image_conflicts_with_module_content(self):
        # Asset bytes can be bounded and NUL-terminated yet overlap the image.
        i = self.image
        bad = mutate(self.data, i.modules_off + 2 * i.module_struct_size + 8,
                     '<II', self.meta['image'], len(IMAGE) - 1)
        self.reject(bad, 'regions overlap')

    def test_record_bounds_and_argv_order(self):
        for pointer in (self.meta['packages'] + 4, self.meta['aliases']):
            self.reject(mutate(self.data, pointer, '<I', 0xffffffff), 'runs past')
        self.reject(mutate(self.data, self.image.offsets_off + 20, '<I', self.meta['record']),
                    'compile-exec-argv is not after')
        # Counts can consume valid bytes from a following record; the names
        # descriptor still requires the resulting block to parse completely.
        self.reject(mutate(self.data, self.meta['packages'], '<II', 1, 0), 'count exceeds')
        self.reject(mutate(self.data, self.meta['packages'], '<II', 0, 1), 'unconsumed')

    def test_package_names_and_aliases(self):
        package = struct.pack('<IIII', 3, 0, 0xffffffff, 7) + b'pkg'
        packages = struct.pack('<II', 1, len(package)) + package
        aliases = struct.pack('<IIIII', 1, 3, 1, 4, 1) + b'src@dest'
        data, _ = compiled_fixture(packages=packages, aliases=aliases)
        self.assertEqual(bytes(h.BunImage(data).compiled_program_image), IMAGE)
        for required, hidden, pattern, error in (
            (2, 0, 'entry index', h.BunFormatError),
            (0, 8, 'unknown flags', NotImplementedError),
        ):
            block = struct.pack('<IIII', 3, required, 0xffffffff, hidden) + b'pkg'
            bad, _ = compiled_fixture(packages=struct.pack('<II', 1, len(block)) + block)
            self.reject(bad, pattern, error)
        bad, _ = compiled_fixture(aliases=struct.pack('<IIIII', 1, 0, 0, 0, 2))
        self.reject(bad, 'path-alias flag')

    def test_package_name_blocks_validate_lengths_order_paths_and_flags(self):
        def encoded(names):
            records = b''.join(struct.pack('<IIII', len(name), 0, 1, 0) for name in names)
            block = records + b''.join(names)
            return struct.pack('<II', len(names), len(block)) + block

        for names, pattern in (((b'a', b'a'), 'strictly sorted'),
                               ((b'z', b'a'), 'strictly sorted'),
                               ((b'a\0',), 'contains NUL'),
                               ((b'\xff',), 'not UTF-8')):
            with self.subTest(names=names):
                data, _ = compiled_fixture(packages=encoded(names))
                self.reject(data, pattern)
        for block, count, pattern in (
            (struct.pack('<IIII', 100, 0, 1, 0) + b'a', 1, 'path is truncated'),
            (struct.pack('<IIII', 1, 0, 1, 0) + b'ab', 1, 'unconsumed'),
            (b'', 1, 'count exceeds'),
        ):
            data, _ = compiled_fixture(packages=struct.pack('<II', count, len(block)) + block)
            self.reject(data, pattern)

    def test_alias_strings_validate_length_nul_and_utf8(self):
        for value, pattern in ((b'\0', 'contains NUL'), (b'\xff', 'not UTF-8')):
            data, _ = compiled_fixture(aliases=struct.pack('<IIIII', 1, 1, 0, 0, 0) + value)
            self.reject(data, pattern)
        data, _ = compiled_fixture(aliases=struct.pack('<IIIII', 1, 0xffffffff, 0, 0, 0))
        self.reject(data, 'runs past')

    def test_further_package_names_validate_variable_records(self):
        def record(name=b'pkg', required=None, imported=b'alt', hidden=1):
            out = b''
            for value in (name, required, imported):
                out += struct.pack('<I', len(value) if value is not None else 0xffffffff)
                if value is not None:
                    out += value
            return out + struct.pack('<I', hidden)

        for block, count, pattern in (
            (record(name=None), 1, 'path is absent'),
            (record(name=b'\0'), 1, 'contains NUL'),
            (record(imported=b'\xff'), 1, 'not UTF-8'),
            (record(hidden=2), 1, 'flag is invalid'),
            (record() + record(), 2, 'strictly sorted'),
            (record() + b'!', 1, 'unconsumed'),
            (record()[:-1], 1, 'record is truncated'),
            (struct.pack('<IIII', 0xffffffff - 1, 0, 0, 0), 1, 'path is truncated'),
        ):
            with self.subTest(pattern=pattern):
                suffix = struct.pack('<II', count, len(block)) + block
                data, _ = compiled_fixture(program_flags=64, suffix=suffix)
                self.reject(data, pattern)

    def test_root_paths_validate_nul_and_utf8(self):
        for flag in (4, 32, 128):
            for value, pattern in ((b'\0', 'contains NUL'), (b'\xff', 'not UTF-8')):
                with self.subTest(flag=flag, value=value):
                    data, _ = compiled_fixture(program_flags=flag,
                        suffix=struct.pack('<I', len(value)) + value)
                    self.reject(data, pattern)

    def test_partial_compiled_header_is_bounded(self):
        ordinary = build_bun_elf([_module('/$bunfs/root/cli', b'valid source')],
                                 trailing_pad=False, compile_argv=b'')
        i = h.BunImage(ordinary)
        self.reject(mutate(ordinary, i.offsets_off + 28, '<I', i.flags | 0x4000),
                    'compiled-program header record runs past')

    def test_conflicts_with_earlier_optional_payloads_are_rejected(self):
        data, meta = compiled_fixture(linked=True)
        i = h.BunImage(data)
        # The builtin bytecode string table already owns allocated bytes.
        self.reject(mutate(data, meta['record'] + 24, '<II', *i.modules[0]['name']),
                    'regions overlap')
        # A linked descriptor that now includes the AOT image has valid ends and
        # entry views, but both descriptors would claim the same physical bytes.
        start = i.linked_bytecode_payload[0]
        new_length = meta['image'] + len(IMAGE) - start
        out = bytearray(data)
        absolute = i.bun_section['foff'] + i.section_header_size
        struct.pack_into('<II6I', out, absolute + i.linked_bytecode_record_off,
                         start, new_length, *(new_length for _ in range(6)))
        for module in i.modules:
            off, length = module['bytecode']
            if length:
                struct.pack_into('<II', out, absolute + i.modules_off + module['index'] * i.module_struct_size + 24,
                                 off, start + new_length - off)
        for entry in i.builtin_bytecode:
            off, _ = entry['bytes']
            struct.pack_into('<II', out, absolute + entry['pointer_record_off'],
                             off, start + new_length - off)
        self.reject(bytes(out), 'regions overlap')

    def test_length_delimited_optional_fields(self):
        flags = h.BUN_COMPILED_PROGRAM_KNOWN_FLAGS
        suffix = b''
        for value in (b'project', b'folders\0list', b'../root', b'/build/root', b'assets\0list'):
            suffix += struct.pack('<I', len(value)) + value
        suffix += struct.pack('<I', 3)  # levels above root
        further = (struct.pack('<I', 3) + b'pkg' + struct.pack('<I', 0xffffffff)
                   + struct.pack('<I', 3) + b'alt' + struct.pack('<I', 1))
        suffix += struct.pack('<II', 1, len(further)) + further
        for value in (b'opaque-refused', b'opaque-loaders', b'opaque-files'):
            suffix += struct.pack('<I', len(value)) + value
        data, meta = compiled_fixture(program_flags=flags, suffix=suffix)
        i = h.BunImage(data)
        self.assertEqual(i.compiled_program_flags, flags)
        self.assertEqual(i.compiled_program_record_end, meta['record_end'])
        self.assertEqual(i.optional_tail_end, i.compile_argv_off)

    def test_optional_field_length_cannot_exceed_record_bounds(self):
        for flag in (4, 16, 32, 128, 256, 2048, 4096, 8192):
            with self.subTest(flag=flag):
                data, _ = compiled_fixture(program_flags=flag, suffix=struct.pack('<I', 0xffffffff))
                self.reject(data, 'runs past')

    def test_cli_lists_modules_but_extract_does_not_create_output(self):
        with tempfile.TemporaryDirectory() as folder:
            binary = Path(folder) / 'fixture'
            output = Path(folder) / 'output.js'
            binary.write_bytes(self.data)
            for strict in ([], ['--strict']):
                with contextlib.redirect_stdout(io.StringIO()) as stdout:
                    self.assertEqual(h.main(['modules', *strict, str(binary)]), 0)
                self.assertIn('/$bunfs/root/addon.node', stdout.getvalue())
                with contextlib.redirect_stderr(io.StringIO()) as stderr:
                    self.assertEqual(h.main(['extract', *strict, str(binary), str(output)]), 1)
                self.assertIn('compiled-program', stderr.getvalue())
                self.assertFalse(output.exists())


if __name__ == '__main__':
    unittest.main()
