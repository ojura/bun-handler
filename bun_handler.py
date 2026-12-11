#!/usr/bin/env python3
"""
Surgical, byte-exact, stdlib-only handler for Bun-packed native Claude CLI builds.

Anthropic ships native Claude executables produced by `bun build --compile`: a
native container with embedded JavaScript modules, JavaScriptCore bytecode, and
assets in a `.bun` section. This module extracts the complete patchable source,
applies length-changing UTF-8 edits, and repacks supported Linux x86-64 ELF and
Windows x86-64 PE32+ binaries without reserializing unrelated opaque payloads.

Design constraints (requirements, not preferences):
  - Pure Python standard library only. No node-lief, tweakcc, pyelftools, Wine,
    Node, or Bun dependency in the production reader/writer.
  - The handler is the canonical writer. We require deterministic output,
    byte-identical no-ops, structurally valid native containers, and runtime
    behavior where an executable runtime is available.
  - Surgical editing, not whole-graph reserialization. Splice changed source,
    remap known graph pointers, detach only changed modules' stale compiled
    views, and preserve unrelated opaque bytes. Ordinary edits do not append a
    duplicate copy of each changed module. Actual source growth, encoding
    conversion, graph alignment, and PE FileAlignment can still change size.
  - Repair/compaction is explicit. The recognized current-main tweakcc rebuild
    can be recovered with a matching original or as a cache-free source/asset
    graph. Compatible append-writer overhead can be compacted with a reference.

Supported native containers:
  - Linux x86-64 ELF64 with a writable, final-mapped `.bun` section.
  - Windows x86-64 PE32+ with `.bun` as the final raw/mapped section and the
    validated 4- or 8-byte Bun wrapper. PE raw FileAlignment padding is preserved as
    zero-fill. A byte-identical no-op preserves Authenticode exactly; any real
    edit invalidates the signature, so the writer removes the final certificate
    table, clears its Security Directory entry, and emits an intentionally
    unsigned executable with CheckSum zero.
  - Bun source encodings 0 (UTF-8), 1 (Latin-1), and 2 (UTF-16LE) are decoded to
    a strict UTF-8 editing surface. Identity edits preserve original storage;
    changed non-ASCII source is stored as encoding 0.
  - Mach-O and legacy trailing-overlay ELF remain unsupported.

Why changed modules must shed compiled state:
  Bun stores source bytes, a precomputed source hash, JavaScriptCore bytecode,
  and module-analysis metadata that can become stale independently. Every
  changed source module therefore clears its source hash, bytecode, module-info,
  and sourcemap pointers. Unchanged modules retain their compiled state
  byte-for-byte.
"""
import bisect
import hashlib
import json
import os
import re
import struct
import subprocess
import sys
import tempfile


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

BUN_TRAILER = b"\n---- Bun! ----\n"

ELF_PT_LOAD = 1
ELF_SHT_NOBITS = 8
ELF_SHF_WRITE = 0x1
ELF_SHF_ALLOC = 0x2
ELF_SHF_TLS = 0x400
ELF_PF_WRITE = 0x2
ELF_EM_X86_64 = 0x3E

PE_MACHINE_AMD64 = 0x8664
PE32_PLUS_MAGIC = 0x20B
PE_SCN_CNT_INITIALIZED_DATA = 0x40
PE_SECURITY_DIRECTORY_INDEX = 4

# Current standalone-module-graph flags. Bits 0-3 control runtime autoloading;
# bit 4 describes source placement. These bits do not add records. Bits 5-9 append records immediately after the module table, in
# bit order. Bit 10 is descriptive only; bits 11-12 add a prelinked graph/map
# and an eight-byte runtime-options record. Bit 13 adds a linked bytecode
# payload descriptor and six region ends. Bit 14 adds a compiled-program
# descriptor, supported for read-only inspection. Unknown higher bits are refused.
# Schema reference: Bun StandaloneModuleGraph.rs Flags/from_bytes/to_bytes.
BUN_FLAG_DISABLE_DEFAULT_ENV_FILES = 1 << 0
BUN_FLAG_DISABLE_AUTOLOAD_BUNFIG = 1 << 1
BUN_FLAG_DISABLE_AUTOLOAD_TSCONFIG = 1 << 2
BUN_FLAG_DISABLE_AUTOLOAD_PACKAGE_JSON = 1 << 3
BUN_AUTOLOAD_FLAGS = (BUN_FLAG_DISABLE_DEFAULT_ENV_FILES | BUN_FLAG_DISABLE_AUTOLOAD_BUNFIG
                      | BUN_FLAG_DISABLE_AUTOLOAD_TSCONFIG | BUN_FLAG_DISABLE_AUTOLOAD_PACKAGE_JSON)
BUN_RUNTIME_HAS_JIT_POLICY = 1 << 1
BUN_FLAG_SOURCE_TEXT_CONTIGUOUS = 1 << 4
BUN_FLAG_HAS_SOURCE_HASHES = 1 << 5
BUN_FLAG_HAS_BUILTIN_BYTECODE = 1 << 6
BUN_FLAG_HAS_BYTECODE_STRING_TABLE = 1 << 7
BUN_FLAG_HAS_STARTUP_MODULE_COUNT = 1 << 8
BUN_FLAG_HAS_MODULE_INFO_STRING_TABLE = 1 << 9
BUN_FLAG_CROSS_COMPILED_BYTECODE = 1 << 10
BUN_FLAG_HAS_PRELINKED_MODULE_GRAPH = 1 << 11
BUN_FLAG_HAS_RUNTIME_OPTIONS = 1 << 12
BUN_FLAG_HAS_LINKED_BYTECODE_PAYLOAD = 1 << 13
BUN_LINKED_BYTECODE_REGION_COUNT = 6
BUN_LINKED_BYTECODE_RECORD_SIZE = 8 + 4 * BUN_LINKED_BYTECODE_REGION_COUNT
BUN_FLAG_HAS_COMPILED_PROGRAM = 1 << 14
BUN_KNOWN_FLAGS = (1 << 15) - 1

# compiled_program.rs: flag 2 is unused. Unknown record layouts must not be
# interpreted as the layout of a source graph.
BUN_COMPILED_PROGRAM_KNOWN_FLAGS = 0x3FFD
BUN_COMPILED_PROGRAM_MAGIC = b"BUNAOT01"

# Bun's Loader enum is append-only and currently occupies discriminants 0..21.
# Invalid Rust enum discriminants are not merely unsupported values; reading
# them as `Loader` is undefined behaviour in the runtime.
BUN_MAX_LOADER = 21
BUN_JS_LOADERS = {0: "jsx", 1: "js", 2: "ts", 3: "tsx"}
BUN_LOADER_FILE = 5
BUN_LOADER_NAPI = 10
BUN_LOADER_TEXT = 13
BUN_TEXT_ENCODINGS = {0: "utf-8", 1: "latin-1", 2: "utf-16-le"}

# `append_bytecode_aligned` arranges every module/builtin bytecode payload and
# the shared bytecode string table on a 128-byte runtime address.
BUN_BYTECODE_ALIGNMENT = 128

# Module record field order, as bun lays out the per-module struct. The 52-byte
# (new) form carries two extra ranges (moduleInfo, bytecodeOriginPath) that the
# 36-byte (old) form omits.
_FIELD_ORDER_52 = ["name", "contents", "sourcemap", "bytecode", "moduleInfo", "bytecodeOriginPath"]
_FIELD_ORDER_36 = ["name", "contents", "sourcemap", "bytecode"]

# Tail of the pre-compile source path bun records for the Claude entrypoint in
# each module's bytecodeOriginPath field. Claude 2.1.232 renamed the packed
# module itself from src/entrypoints/cli.js to plain cli, but left this path
# reading /$bunfs/root/src/entrypoints/cli.js.
ENTRYPOINT_ORIGIN_SUFFIX = "entrypoints/cli.js"

# Bun can store executable JavaScript as one module, as a bundled CJS entrypoint
# plus small CJS wrappers, or as many split ESM chunks. The public API still
# returns one byte string so patchers can search it globally. These markers
# preserve module identity and boundaries when more than one executable source
# record is present.
_MULTI_MODULE_HEADER = b"// bun_handler multi-module bundle v1"
_MULTI_MODULE_MARKER = b"\n// bun_handler module 6e0d7c9f5a3b4d2184f176c2 "

_JS_LOADERS = frozenset(BUN_JS_LOADERS)


class BunFormatError(Exception):
    """The binary is not a supported, well-formed Bun .bun-section image."""


class _AotSideTableReader:
    """Bounded prefix-symbol reader for the checked SideTables ABI."""

    CODE_COUNT = 38
    DIRECTORY_SIZE = (CODE_COUNT + 1) * 4
    SHORT_BITS = {3: 9, 14: 9, 17: 9, 23: 9, 24: 9, 27: 9, 28: 9,
                  29: 9, 30: 9, 33: 10, 35: 10}

    def __init__(self, records, begin, end):
        self.records = records
        self.data = records.section('SideTables')
        records._slice(self.data, 0, self.DIRECTORY_SIZE + 8, 'side-table directory')
        places = records._unpack('<39I', self.data, 0, 'side-table code places')
        self.places = tuple(word >> 6 for word in places)
        self.widths = tuple(64 - (word & 63) for word in places[:-1])
        if (self.places[0] != self.DIRECTORY_SIZE or places[-1] & 63 != 63
                or any(a >= b for a, b in zip(self.places, self.places[1:]))
                or self.places[-1] > len(self.data) - 8
                or bytes(self.data[-8:]) != bytes([255]) * 8
                or any(not 1 <= bits <= self.SHORT_BITS.get(index, 7)
                       for index, bits in enumerate(self.widths))):
            raise BunFormatError('AOT side-table prefix directory is invalid')
        if (type(begin) is not int or type(end) is not int
                or not self.places[-1] <= begin < end <= len(self.data) - 8):
            raise BunFormatError('AOT function side-table stream is outside its data')
        self.position, self.end = begin * 8, end * 8
        self.tables = getattr(records, '_side_prefix_tables', None)
        if self.tables is None:
            self.tables = records._side_prefix_tables = {}

    def _table(self, kind):
        if kind in self.tables:
            return self.tables[kind]
        start, end = self.places[kind:kind + 2]
        bits = self.widths[kind]
        short_size = 2 << bits
        self.records._slice(self.data, start, short_size + 19, 'side-table prefix code')
        if start + short_size + 19 > end:
            raise BunFormatError('AOT side-table prefix code overlaps another code')
        first_long, short_count = self.records._unpack('<HH', self.data,
            start + short_size, 'side-table long-word header')
        counts = tuple(self.data[start + short_size + 4:start + short_size + 19])
        if sum(counts) > 256 or start + short_size + 19 + sum(counts) != end:
            raise BunFormatError('AOT side-table prefix alphabet has invalid extent')
        symbols = bytes(self.data[start + short_size + 19:end])
        if len(set(symbols)) != len(symbols):
            raise BunFormatError('AOT side-table prefix alphabet repeats a symbol')
        short = [0] * (1 << bits)
        table, word, consumed = {}, 0, 0
        expected_first, expected_short = 0, 0
        for length, count in enumerate(counts, 1):
            word <<= 1
            # The all-ones prefix belongs to the end marker, never a byte.
            if word + count >= 1 << length:
                raise BunFormatError('AOT side-table prefix code consumes the end marker')
            values = symbols[consumed:consumed + count]
            if tuple(values) != tuple(sorted(values)):
                raise BunFormatError('AOT side-table prefix symbols are not canonical')
            for value in values:
                table[length, word] = value
                if length <= bits:
                    at = word << (bits - length)
                    short[at:at + (1 << (bits - length))] = [length << 8 | value] * (1 << (bits - length))
                word += 1
            consumed += count
            if length == bits:
                expected_first, expected_short = word << 1, consumed
        if (first_long, short_count) != (expected_first, expected_short):
            raise BunFormatError('AOT side-table long-word header is inconsistent')
        actual = self.records._unpack('<' + str(len(short)) + 'H', self.data,
                                      start, 'side-table short words')
        if actual != tuple(short):
            raise BunFormatError('AOT side-table short-word lookup is inconsistent')
        self.tables[kind] = table
        return table

    def next(self, kind):
        table = self._table(kind)
        word = 0
        for length in range(1, 16):
            if self.position >= self.end:
                raise BunFormatError('AOT function side-table stream is truncated')
            byte, bit = divmod(self.position, 8)
            word = word << 1 | (self.data[byte] >> (7 - bit) & 1)
            self.position += 1
            value = table.get((length, word))
            if value is not None:
                return value
        raise BunFormatError('AOT side-table stream reaches an invalid or end code')

    def varint(self, first, continuation=37):
        value = 0
        for index in range(10):
            byte = self.next(first if index == 0 else continuation)
            if index == 9 and byte > 1:
                raise BunFormatError('AOT side-table varint exceeds uint64')
            value |= (byte & 127) << (7 * index)
            if byte < 128:
                if index and not byte:
                    raise BunFormatError('AOT side-table varint is not canonical')
                return value
        raise BunFormatError('AOT side-table varint is unterminated')

    def bounded_count(self, kind):
        count = self.varint(kind)
        if count > self.end - self.position:
            raise BunFormatError('AOT side-table count exceeds its stream')
        return count


class _AotFaultStream(_AotSideTableReader):
    """FaultSites uses the same checked prefix alphabet with eight byte kinds."""

    def __init__(self, owner, begin, end):
        self.records, self.data = owner.records, owner.data
        self.places, self.widths = owner.places, owner.widths
        self.tables = owner.tables
        self.position, self.end = begin * 8, end * 8


class _AotFaultTable:
    """Bounded FaultSites checkpoints, prefix bytes and packed fault records."""

    def __init__(self, records):
        self.records, self.data = records, records.section('FaultSites')
        data = self.data
        self.functions_end = records._u32(records.image, 336, 'end of function code')
        if self.functions_end > len(records.code):
            raise BunFormatError('AOT fault-site function extent exceeds machine code')
        count, first_count, self.default_word, code_size = records._unpack(
            '<4I', data, 0, 'fault-site header')
        if not 0 < count < self.functions_end or first_count > count or len(data) % 4:
            raise BunFormatError('AOT fault-site counts or section alignment are invalid')
        blocks = (count + 63) // 64
        first_base = 16 + blocks * 8
        code_base = first_base + first_count * 4
        self.steps_base = code_base + code_size
        records._slice(data, code_base, code_size, 'fault-site prefix codes')
        if code_size < 36 or self.steps_base >= len(data):
            raise BunFormatError('AOT fault-site prefix or step extent is invalid')
        self.checkpoints = tuple(records._unpack('<II', data, 16 + i * 8,
                                                'fault-site checkpoint') for i in range(blocks))
        if (self.checkpoints[0] != (0, 0)
                or any(not 0 <= previous < self.functions_end or position >= len(data) - self.steps_base
                       for previous, position in self.checkpoints)
                or any(a[0] >= b[0] or a[1] >= b[1]
                       for a, b in zip(self.checkpoints, self.checkpoints[1:]))):
            raise BunFormatError('AOT fault-site checkpoints are invalid or unordered')
        words = records._unpack('<9I', data, code_base, 'fault-site prefix directory')
        self.places = tuple(code_base + (word >> 6) for word in words)
        self.widths = tuple(64 - (word & 63) for word in words[:-1])
        if (self.places[0] != code_base + 36 or self.places[-1] != self.steps_base
                or words[-1] & 63 != 63 or any(a >= b for a, b in zip(self.places, self.places[1:]))
                or any(not 1 <= width <= 7 for width in self.widths)):
            raise BunFormatError('AOT fault-site prefix directory is invalid')
        self.first_words = records._unpack('<' + str(first_count) + 'I', data, first_base,
                                           'fault-site first words')
        if len(set(self.first_words)) != len(self.first_words):
            raise BunFormatError('AOT fault-site first words repeat an entry')
        self.count, self.tables, self.decoded = count, {}, {}
        reader = _AotFaultStream(self, self.steps_base, len(data))
        for kind in range(8):
            reader._table(kind)

    def _block(self, index):
        if index in self.decoded:
            return self.decoded[index]
        previous, position = self.checkpoints[index]
        begin = self.steps_base + position
        end = (self.steps_base + self.checkpoints[index + 1][1]
               if index + 1 < len(self.checkpoints) else len(self.data))
        reader = _AotFaultStream(self, begin, end)
        result, repeated = [], []
        for _ in range(min(64, self.count - index * 64)):
            step = reader.varint(0, 1)
            distance = step >> 2
            if step >= 1 << 34 or not distance or previous + distance >= self.functions_end:
                raise BunFormatError('AOT fault-site distance is invalid or exceeds function code')
            previous += distance
            words = (0, 0, 0)
            if not step & 2:
                number = reader.varint(2, 3)
                if number >> 1 >= len(self.first_words):
                    raise BunFormatError('AOT fault-site first-word index is out of range')
                later = (self.default_word, 0)
                if number & 1:
                    code = reader.next(4)
                    note = False
                    if code == 0:
                        pass
                    elif code < 62:
                        if code > len(repeated):
                            raise BunFormatError('AOT fault-site repeats a word not in its block')
                        later = (repeated[code - 1], 0)
                    elif code == 63:
                        later = (reader.varint(7, 7), reader.varint(7, 7))
                    else:
                        word = (reader.varint(7, 7) if code == 62 else
                                (code - 64) << 16 | reader.next(5) | reader.next(6) << 8)
                        later, note = (word, 0), True
                    if any(word >= 1 << 32 for word in later):
                        raise BunFormatError('AOT fault-site throw word exceeds uint32')
                    if note and len(repeated) < 61:
                        repeated.append(later[0])
                words = (self.first_words[number >> 1], *later)
            result.append(dict(code_offset=previous, kind='LoopPoll' if step & 2 else 'NullCheck',
                               has_frame=not bool(step & 1), throw_site=words))
        used_end = (reader.position + 7) // 8
        remaining = -reader.position % 8
        if remaining and self.data[used_end - 1] & ((1 << remaining) - 1) != (1 << remaining) - 1:
            raise BunFormatError('AOT fault-site block has noncanonical prefix padding')
        if index + 1 < len(self.checkpoints):
            if used_end != end or previous != self.checkpoints[index + 1][0]:
                raise BunFormatError('AOT fault-site block disagrees with its next checkpoint')
        elif (end != ((used_end + 3) & -4) or any(self.data[used_end:end])):
            raise BunFormatError('AOT fault-site section has invalid trailing padding')
        self.decoded[index] = tuple(result)
        return self.decoded[index]

    def at(self, offset):
        index = bisect.bisect_left(self.checkpoints, (offset, -1)) - 1
        if index < 0:
            return None
        return next((dict(row) for row in self._block(index) if row['code_offset'] == offset), None)


class _CompiledProgramRecords:
    """Checked, read-only records from the x86-64 JSC AOT image.

    The records follow WebKit's AOTImageFormat.h, AOTProgramTables.h,
    AOTLayoutData.h, AOTFunctionData.h and AOTRuntimeType.h. A layout shape,
    an allocation row, a closure number and a FunctionID are separate indices.
    Each public lookup checks the bounds and kind before following a reference.
    This class neither executes the image nor interprets its machine code.
    """

    SECTION_NAMES = (
        'Functions', 'FunctionStarts', 'CodeGranules', 'InnerEntries', 'Frames',
        'FrameMaps', 'ClosureWords', 'Positions', 'FaultSites', 'SideTables',
        'SharedCodeCopies', 'Strings', 'LongStrings', 'Text', 'Identifiers',
        'StringConstants', 'NamesOfSites', 'StringHeaders', 'RegExps',
        'RegExpHashes', 'RegExpDetails', 'WebAssemblyDirectory', 'ProgramTables',
        'StubAddresses', 'StubReturnSites', 'MethodTable', 'SlotHandlers',
    )
    # ProgramTableIndex and the size of each requested record. The unrequested
    # tables remain opaque; consumers do not duplicate this format directory.
    TABLES = {
        'types': (0, 4), 'layouts': (2, 4), 'allocationRows': (5, 6),
        'allocationForms': (6, 10), 'fieldTable': (10, 4),
        'fieldRecordIndices': (11, 2), 'returnedCaptures': (22, 8),
        'keyedLookups': (23, 8), 'functionRecordNumbers': (29, 1),
        'sourceFunctions': (32, 4), 'closureFactNumbers': (34, 2), 'closureFacts': (35, 4),
        'functionsWithLargeCounts': (36, 7), 'closureCells': (37, 4),
        'staticsLayout': (45, 4), 'staticsClearedEachCollection': (49, 8),
        'data': (57, 8), 'builtinCells': (59, 4),
        'constantAndUnlockedBuiltinMembers': (61, 4), 'globalBindings': (64, 4),
        'modules': (66, 40),
    }
    LAYOUT_KINDS = ('record', 'instance', 'container', 'environment', 'closure',
                    'coroutine_frame', 'builtin_result', 'module_namespace')
    SLOT_NAMES = ('js_value', 'cell', 'cell32', 'optional_cell32', 'int32',
                  'optional_int32', 'uint32', 'int64', 'optional_int64', 'double',
                  'optional_double', 'float', 'boolean', 'optional_boolean',
                  'uint8', 'int8', 'uint16', 'int16', 'deferred_closure')
    CELL_TESTS = ('is_object', 'is_callable', 'cell_type_is', 'shape_in',
                  'inherits_class_info', 'is_pristine', 'is_builtin_cell',
                  'is_closure_of', 'is_symbol', 'sharing_mode_is', 'is_namespace_of')

    @staticmethod
    def _slice(data, offset, length, label):
        if (not isinstance(offset, int) or not isinstance(length, int)
                or offset < 0 or length < 0 or offset > len(data)
                or length > len(data) - offset):
            raise BunFormatError(f'AOT {label} is outside its owning record')
        return data[offset:offset + length]

    @classmethod
    def _unpack(cls, fmt, data, offset, label):
        return struct.unpack(fmt, cls._slice(data, offset, struct.calcsize(fmt), label))

    @classmethod
    def _u32(cls, data, offset, label):
        return cls._unpack('<I', data, offset, label)[0]

    @staticmethod
    def _index(index, count, label):
        if type(index) is not int or not 0 <= index < count:
            raise BunFormatError(f'AOT {label} index is out of range')

    def __init__(self, data):
        if isinstance(data, memoryview) and isinstance(data.obj, bytes):
            self.image = data
        else:
            self.image = memoryview(bytes(data))
        self._slice(self.image, 0, 380, 'image header')
        if bytes(self.image[:8]) != BUN_COMPILED_PROGRAM_MAGIC:
            raise BunFormatError('AOT image signature is invalid')
        version = self._u32(self.image, 72, 'format version')
        if version != 5:
            raise NotImplementedError(f'unsupported AOT image format {version}')
        self.compiler_identity = bytes(self.image[16:32])
        size, code_offset, code_size, self.address = self._unpack(
            '<QQQQ', self.image, 32, 'image ranges')
        if size != len(self.image):
            raise BunFormatError('AOT image size does not match its graph descriptor')
        # AOTImage.cpp::hasWellFormedTables and Image::check require a
        # page-aligned image/code boundary and nonempty code. The supported
        # x86-64 image page is 16 KiB (AOTImageFormat.h::imagePageSize).
        executable_size = self._unpack('<Q', self.image, 64, 'executable size')[0]
        if (size % 16384 or code_offset < 380 or code_offset % 16384
                or not 0 < code_size <= 0xffffffff or executable_size % 16384
                or executable_size > code_size):
            raise BunFormatError('AOT machine code has an invalid offset, size, or alignment')
        self.code = self._slice(self.image, code_offset, code_size, 'machine code')
        self.code_offset = code_offset
        self._sections = {}
        self._section_offsets = {}
        previous_end = 380
        for index, name in enumerate(self.SECTION_NAMES):
            offset, length = self._unpack('<II', self.image, 112 + index * 8, name)
            if offset < previous_end or offset % 16 or offset + length > code_offset:
                raise BunFormatError(f'AOT {name} has an invalid or overlapping section offset')
            self._sections[name] = self._slice(self.image, offset, length, name)
            self._section_offsets[name] = offset
            previous_end = offset + length
        self.function_count = self._u32(self.image, 328, 'function count')
        self._program = self.section('ProgramTables')
        self._slice(self._program, 0, 68 + 103 * 8, 'program table directory')
        if self._u32(self._program, 0, 'program magic') != 0x44505943:
            raise BunFormatError('AOT program table signature is invalid')
        self.shape_count = self._u32(self._program, 28, 'shape count')
        self.first_environment_shape = self._u32(self._program, 32, 'first environment shape')
        self.layout_index_count = self._u32(self._program, 36, 'layout index count')
        self.type_shift = self._u32(self._program, 52, 'type shift')
        if self.type_shift > 16 or self.first_environment_shape > self.shape_count + 1:
            raise BunFormatError('AOT program type or shape range is invalid')
        self.closure_first, self.closure_end, self.omitted_closure_words = self._unpack(
            '<III', self._program, 56, 'closure range')
        if not self.omitted_closure_words <= self.closure_first <= self.closure_end:
            raise BunFormatError('AOT closure range is invalid')
        if len(self.section('ClosureWords')) != (self.closure_end - self.omitted_closure_words) * 8:
            raise BunFormatError('AOT closure words do not match the recorded range')
        self._tables = {}
        # TablePart::append and writeTable share byte-identical payloads.
        # Requested program tables may alias, unlike top-level image sections.
        for name, (index, width) in self.TABLES.items():
            offset, count = self._unpack('<II', self._program, 68 + index * 8, name)
            if count and offset < 68 + 103 * 8:
                raise BunFormatError(f'AOT {name} overlaps the program directory')
            self._tables[name] = self._slice(self._program, offset, count * width, name)
        if self.table_count('layouts') != self.shape_count + 1:
            raise BunFormatError('AOT layout table does not match its shape range')
        if self.closure_end > self.table_count('functionRecordNumbers'):
            raise BunFormatError('AOT closure functions exceed the function records')
        if len(self.section('StringHeaders')) % 24:
            raise BunFormatError('AOT string-header table has an incomplete record')
        self._functions = None
        self._function_starts = None
        self._field_table_dimensions = None
        self._closure_cells_checked = False
        self._large_closure_counts = None
        self._identifier_count = None

    # Runtime-operation ordinals are schema ABI, not image-format versioning.
    # This identity is the image's existing compiler compatibility identity,
    # read from the matching 21a350edab3cbc4a789d6515e14213a408af6868 engine.
    _X64_SCHEMA_IDENTITY = bytes.fromhex('559e71cb5d1f566d49366b11da2b22ce')
    _RUNTIME_OPERATIONS = {
        'SetLiteralPrototype': 20, 'AllocateSlow': 41, 'CopyDataProperties': 48, 'CopyObject': 49,
        'NewClosureSlow': 53, 'BarrierSlow': 55, 'NewArray': 58, 'NewArrayOfHoles': 61,
        'NewArrayAtReviewedSite': 62, 'AppendMembers': 70,
        'ReserveArrayCapacity': 73, 'GrowFilledArray': 74,
        'Flatten': 101, 'ToString': 146, 'ToBoolean': 147,
        'MulNumberAndValueAsNumber': 187, 'GetPropertyEnumerator': 194, 'EnumeratorNext': 195, 'BuiltinCell': 265, 'SingletonClosure': 273,
        'ThrowStackOverflowError': 242, 'PollSlow': 258, 'PollBeforeEntering': 259, 'PollAtPrologue': 260,
        'GetById': 312, 'GetByIdAndCache': 321, 'FillSiteAnswers': 324,
        'GetGeneric': 373,
        'GetGlobalBinding': 340, 'GetGlobalObjectBinding': 341,
        'GetByValAndCache': 347, 'GetByValGeneric': 374, 'NewSet': 393, 'SetAdd': 399,
        # AOTRuntimeTable.h places this operation after 623 schema operations
        # and two reserved engine operations. It has no RuntimeOperation enum.
        'LookupExceptionHandler': 625, 'BytesAllocatedAtPrologueCheck': 626,
        'NumberOfAnyValue': 439, 'StringOfAnyValue': 440,
        'ObjectDefineProperty': 470, 'ObjectCreate': 473,
        'PrepareBoundFunctionAllocation': 487, 'PrepareProxyAllocation': 488,
        'StringFindCharacter8': 528, 'StringFind8': 536,
        'StringImplsAreEqual': 542, 'HashStringImpl': 548, 'StringsAreEqual': 561, 'StringTrim': 562,
        'StringToLowerCase': 567, 'StringToUpperCase': 568,
        'RegExpTest': 576, 'RegExpTestBoxed': 579,
        'NewRegExpLiteral': 586, 'SharedRegExpLiteral': 587, 'CopyOfSharedRegExpLiteral': 588,
        'StringReplaceRegExpString': 598, 'StringReplaceRegExpWithFunction': 600,
        'StringSplitString': 601, 'StringSplitWithOwnStorage': 602,
    }
    _STUB_FAMILIES = {
        0: 'CallOperation', 1: 'TailCallOperation', 2: 'CallOperationPreservingRegisters',
        3: 'ThrowAtSite', 4: 'ThrowAtFault', 5: 'HandleException',
        6: 'HandleExceptionPreservingRegisters', 7: 'HandleExceptionAtPrologue',
        8: 'ThrowStackOverflow', 12: 'PollAtPrologue', 13: 'PollAtPrologueWithoutCollecting',
        14: 'PollAtLoop', 15: 'PollBeforeEntering', 18: 'AllocateCell',
        28: 'NewClosure', 38: 'ValueIsTruthy', 79: 'CallBoxedBuiltin',
        80: 'CallMethodOfBuiltinClass', 81: 'TryCallMethodOfBuiltinClass',
        82: 'CallMethodOfBuiltinClassAtSite', 83: 'CallFunctionOfBuiltinAtSite',
        84: 'CallMethodOfBuiltinClassWithSharedPattern',
        85: 'CallMethodOfBuiltinClassAtSiteWithSharedPattern',
        86: 'CallMethodOfBuiltinClassByValue', 87: 'CallMethodOfProvenBuiltinClass',
        88: 'CallMethodOfProvenBuiltinClassByValue', 89: 'CallMethodThatMayBeUnread',
        90: 'CallMethodThatMayBeUnreadInTailPosition',
        91: 'CallMethodOfAnyReceiverThatMayBeUnread', 92: 'ReadMethodAtSiteUnlessReceiverFindsIt',
        145: 'CallValue', 146: 'CallValueWithoutThis',
        147: 'CallValueCell', 148: 'CallValueCellWithoutThis', 155: 'ConstructValue',
        167: 'CallHostFunction', 168: 'CallHostFunctionWithoutBoxedCall',
        175: 'CallInternalFunction', 227: 'CallMethodAtSite', 238: 'CallMethodById',
    }

    # AOTStubCoreFamilies.def: AOT_FORMS_OF_BOXED_CALLS, shared by families 79..92.
    _BOXED_CALL_FORMS = (
        'ArrayConcat', 'ArrayIncludes', 'ArrayIndexOf', 'ArrayIsArray',
        'ArrayJoin', 'ArrayPop', 'ArrayPush', 'ArrayReverse',
        'ArrayShift', 'ArraySlice', 'ArraySort', 'ArraySplice',
        'ArrayToString', 'ArrayUnshift', 'DataViewGetFloat32', 'DataViewGetFloat64',
        'DataViewGetInt16', 'DataViewGetInt32', 'DataViewGetInt8', 'DataViewGetUint16',
        'DataViewGetUint32', 'DataViewGetUint8', 'DataViewSetFloat32', 'DataViewSetFloat64',
        'DataViewSetInt16', 'DataViewSetInt32', 'DataViewSetInt8', 'DataViewSetUint16',
        'DataViewSetUint32', 'DataViewSetUint8', 'DateGetDate', 'DateGetDay',
        'DateGetFullYear', 'DateGetHours', 'DateGetMinutes', 'DateGetMonth',
        'DateGetSeconds', 'DateGetTime', 'FunctionBind', 'IsNaN',
        'JSONStringify', 'MapClear', 'MapDelete', 'MapGet',
        'MapHas', 'MapSet', 'MapSize', 'MathMax',
        'MathMin', 'ObjectFreeze', 'ObjectGetPrototypeOf', 'ObjectHasOwnProperty',
        'ObjectIs', 'ObjectIsExtensible', 'ObjectIsFrozen', 'ObjectIsSealed',
        'ObjectSetPrototypeOf', 'PromiseCatch', 'PromiseResolve', 'PromiseThen',
        'RegExpExec', 'RegExpTest', 'SetAdd', 'SetClear',
        'SetDelete', 'SetHas', 'SetSize', 'StringAt',
        'StringCharAt', 'StringCharCodeAt', 'StringCodePointAt', 'StringEndsWith',
        'StringIncludes', 'StringIndexOf', 'StringIsWellFormed', 'StringLastIndexOf',
        'StringLocaleCompare', 'StringMatch', 'StringReplace', 'StringReplaceAll',
        'StringSlice', 'StringSplit', 'StringStartsWith', 'StringSubstr',
        'StringSubstring', 'StringToLowerCase', 'StringToUpperCase', 'StringTrim',
        'StringTrimEnd', 'StringTrimStart', 'TypedArrayLength', 'WeakMapGet',
        'WeakMapHas', 'WeakMapSet', 'WeakSetAdd', 'WeakSetHas',
    )

    def boxed_call_form(self, number):
        """Return a checked boxed-call operation form, independent of builtin IDs."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT boxed-call ABI identity')
        self._index(number, len(self._BOXED_CALL_FORMS), 'boxed-call form')
        return self._BOXED_CALL_FORMS[number]

    def native_function_layout(self):
        """Return checked physical JSFunction/NativeExecutable and boxed-entry fields.

        The active instance table address is not included: a consumer must
        establish that from the code or runtime instance it owns.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT native-function ABI identity')
        return dict(js_function_type=0x25, type_offset=5, scope_offset=16,
                    executable_offset=24, rare_data_tag=1, rare_data_executable_offset=48,
                    native_executable_type=8, native_function_offset=40, boxed_call_index_offset=57,
                    boxed_call_entry_size=64, boxed_call_entry_count=128,
                    boxed_call_native_function_offset=0, boxed_call_targets_offset=8,
                    boxed_call_target_count=5)

    def native_global_layout(self):
        """Return the checked native realm, class-table and lazy-field ABI.

        ClassInfo/Lookup describe native engine fields; a caller must join
        their addresses to the current realm before assigning ownership.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT native-global ABI identity')
        return dict(global_object_type=0x40, structure_size=120,
                    structure_id_offset=0, structure_id_nuked_bit=1,
                    structure_cage_offset=-16, structure_realm_offset=48,
                    structure_class_info_offset=88, class_info_size=248,
                    class_info_parent_offset=16, class_info_table_offset=24,
                    property_table_size=40, property_value_size=40,
                    cell_property_attribute=1 << 11, dont_enum_attribute=1 << 2,
                    lazy_tag=1, initializing_tag=2, initializer_size=24,
                    initializer_vm_offset=0, initializer_owner_offset=8,
                    initializer_property_offset=16)

    def native_intrinsic_number(self, name):
        """Read an engine semantic identity under the checked Intrinsic ABI.

        A creation argument is distinct from a current executable tag: the
        no-JIT native-call trampoline can discard the creation intrinsic.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT native-intrinsic ABI identity')
        return {'NoIntrinsic': 0, 'ParseIntIntrinsic': 185}[name]

    def native_array_layout(self):
        """Return checked JSArray header and dense indexed-storage fields.

        JSCell/JSTypeInfo supply the current type and pristine flag. IndexingType
        distinguishes dense boxed values from doubles or sparse array storage;
        Butterfly/IndexingHeader place the two lengths before the first element.
        A consumer must establish the current cell, storage and element values.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT native-array ABI identity')
        return dict(header_size=16, structure_id_offset=0, indexing_type_offset=4,
                    type_offset=5, type_info_flags_offset=6, array_type=0x30,
                    flag_is_pristine=0x40, flag_is_array=1, flag_copy_on_write=0x10,
                    indexing_shape_mask=0x0e, indexing_mode_mask=0x1f,
                    contiguous_shape=8, butterfly_offset=8, indexing_header_size=8,
                    public_length_offset=-8, vector_length_offset=-4,
                    element_size=8, maximum_vector_length=0x10000000)

    def native_string_layout(self):
        """Return checked StringImpl fields and public atom/symbol flags.

        StringImplShape in the retained WTF ABI stores refcount/length, a
        character pointer and hash/flags in 24 bytes. PropertyName distinguishes
        symbols through flag_is_symbol; flag_is_atom identifies interned text.
        Character storage is Latin-1 or UTF-16 according to flag_is_8bit.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT native-string ABI identity')
        return dict(size=24, refcount_offset=0, length_offset=4, data_offset=8,
                    flags_offset=16, refcount_flag_is_static=1, flag_is_8bit=4,
                    flag_is_atom=16, flag_is_symbol=32, flag_is_in_image=128,
                    max_length=0x7fffffff)

    def stub_key(self, key):
        """Decode StubKey fields; semantic family names require the known ABI."""
        self._index(key, 1 << 64, 'stub key')
        family = (key >> 55) - 1
        if family < 0:
            raise BunFormatError('AOT stub key has no family')
        known = self.compiler_identity == self._X64_SCHEMA_IDENTITY
        if known and (family >= 377 or (key >> 39 & 7) >= 4 or (key >> 33 & 63) > 16):
            raise BunFormatError('AOT stub key has an invalid family, frame, or register')
        name = self._STUB_FAMILIES.get(family) if known else None
        form = key >> 48 & 127
        form_name = self.boxed_call_form(form) if known and 79 <= family <= 92 else None
        return dict(family_number=family, family=name, form_name=form_name,
                    never_returns=(3 <= family <= 8) if name is not None else None,
                    form=form, count=key >> 42 & 63,
                    caller_frame=key >> 39 & 7,
                    operand_register=(key >> 33 & 63) - 1 if key >> 33 & 63 else None,
                    immediate=key & 0xffffffff if key >> 32 & 1 else None)

    _SLOT_HANDLER_TABLES = (
        'ReadById', 'ReadByIdPacked', 'ReadByIdInStubFrame', 'ReadByIdPackedInStubFrame',
        'ReadByVal', 'StoreStrictById', 'StoreStrictByIdPacked', 'StoreStrictByVal',
        'StoreSloppyById', 'StoreSloppyByIdPacked', 'StoreSloppyByVal',
        'DefineById', 'DefineByIdPacked', 'DefineByVal',
    )
    _SLOT_HANDLER_KINDS = (
        'Empty', 'Value', 'FarValue', 'Absent', 'Getter', 'Setter', 'CustomGetter', 'CustomSetter',
        'Field', 'FieldGetter', 'FieldCreation', 'FieldOrInherited', 'FieldOrInheritedAccessor',
        'InheritedField', 'FieldOrInheritedField', 'Variable', 'ExtraProperty', 'ExtraGetter',
        'ExtraSetter', 'ExtraPropertyAddition', 'Transition', 'ArrayLength', 'TypedArrayLength',
        'StringLength', 'ClosureLength', 'ClosureName', 'Constant', 'Uncacheable',
    )

    _ANSWER_HANDLER_TABLES = (
        'Read', 'ReadOfTruth', 'ReadOfFurtherAnswer', 'ReadOfTruthOfFurtherAnswer',
        'ReadUnderNameOfField', 'ReadOfTruthUnderNameOfField',
        'ReadOfFurtherAnswerUnderNameOfField', 'ReadOfTruthOfFurtherAnswerUnderNameOfField',
    )
    _ANSWER_HANDLER_FORMS = (
        'OwnValueInStorage', 'ValueInStorageOfHolder', 'ValueInWordOfCage', 'OwnFieldInCell',
        'ExtraValueInCell', 'GetterInStorageOfHolder', 'OwnValueInCell', 'ExtraValueInStorage',
        'GetterInWordOfCage', 'OwnGetterInStorage', 'OwnGetterInCell', 'LengthOfTypedArray',
        'OwnNarrowReferenceInCell', 'OwnInt32InCell', 'OwnFieldInExtension', 'Nothing',
    )

    def _slot_handler_index(self, table, kind=None):
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT slot-handler ABI identity')
        if table not in self._SLOT_HANDLER_TABLES or kind is not None and kind not in self._SLOT_HANDLER_KINDS:
            raise NotImplementedError('unsupported AOT slot-handler table or kind')
        return self._SLOT_HANDLER_TABLES.index(table) * 28 + (self._SLOT_HANDLER_KINDS.index(kind) if kind is not None else 0)

    def slot_handler_instance_offset(self, table, kind=None):
        """Return the checked instance pointer-table offset, or one named entry."""
        return 0x278 + self._slot_handler_index(table, kind) * 8

    def _handler_offset(self, index):
        section = self.section('SlotHandlers')
        if len(section) != (14 + 8) * 28 * 4:
            raise BunFormatError('AOT slot-handler section has an invalid table extent')
        offsets = tuple(value for value, in struct.iter_unpack('<I', section))
        if any(value != 0xffffffff and value >= len(self.code) for value in offsets):
            raise BunFormatError('AOT slot-handler code offset is outside machine code')
        if any(value != 0xffffffff for table in range(14, 22)
               for value in offsets[table * 28 + 16:(table + 1) * 28]):
            raise BunFormatError('AOT answer-handler padding contains a non-absent stub')
        return None if offsets[index] == 0xffffffff else offsets[index]

    def slot_handler(self, table, kind):
        """Return the retained code offset, or None for an absent slot stub.

        AOTImageBuilder serializes fourteen slot tables followed by eight answer
        tables, all with 28 entries. Slot tables use Slot::Kind through
        Uncacheable; answer tables use sixteen SiteAnswers forms and twelve
        absent padding entries. The absent sentinel is UINT32_MAX, not zero.
        """
        return self._handler_offset(self._slot_handler_index(table, kind))

    def _answer_handler_index(self, table, form=None):
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT answer-handler ABI identity')
        if table not in self._ANSWER_HANDLER_TABLES or form is not None and form not in self._ANSWER_HANDLER_FORMS:
            raise NotImplementedError('unsupported AOT answer-handler table or form')
        table_index = self._ANSWER_HANDLER_TABLES.index(table)
        # SiteAnswers::bitsOf encodes the form relative to the most common
        # one: OwnValueInStorage for Read, OwnFieldInCell for ReadUnderNameOfField.
        # Further-answer tables change the target stub's count, not this index.
        bits = self._ANSWER_HANDLER_FORMS.index(form) ^ (3 if table_index >= 4 else 0) if form is not None else 0
        return (14 + table_index) * 28 + bits

    def answer_handler_instance_offset(self, table, form=None):
        """Return an answer-table pointer offset or its named form's entry."""
        return 0x278 + self._answer_handler_index(table, form) * 8

    def answer_handler(self, table, form):
        """Return a retained site-answer handler by semantic form, or None.

        Form names belong to SiteAnswers, independently of Slot::Kind. The
        same form may use a different physical index in a field-name table.
        """
        if form is None:
            raise NotImplementedError('unsupported AOT answer-handler form')
        return self._handler_offset(self._answer_handler_index(table, form))

    def builtin_cell(self, number):
        """Decode an index in ProgramTables.builtinCells, not a builtin ID."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT builtin-cell ABI identity')
        self._index(number, self.table_count('builtinCells'), 'builtin cell')
        encoded = self._u32(self.table('builtinCells'), number * 4, 'builtin cell')
        kind, builtin = encoded >> 24, encoded & 0xffffff
        if kind > 3 or builtin >= 65533:
            raise BunFormatError('AOT builtin-cell key has an invalid kind or ID')
        return dict(number=number, encoded=encoded,
                    kind=('object', 'getter', 'setter', 'value')[kind], builtin=builtin)

    def global_binding(self, number):
        """Decode one retained global name and its lookup/store flags.

        ProgramTables.globalBindings contains names, independently of the
        current 24-byte GlobalBinding cache records in an Instance.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT global-binding ABI identity')
        count = self.table_count('globalBindings')
        if count != self.instance_layout()['number_of_global_bindings']:
            raise BunFormatError('AOT global-binding names do not match the instance row count')
        self._index(number, count, 'global binding')
        encoded = self._u32(self.table('globalBindings'), number * 4, 'global binding')
        name_number = encoded & 0x0fffffff
        kind = self.identifier_kind(name_number)
        return dict(number=number, encoded=encoded, name_number=name_number,
                    name=self.string_header(name_number), identifier_kind=kind,
                    sees_script_bindings=bool(encoded & (1 << 31)),
                    stored_by_name=bool(encoded & (1 << 30)),
                    for_typeof=bool(encoded & (1 << 29)),
                    stored_through_binding=bool(encoded & (1 << 28)))

    def builtin_member_policy(self):
        """Return the four retained policy groups, preserving their own ordering.

        Constants are sorted by (holder, member), and opened names are pairs;
        neither group is an ordinary sorted list of encoded words.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT builtin-member ABI identity')
        words = tuple(x[0] for x in struct.iter_unpack('<I',
            self.table('constantAndUnlockedBuiltinMembers')))
        groups = [[], [], [], []]
        previous = -1
        for word in words:
            kind = word >> 30
            if kind < previous:
                raise BunFormatError('AOT builtin-member policy groups are out of order')
            previous = kind
            groups[kind].append(word & 0x3fffffff)
        for group in groups[:3]:
            if any(number >= 65533 for number in group) or len(set(group)) != len(group):
                raise BunFormatError('AOT builtin-member policy has invalid or duplicate IDs')
        if groups[2] != sorted(groups[2]) or len(groups[3]) % 2:
            raise BunFormatError('AOT builtin-member policy has unordered unlocks or incomplete names')
        opened = tuple(zip(groups[3][::2], groups[3][1::2]))
        if any(holder >= 65533 for holder, _ in opened) or len(set(opened)) != len(opened):
            raise BunFormatError('AOT opened-name policy has invalid or duplicate holders/names')
        return dict(constants=tuple(groups[0]), asked_by_byte=tuple(groups[1]),
                    unlocked=tuple(groups[2]), opened_names=opened)

    def closure_request(self, request):
        """Decode a checked ClosureRequest passed to NewClosureSlow."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT closure-request ABI identity')
        self._index(request, 1 << 64, 'closure request')
        number = request & ((1 << 22) - 1)
        slim = bool(request & (1 << 31))
        executable = request >> 24 & 127
        allocation = request >> 32 & 0xffffff
        count = request >> 56 & 31
        if request & ((3 << 22) | (7 << 61)) or count > (8 if slim else 2):
            raise BunFormatError('AOT closure request has invalid flags or capture count')
        if slim and (executable > 1 or allocation):
            raise BunFormatError('AOT slim-closure request has invalid kind or allocation')
        self._index(number, self.closure_end - self.closure_first, 'closure request number')
        return dict(closure_number=number, captures=count, slim=slim,
                    executable=executable, allocation=allocation)

    def recorded_options(self):
        """Decode the retained options used directly by Instance::options()."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT recorded-options ABI identity')
        features, validates, omits_source, architecture, reference_width, admitted, image_form, verifies, reserved = self._unpack(
            '<Q8B', self.image, 80, 'recorded options')
        if (validates > 1 or omits_source > 1 or architecture > 1 or reference_width > 1
                or admitted & ~3 or image_form > 1 or verifies > 1 or reserved):
            raise BunFormatError('AOT recorded options contain invalid flags or enums')
        return dict(target_features=features, validates=bool(validates),
                    omits_function_source=bool(omits_source),
                    architecture=('arm64', 'x86_64')[architecture],
                    reference_width=('wide', 'narrow')[reference_width],
                    admitted_code=tuple(name for bit, name in enumerate(('inspector', 'replaced_builtins'))
                                        if admitted & (1 << bit)),
                    image_form=('absolute', 'position_independent')[image_form],
                    verifies_fast_path_answers=bool(verifies))

    def runtime_operation_offset(self, name):
        """Return a known operation's runtime-table byte offset for this ABI."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT runtime-operation schema identity')
        if name not in self._RUNTIME_OPERATIONS:
            raise NotImplementedError(f'AOT runtime operation {name!r} has no decoded schema entry')
        return self._RUNTIME_OPERATIONS[name] * 8

    def instance_layout(self):
        """Return checked x86-64 instance-region offsets from InstanceSizes."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT instance-layout ABI identity')
        statics, strings, globals_, sites, methods = self._unpack(
            '<5I', self._program, 8, 'instance sizes')
        if len(self.section('NamesOfSites')) != sites * 2:
            raise BunFormatError('AOT site names do not match the instance site range')
        up = lambda value, alignment: (value + alignment - 1) & -alignment
        global_base = up(384 * 1024 + strings * 4, 8)
        method_base = up(global_base + globals_ * 24, 16384)
        site_base = method_base + up(methods, 16384)
        indices = up(site_base + sites * 16, 16384)
        reserved_statics = up(max(statics, 1), 65536)
        static_base = -(1024 * 1024 + reserved_statics)
        card_bytes = reserved_statics >> 8
        return dict(statics=static_base, size_of_statics=statics,
                    cards=static_base - card_bytes, size_of_cards=card_bytes, card_shift=8,
                    string_cells=384 * 1024,
                    builtin_cells_pointer=-24, slim_closure_headers=(0x40, 0x48), closure_cells=0x50,
                    single_character_strings=0x58, number_of_single_character_strings=256,
                    number_tag=0x60, not_undefined_or_null_mask=-0x28,
                    loop_poll_page=-0x100000, loop_poll_size=7, loop_poll_word_size=4,
                    loop_poll_frameless_offset=4, loop_poll_owed_error_offset=8,
                    program_tables=0x1a78, program_identifiers=0x1a80,
                    size_of_program_identifiers=0x1a88, identifier_header_size=24,
                    closure_fact_numbers=0x1ae0, closure_facts=0x1b08,
                    global_bindings=global_base, number_of_global_bindings=globals_,
                    global_binding_size=24, method_table=method_base,
                    site_caches=site_base, site_answer_indices=indices,
                    number_of_sites=sites, end=up(indices + sites * 2, 16384))

    def array_profile_layout(self):
        """Decode the typed ArrayAllocationProfile/last-array statics spans.

        The checked StaticsLayoutBuilder emits all 8-byte profiles together,
        followed immediately by their equal-sized last-array span. That span
        is the first unmerged staticsClearedEachCollection range; the retained
        distance is also its size. Other cleared ranges follow it. Zero
        distance represents an image with no array allocation profiles.
        """
        layout = self.instance_layout()
        data = self.table('staticsLayout')
        if len(data) != 4:
            raise BunFormatError('AOT statics layout requires exactly one record')
        distance = self._u32(data, 0, 'array-profile distance')
        cleared = self.table('staticsClearedEachCollection')
        ranges = tuple(self._unpack('<II', cleared, at, 'cleared statics range')
                       for at in range(0, len(cleared), 8))
        previous = 0
        for offset, size in ranges:
            if (offset % 8 or size % 8 or not size or offset < previous
                    or offset > layout['size_of_statics']
                    or size > layout['size_of_statics'] - offset):
                raise BunFormatError('AOT cleared statics ranges are invalid or overlapping')
            previous = offset + size
        if not distance:
            return None
        if distance % 8 or not ranges:
            raise BunFormatError('AOT array-profile distance has no aligned last-array span')
        last, size = ranges[0]
        if size != distance or last < distance:
            raise BunFormatError('AOT array-profile and last-array spans disagree')
        first = last - distance
        return dict(offset=first, instance_offset=layout['statics'] + first,
                    count=distance // 8, entry_size=8, size=distance,
                    last_arrays_offset=last,
                    last_arrays_instance_offset=layout['statics'] + last,
                    distance_to_last_array=distance)

    def site_number_from_instance_offset(self, offset):
        """Convert an index-of-site-answers byte displacement to its site number."""
        if not isinstance(offset, int) or isinstance(offset, bool):
            raise BunFormatError('AOT site selector offset is not an integer')
        layout = self.instance_layout()
        relative = offset - layout['site_answer_indices']
        if relative < 0 or relative % 2:
            raise BunFormatError('AOT site selector has an invalid instance offset')
        number = relative // 2
        self._index(number, layout['number_of_sites'], 'site selector')
        return number

    def site_identifier(self, number):
        """Read a site's identifier number, including the three-word escape."""
        data = self.section('NamesOfSites')
        if len(data) % 2:
            raise BunFormatError('AOT site-name section has an incomplete word')
        self._index(number, len(data) // 2, 'site name')
        identifier = self._unpack('<H', data, number * 2, 'site name')[0]
        if identifier == 0xffff:
            identifier = self._u32(data, number * 2 + 2, 'escaped site name')
            if identifier < 0xffff:
                raise BunFormatError('AOT escaped site name is not canonical')
        return identifier

    def site_name(self, number):
        """Return a site's materialized name, or None when no name is stored."""
        identifier = self.site_identifier(number)
        return self.string_header(identifier) if identifier else None

    def section(self, name):
        """Return the immutable bytes of an image section."""
        return self._sections[name]

    def section_offset(self, name):
        """Return the checked section offset relative to the image header."""
        return self._section_offsets[name]

    def table(self, name):
        """Return a checked immutable program table with the documented record size."""
        return self._tables[name]

    def table_count(self, name):
        return len(self.table(name)) // self.TABLES[name][1]

    def string_header(self, number):
        """Decode a materialized StringImpl header; absent text stays unavailable."""
        headers = self.section('StringHeaders')
        self._index(number, len(headers) // 24, 'string header')
        refcount, length, pointer, flags, unused = self._unpack(
            '<IIQII', headers, number * 24, 'string header')
        if not pointer:
            return None
        if unused or not flags & 0x80:
            raise BunFormatError('AOT materialized string header has invalid flags')
        text_base = self.address + self._section_offsets['Text']
        offset = pointer - text_base
        width = 1 if flags & 4 else 2
        raw = self._slice(self.section('Text'), offset, length * width, 'string text')
        try:
            return bytes(raw).decode('latin1' if width == 1 else 'utf-16-le')
        except UnicodeDecodeError as exc:
            raise BunFormatError('AOT string contains invalid UTF-16') from exc

    def string_constant(self, number):
        """Decode one string-cell constant without confusing it with a header ID.

        ImageText::stringConstant indexes a prefix of StringConstants; its
        trailing words are hashes of placed constants. Header, placed Latin-1
        and listed Latin-1/UTF-16 forms are supported. Encoded text stays
        explicitly unavailable until its separate codec is implemented.
        """
        self.identifier_count()  # Checked absolute-image ABI and header tail.
        data = self.section('StringConstants')
        placed = self._u32(self.image, 0x23c, 'placed string count')
        if len(data) % 4 or placed > len(data) // 4:
            raise BunFormatError('AOT string constants have an invalid word or hash extent')
        count = len(data) // 4 - placed
        if placed > count:
            raise BunFormatError('AOT placed string hashes exceed their constant prefix')
        self._index(number, count, 'string constant')
        word = self._u32(data, number * 4, 'string constant')
        if number < placed:
            offset, length, width = word >> 7, word & 127, 1
            if length < 2:
                raise BunFormatError('AOT placed string has an invalid encoded length')
        else:
            if not word:
                return None
            index = word & 0xffffff
            if not word & (1 << 27):
                headers = self._u32(self.image, 0x230, 'string header count')
                self._index(index, headers, 'string constant header')
                length = self._u32(self.section('StringHeaders'), index * 24 + 4, 'string header length')
                if not length:
                    return ''
                value = self.string_header(index)
                if value is None:
                    raise BunFormatError('AOT string constant names an absent nonempty header')
                return value
            if word & (1 << 31):
                if not word & (1 << 29):
                    raise NotImplementedError('AOT coded string constants are not decoded')
                self._index(index, placed, 'placed string reference')
                packed = self._u32(data, index * 4, 'placed string')
                offset, length = packed >> 7, packed & 127
                if length < 2:
                    raise BunFormatError('AOT placed string has an invalid encoded length')
            else:
                listed = self.section('LongStrings')
                if len(listed) % 4:
                    raise BunFormatError('AOT listed string table has an incomplete word')
                first = self._u32(listed, index * 4, 'listed string')
                offset, length = first >> 8, first & 255
                if not length:
                    offset, length = self._unpack('<II', listed, index * 4 + 4, 'long listed string')
            width = 2 if word & (1 << 24) else 1
        raw = self._slice(self.section('Text'), offset, length * width, 'string constant text')
        try:
            return bytes(raw).decode('latin1' if width == 1 else 'utf-16-le')
        except UnicodeDecodeError as exc:
            raise BunFormatError('AOT string constant contains invalid UTF-16') from exc

    def closure_cell_number(self, number):
        """Decode the sparse singleton-cell index for a closure number.

        Zero means that the image gives this closure no cached cell. Closure
        numbers, function IDs, and cell indices remain separate namespaces.
        """
        count = self.closure_end - self.closure_first
        self._index(number, count, 'closure-cell number')
        table = self.table('closureCells')
        groups = (count + 31) // 32
        words = len(table) // 4
        cells = self._u32(self._program, 48, 'closure-cell count')
        if not self._closure_cells_checked:
            self._slice(table, 0, groups * 8, 'closure-cell groups')
            for group in range(groups):
                present, first = self._unpack('<II', table, group * 8, 'closure-cell group')
                if group == groups - 1 and count % 32 and present >> (count % 32):
                    raise BunFormatError('AOT closure-cell group names an absent closure')
                populated = present.bit_count()
                if not populated:
                    continue
                if first & 0x80000000:
                    at = first & 0x7fffffff
                    if at > words or populated > words - at:
                        raise BunFormatError('AOT listed closure-cell numbers exceed their table')
                    values = self._unpack(f'<{populated}I', table, at * 4, 'listed closure-cell numbers')
                    if any(value >= cells for value in values):
                        raise BunFormatError('AOT closure-cell index exceeds the instance cell table')
                elif first + populated > cells:
                    raise BunFormatError('AOT closure-cell sequence exceeds the instance cell table')
            self._closure_cells_checked = True
        present, first = self._unpack('<II', table, number // 32 * 8, 'closure-cell group')
        bit = 1 << (number % 32)
        if not present & bit:
            return 0
        rank = (present & (bit - 1)).bit_count()
        if first & 0x80000000:
            return self._u32(table, ((first & 0x7fffffff) + rank) * 4, 'listed closure-cell number')
        return first + rank

    def closure_facts(self, number):
        """Decode retained kind, parameter length, and capture counts."""
        count = self.closure_end - self.closure_first
        self._index(number, count, 'closure facts')
        if self.table_count('closureFactNumbers') != count:
            raise BunFormatError('AOT closure facts do not cover the closure range')
        fact = self._unpack('<H', self.table('closureFactNumbers'), number * 2, 'closure fact number')[0]
        self._index(fact, self.table_count('closureFacts'), 'closure fact record')
        kind, length, captures = self._unpack('<HBB', self.table('closureFacts'), fact * 4, 'closure facts')
        accessor, callable_ = kind >> 9 & 3, kind >> 12 & 3
        if accessor == 3 or callable_ == 3:
            raise BunFormatError('AOT closure kind has an invalid accessor or callable kind')
        references, capture_count = captures & 15, captures >> 4
        if length == 255 or captures == 255:
            if self._large_closure_counts is None:
                large, previous = {}, -1
                data = self.table('functionsWithLargeCounts')
                for at in range(0, len(data), 7):
                    function = int.from_bytes(data[at:at + 3], 'little')
                    if not previous < function < self.closure_end or function < self.closure_first:
                        raise BunFormatError('AOT large closure counts have invalid function references')
                    previous = function
                    refs, captured, full_length = self._unpack('<BBH', data, at + 3, 'large closure counts')
                    large[function] = refs, captured, full_length
                self._large_closure_counts = large
            full = self._large_closure_counts.get(self.closure_first + number)
            if full is None:
                raise BunFormatError('AOT closure facts omit their large counts')
            if captures == 255:
                references, capture_count = full[:2]
            if length == 255:
                length = full[2]
        result = dict(number=number, function_id=self.closure_first + number, fact_number=fact,
                      kind_bits=kind, length=length, captures=capture_count, capture_references=references,
                      callable_kind=('plain', 'arrow', 'method')[callable_],
                      accessor_kind=('method', 'getter', 'setter')[accessor])
        for bit, name in ((0, 'closures_get_only_listed_names'), (1, 'prototype_property_stays_as_made'),
                          (2, 'is_of_runtime_function'), (3, 'is_slim'), (4, 'is_async'),
                          (5, 'is_generator'), (6, 'takes_new_target'), (7, 'is_common_js_module'),
                          (8, 'is_in_runtime_module'), (11, 'is_constructor'),
                          (14, 'is_derived_constructor'), (15, 'has_inferred_name')):
            result[name] = bool(kind & (1 << bit))
        return result

    def record_layout(self, shape):
        """Return an object layout. Environment shapes use a different record format."""
        self._index(shape, self.shape_count + 1, 'layout shape')
        if shape >= self.first_environment_shape:
            raise NotImplementedError('AOT environment shapes are not object layouts')
        offset = self._u32(self.table('layouts'), shape * 4, 'layout offset')
        if not offset:
            return None
        flags, index, stored_shape, size, count, operands, orders, references, order_offset = self._unpack(
            '<IIIIHHIiI', self._program, offset, 'object layout')
        kind = flags & 15
        if (kind not in (0, 1, 2, 6, 7) or stored_shape != shape
                or index >= self.layout_index_count or size < 16 or size % 8):
            raise BunFormatError('AOT object layout has invalid kind, identity or size')
        self._slice(self._program, offset + 32, count * 12 + operands * 4, 'layout fields')
        fields = []
        names = set()
        for field_index in range(count):
            name_and_flags, field_flags, type_number, slot = self._unpack(
                '<IHHI', self._program, offset + 32 + field_index * 12, 'layout field')
            name = name_and_flags & 0xffffff
            representation, slot_offset = slot >> 24, slot & 0xffffff
            if (name and name in names) or representation >= len(self.SLOT_NAMES):
                raise BunFormatError('AOT layout field has a duplicate name or invalid slot')
            names.add(name)
            text = self.string_header(name) if name else None
            # Out-of-line, deferred and special slots do not refer to an inline
            # JSValue. Consumers must check representation before using offsets.
            if representation == 0 and not field_flags & 2 and slot_offset + 8 > size:
                raise BunFormatError('AOT inline field exceeds its allocated object')
            fields.append(dict(index=field_index, name=text, name_number=name,
                birth_flags=name_and_flags >> 24,
                attributes=(field_flags & 0x7800) >> 10, flags=field_flags,
                type_number=type_number, offset=slot_offset,
                representation=self.SLOT_NAMES[representation], slot=slot))
        return dict(shape=shape, index=index, kind=self.LAYOUT_KINDS[kind], size=size,
            flags=flags, offset=offset, fields=tuple(fields), orders=orders,
            order_offset=order_offset, references_offset=references)

    def key_order(self, shape, order_number):
        """Return a retained KeyOrderData entry sequence, or None if omitted.

        Entries may position extra properties as well as fields. The object's
        order word selects how many entries are active; consumers must apply
        that count and distinguish field indices from extra-key markers.
        """
        layout = self.record_layout(shape)
        if layout is None:
            return None
        self._index(order_number, layout['orders'], 'key-order number')
        directory = 68 + 103 * 8
        start = layout['order_offset']
        if start < directory or start % 4:
            raise BunFormatError('AOT key-order directory has an invalid offset')
        self._slice(self._program, start, layout['orders'] * 4, 'key-order directory')
        offset = self._u32(self._program, start + order_number * 4, 'key-order offset')
        if not offset:
            return None
        if offset < directory or offset % 2:
            raise BunFormatError('AOT key-order record has an invalid offset')
        count = self._unpack('<H', self._program, offset, 'key-order length')[0]
        entries = self._unpack(f'<{count}H', self._program, offset + 2, 'key-order entries')
        if 65535 in entries:
            raise BunFormatError('AOT key-order entry exceeds its encoded range')
        return entries

    def identifier_count(self):
        """Return the identifier prefix count for the checked absolute-image ABI.

        ImageHeader's ABI-dependent tail follows 651 runtime-entry bits and
        twenty stub-frame return sites. The Identifiers section then holds
        this many kind bytes, padding to four bytes, and optional eight-byte
        ImageOtherIdentifier records. Its whole byte length is not the count.
        Instance::sizeOfProgramIdentifiers is this count times the 24-byte
        UniquedStringImpl header size; programIdentifiers points at StringHeaders.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT identifier-count ABI identity')
        if self.recorded_options()['image_form'] != 'absolute':
            raise NotImplementedError('unsupported AOT identifier-header image form')
        if self._identifier_count is None:
            # 380-byte fixed prefix + ceil(651/32)*4 + 20*4 + stub-count word.
            numbers_offset, header_end = 0x224, 0x240
            self._slice(self.image, 0, header_end, 'ABI image header')
            if any(self.section_offset(name) < header_end for name in self.SECTION_NAMES):
                raise BunFormatError('AOT section overlaps the ABI image-header tail')
            shapes, closures, count, headers = self._unpack(
                '<4I', self.image, numbers_offset, 'image number ranges')
            if shapes != self.shape_count or closures != self.closure_end - self.closure_first:
                raise BunFormatError('AOT image number ranges disagree with program tables')
            data_size = len(self.section('Identifiers'))
            other_offset = (count + 3) & ~3
            if (count > headers or headers > len(self.section('StringHeaders')) // 24
                    or other_offset > data_size or (data_size - other_offset) % 8):
                raise BunFormatError('AOT identifier prefix or auxiliary table has an invalid extent')
            self._identifier_count = count
        return self._identifier_count

    def identifier_kind(self, number):
        """Return the retained PropertyKeyKind for an image identifier."""
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT identifier-kind ABI identity')
        data = self.section('Identifiers')
        self._index(number, self.identifier_count(), 'identifier kind')
        kinds = ('text', 'engine_private_name', 'private_name', 'well_known_symbol',
                 'created_symbol', 'module_private_name', 'registered_symbol')
        kind = data[number] & 7
        if kind >= len(kinds):
            raise BunFormatError('AOT identifier has an invalid property-key kind')
        return kinds[kind]

    def field_for_name(self, shape, name_number):
        """Join a compiled field-table lookup to its retained object field.

        Names without a table column and absent fields return None. The result
        contains the record fields plus table_entry, table_form, table_operand,
        table_index, and table_record_flags. These are distinct representations:
        a consumer interpreting a fast table load must check its form/operand
        against the record's storage representation and offset.
        """
        self._index(shape, self.shape_count + 1, 'field-table shape')
        self._index(name_number, 1 << 32, 'field-table name')
        if not shape:
            raise BunFormatError('AOT field-table shape zero has no row')
        if shape >= self.first_environment_shape:
            raise NotImplementedError('AOT environment shapes have no field-table row')
        if self._field_table_dimensions is None:
            rows, columns = self._unpack('<II', self._program, 40, 'field-table dimensions')
            words = self.table_count('fieldTable')
            count = self.table_count('fieldRecordIndices')
            if (not self.first_environment_shape or rows != self.first_environment_shape - 1
                    or columns > 65536 or rows > words or count != words - rows):
                raise BunFormatError('AOT field-table dimensions do not match its records')
            row_data = self.table('fieldTable')[:rows * 4]
            for (row,) in struct.iter_unpack('<I', row_data):
                if row > count or columns > count - row:
                    raise BunFormatError('AOT field-table row exceeds its entries')
            self._field_table_dimensions = rows, columns
        rows, columns = self._field_table_dimensions
        if not 0 < name_number < columns:
            return None
        row = self._u32(self.table('fieldTable'), (rows - shape) * 4, 'field-table row')
        index = row + name_number
        entry = self._u32(self.table('fieldTable'), (rows + index) * 4, 'field-table entry')
        layout = self.record_layout(shape)
        fields = layout['fields'] if layout else ()
        if entry >> 16 != name_number:
            if any(field['name_number'] == name_number for field in fields):
                raise BunFormatError('AOT field-table entry omits a retained field')
            return None
        record = self._unpack('<H', self.table('fieldRecordIndices'), index * 2,
                              'field-table record index')[0]
        field_index = record & 0x1fff
        self._index(field_index, len(fields), 'field-table record')
        field = fields[field_index]
        if field['name_number'] != name_number:
            raise BunFormatError('AOT field-table entry and record names disagree')
        forms = ('inline_value', 'inline_int32', 'inline_narrow_cell', 'out_of_line_value', 'field')
        form = entry >> 13 & 7
        if form >= len(forms):
            raise BunFormatError('AOT field-table entry has an invalid form')
        return dict(field, table_entry=entry, table_form=forms[form],
                    table_operand=entry & 0x1fff, table_index=index,
                    table_record_flags=record & 0xe000)

    def environment_layout(self, shape):
        """Decode the EnvironmentData format used by environment-like shapes.

        Closure records share this format but retain their distinct kind. A
        consumer that needs a lexical environment must check that kind itself.
        Variable slots keep their encoded representation; only JSValue slots
        are interpreted as inline eight-byte values here.
        """
        self._index(shape, self.shape_count + 1, 'environment shape')
        if shape < self.first_environment_shape:
            raise NotImplementedError('AOT object shapes are not environment layouts')
        offset = self._u32(self.table('layouts'), shape * 4, 'environment offset')
        if not offset:
            return None
        kind_module, index, stored_shape, name, size, count, references = self._unpack(
            '<6Ii', self._program, offset, 'environment layout')
        kind, module_after_none = kind_module & 255, kind_module >> 8
        if (kind not in (3, 4, 5) or stored_shape != shape or index >= self.layout_index_count
                or (size < 8 and kind != 4) or size % 8 or module_after_none > self.table_count('modules')):
            raise BunFormatError('AOT environment layout has invalid kind, identity, module or size')
        self._slice(self._program, offset + 28, count * 8, 'environment variables')
        if references:
            start = offset + references
            counts = self._unpack('<3I', self._program, start, 'environment reference counts')
            self._slice(self._program, start, (3 + sum(counts)) * 4, 'environment references')
        variables = []
        for number in range(count):
            name_flags, slot = self._unpack('<II', self._program, offset + 28 + number * 8,
                                            'environment variable')
            name_number = None if name_flags == 0xffffffff else name_flags & 0x7fffffff
            representation, slot_offset = slot >> 24, slot & 0xffffff
            if representation >= len(self.SLOT_NAMES):
                raise BunFormatError('AOT environment variable has an invalid slot')
            if representation == 0 and (slot_offset < 8 or slot_offset + 8 > size):
                raise BunFormatError('AOT environment variable exceeds its allocated cell')
            variables.append(dict(index=number, name_number=name_number,
                name=None if name_number is None else self.string_header(name_number),
                is_module=name_flags != 0xffffffff and bool(name_flags & (1 << 31)),
                representation=self.SLOT_NAMES[representation], offset=slot_offset, slot=slot))
        return dict(shape=shape, index=index, kind=self.LAYOUT_KINDS[kind], size=size,
            module_after_none=module_after_none, name_number=name, name=self.string_header(name),
            offset=offset, variables=tuple(variables), references_offset=references)

    def allocation(self, row_index):
        self._index(row_index, self.table_count('allocationRows'), 'allocation row')
        row = self.table('allocationRows')[row_index * 6:row_index * 6 + 6]
        shape, form = int.from_bytes(row[:3], 'little'), int.from_bytes(row[3:], 'little')
        self._index(shape, self.shape_count + 1, 'allocation shape')
        self._index(form, self.table_count('allocationForms'), 'allocation form')
        data = self.table('allocationForms')[form * 10:form * 10 + 10]
        order, flags, low_size = self._unpack('<I3xBH', data, 0, 'allocation form')
        size = (((flags >> 2) << 16) | low_size) * 8
        if size < 16:
            raise BunFormatError('AOT allocation form is smaller than its object header')
        return dict(row=row_index, shape=shape, form=form, size=size, order_word=order,
                    born_unfinished=bool(flags & 1), constructed=bool(flags & 2))

    def stub_addresses(self):
        data = self.section('StubAddresses')
        if len(data) % 16:
            raise BunFormatError('AOT stub-address table has an incomplete record')
        result = []
        for key, offset, call_convention in struct.iter_unpack('<QII', data):
            if offset >= len(self.code) or call_convention not in (0, 1):
                raise BunFormatError('AOT stub address or call convention is invalid')
            result.append(dict(key=key, offset=offset, uses_call_convention=bool(call_convention),
                               **self.stub_key(key)))
        return tuple(result)

    def runtime_type(self, type_number):
        self._index(type_number, 1 << 16, 'field type')
        offset = type_number << self.type_shift
        primitives, flags, many, count, literals = self._unpack(
            '<HBBHH', self._program, offset, 'runtime type')
        if flags & ~7 or primitives & ~0x3fff:
            raise BunFormatError('AOT runtime type flags are invalid')
        optional_words = (4 if flags & 1 else 0) + bool(flags & 2) + bool(flags & 4)
        self._slice(self._program, offset + 8, count * 8 + (literals + optional_words) * 4, 'runtime type members')
        tests = []
        for at in range(offset + 8, offset + 8 + count * 8, 8):
            kind, first, last, unused, operand = self._unpack('<BBBBI', self._program, at, 'cell test')
            if kind >= len(self.CELL_TESTS) or unused:
                raise BunFormatError('AOT runtime cell test is invalid')
            if kind == 7:
                self._index(operand, self.closure_end - self.closure_first, 'closure test')
            tests.append(dict(kind=self.CELL_TESTS[kind], first_cell_type=first,
                              last_cell_type=last, operand=operand))
        if many != 255 and many > count:
            raise BunFormatError('AOT runtime type function-test count exceeds its tests')
        strings_at = offset + 8 + count * 8
        strings = tuple(self._u32(self._program, strings_at + j * 4, 'literal string') for j in range(literals))
        optional_at = strings_at + literals * 4
        integer_range = None
        if flags & 1:
            integer_range = self._unpack('<qq', self._program, optional_at, 'integer range')
            if integer_range[0] > integer_range[1]:
                raise BunFormatError('AOT integer type range is reversed')
        return dict(offset=offset, primitives=primitives, tests=tuple(tests),
                    literal_strings=strings, integer_range=integer_range, flags=flags)

    def source_function(self, function_id):
        self._index(function_id, self.table_count('functionRecordNumbers'), 'function')
        data = self.table('sourceFunctions')
        if not data or function_id < self.closure_first:
            return function_id
        index = function_id - self.closure_first
        base, position = self._unpack('<II', data, index // 32 * 8, 'source function group')
        entry = index % 32
        if position & 0x80000000:
            result = self._u32(data, ((position & 0x7fffffff) + entry) * 4, 'source function list')
        elif not entry:
            result = base
        else:
            word_index, bit = divmod(position, 32)
            bits = self._u32(data, word_index * 4, 'source function bitmap') & (0xffffffff << bit & 0xffffffff)
            left = entry
            while bits.bit_count() < left:
                left -= bits.bit_count()
                word_index += 1
                bits = self._u32(data, word_index * 4, 'source function bitmap')
            for _ in range(left - 1):
                bits &= bits - 1
            one = word_index * 32 + (bits & -bits).bit_length() - 1
            result = base + one - position - (entry - 1)
        self._index(result, self.table_count('functionRecordNumbers'), 'source function')
        return result

    def closure(self, number):
        """Resolve a closure number, not a FunctionID or an allocation row."""
        self._index(number, self.closure_end - self.closure_first, 'closure number')
        function_id = self.closure_first + number
        at = (function_id - self.omitted_closure_words) * 8
        word = self._unpack('<Q', self.section('ClosureWords'), at, 'closure word')[0]
        offset = word & 0xffffffff
        if (not word & (1 << 62) or ((word >> 32) & 0x3fffff) != number
                or not 0 < offset < len(self.code)):
            raise BunFormatError('AOT closure word has invalid identity or code offset')
        return dict(number=number, function_id=function_id, word=word, code_offset=offset,
            source_function=self.source_function(function_id), callable=not bool(word >> 63),
            parameters=15 - ((word >> 58) & 15))

    def functions(self):
        """Return compiled code entries with their FunctionIDs and source FunctionIDs."""
        if self._functions is not None:
            return self._functions
        count = self.function_count
        data, starts = self.section('Functions'), self.section('FunctionStarts')
        first, listed_count, recorded_count = self._unpack('<III', data, 0, 'function directory')
        if recorded_count != count:
            raise BunFormatError('AOT function directory count does not match the image')
        group_word = 3 + (count if first == 0xffffffff else (count + 1) // 2)
        list_word = group_word + (count + 31) // 32 * 3
        place_count = 0 if first == 0xffffffff else first
        numbers_at = (list_word + place_count) * 4
        expected = numbers_at + (listed_count * 3 + 3) // 4 * 4
        if len(data) != expected:
            raise BunFormatError('AOT function directory has invalid lists')
        starts_group_word = (count + 2) // 2
        self._slice(starts, 0, (starts_group_word + (count + 32) // 32) * 4, 'function starts')
        decoded_starts = []
        for index in range(count):
            group = self._u32(starts, (starts_group_word + index // 32) * 4, 'function start group')
            if group & 0x80000000:
                offset = self._u32(starts, (starts_group_word + (group & 0x7fffffff) + index % 32) * 4, 'wide function start')
            else:
                offset = group + self._unpack('<H', starts, index * 2, 'function step')[0]
            if offset > len(self.code) or (decoded_starts and offset <= decoded_starts[-1]):
                raise BunFormatError('AOT function starts are outside code or not increasing')
            decoded_starts.append(offset)
        functions_end = self._u32(self.image, 336, 'end of function code')
        if functions_end > len(self.code) or (decoded_starts and functions_end <= decoded_starts[-1]):
            raise BunFormatError('AOT function code end is outside code or before its last function')
        decoded_starts.append(functions_end)
        functions = []
        for index in range(count):
            mask, prior, side_base = self._unpack('<III', data, (group_word + index // 32 * 3) * 4, 'function group')
            entry = index % 32
            listed = (~mask & 0xffffffff) & ((1 << (entry + 1)) - 1)
            if not listed:
                raise BunFormatError('AOT function group omits its first number')
            number_index = prior + listed.bit_count() - 1
            self._index(number_index, listed_count, 'listed function number')
            number = int.from_bytes(data[numbers_at + number_index * 3:numbers_at + number_index * 3 + 3], 'little') + entry - (listed.bit_length() - 1)
            if first == 0xffffffff:
                side_offset = self._u32(data, (3 + index) * 4, 'function side-table offset')
            else:
                step = self._unpack('<H', data, 12 + index * 2, 'function side-table step')[0]
                if step & 0x8000:
                    self._index(step & 0x7fff, place_count, 'listed side-table position')
                    side_offset = self._u32(data, (list_word + (step & 0x7fff)) * 4, 'side-table position')
                else:
                    side_offset = side_base + step
            self._index(side_offset, len(self.section('SideTables')), 'function side-table offset')
            functions.append(dict(index=index, function_id=number,
                source_function=self.source_function(number), start=decoded_starts[index],
                end=decoded_starts[index + 1], side_table_offset=side_offset))
        self._functions = tuple(functions)
        self._function_starts = tuple(decoded_starts)
        return self._functions

    def prologue_checks(self, function_index):
        """Decode retained stack-poll call/resume pairs for one compiled function.

        Offsets are relative to the compiled-code region; the relative fields
        retain the exact Image::prologueCheckAt representation. Machine CALL
        and resume instruction boundaries remain the consumer's responsibility.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT prologue-check ABI identity')
        self._index(function_index, self.function_count, 'compiled function')
        functions = self.functions()
        function = functions[function_index]
        begin = function['side_table_offset']
        section = self.section('SideTables')
        if not hasattr(self, '_side_stream_ends'):
            starts = sorted({row['side_table_offset'] for row in functions})
            self._side_stream_ends = dict(zip(starts, starts[1:] + [len(section) - 8]))
        reader = _AotSideTableReader(self, begin, self._side_stream_ends[begin])
        flags = reader.next(0)
        if flags & 64:
            raise BunFormatError('AOT function side-table flags contain an unknown bit')
        if not flags & 8:
            return ()
        changes = reader.bounded_count(1)
        shift = 0
        for index in range(changes):
            byte = reader.next(2 if index == 0 else 3)
            if shift == 63 and byte > 1:
                raise BunFormatError('AOT frame-change varint exceeds uint64')
            if byte & 128:
                shift += 7
                if shift >= 64:
                    raise BunFormatError('AOT frame-change varint is unterminated')
            else:
                if shift and not byte:
                    raise BunFormatError('AOT frame-change varint is not canonical')
                shift = 0
        if shift:
            raise BunFormatError('AOT frame-change byte list ends inside a varint')
        if changes and reader.varint(4) >= 1 << 32:
            raise BunFormatError('AOT frame number exceeds uint32')
        if flags & 4:
            start, count = reader.varint(5, 6), reader.varint(7)
            words = len(self.section('FrameMaps')) // 4
            if start > words or count > words - start:
                raise BunFormatError('AOT frame-map range exceeds its section')
        if flags & 128:
            for _ in range(reader.bounded_count(37)):
                reader.next(13)
        head = reader.varint(14, 15)
        if not head & 2:
            return ()
        count = reader.bounded_count(16)
        size = function['end'] - function['start']
        if not count or count > size // 5:
            raise BunFormatError('AOT prologue-check count exceeds its function')
        checks, previous_end = [], 0
        for _ in range(count):
            call, resume = reader.varint(17, 18), reader.varint(19)
            if call < previous_end or call + 5 > size or resume >= size:
                raise BunFormatError('AOT prologue call/resume pair exceeds or overlaps its function')
            previous_end = call + 5
            checks.append(dict(function_index=function_index,
                call_offset=call, resume_offset=resume,
                call_code_offset=function['start'] + call,
                resume_code_offset=function['start'] + resume))
        return tuple(checks)

    def fault_site(self, offset):
        """Return the retained LoopPoll/NullCheck record at an exact code offset.

        The image owns the checkpoint stream and its prefix alphabets. The
        selected block is checked through its next checkpoint or final padding.
        Instruction length, opcode and runtime continuation remain consumer facts.
        """
        if self.compiler_identity != self._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported AOT fault-site ABI identity')
        self._index(offset, len(self.code), 'fault-site code offset')
        end = self._u32(self.image, 336, 'end of function code')
        if end > len(self.code):
            raise BunFormatError('AOT fault-site function extent exceeds machine code')
        if offset >= end or not self.section('FaultSites'):
            return None
        if not hasattr(self, '_fault_table'):
            self._fault_table = _AotFaultTable(self)
        return self._fault_table.at(offset)

    def function_at_code_offset(self, offset):
        self._index(offset, len(self.code), 'code offset')
        self.functions()
        index = bisect.bisect_right(self._function_starts, offset) - 1
        return self._functions[index] if 0 <= index < len(self._functions) else None


# ---------------------------------------------------------------------------
# ELF64 parsing (little-endian only)
# ---------------------------------------------------------------------------

class Elf64:
    """Minimal little-endian ELF64 reader: program headers, section headers,
    section names. Read-only; the writer works on a fresh byte buffer."""

    def __init__(self, data):
        if len(data) < 64:
            raise BunFormatError("file too small to be ELF64")
        if data[:4] != b"\x7fELF":
            raise BunFormatError("missing ELF magic")
        ei_class = data[4]
        ei_data = data[5]
        ei_version = data[6]
        ei_osabi = data[7]
        if ei_class != 2:
            # ELFCLASS32; we only handle 64-bit native Claude builds.
            raise NotImplementedError("only ELF64 is supported (native Claude is x64)")
        if ei_data != 1:
            raise NotImplementedError("only little-endian ELF is supported")
        if ei_version != 1:
            raise BunFormatError(f"unsupported ELF identification version {ei_version}")
        if ei_osabi not in (0, 3):  # ELFOSABI_NONE/SYSV or ELFOSABI_GNU
            raise NotImplementedError(
                f"only Linux-compatible ELF OSABI values are supported ({ei_osabi})")

        e_type = struct.unpack_from("<H", data, 16)[0]
        if e_type not in (2, 3):  # ET_EXEC or ET_DYN (PIE)
            raise NotImplementedError(f"unsupported ELF file type {e_type}")
        e_machine = struct.unpack_from("<H", data, 18)[0]
        if e_machine != ELF_EM_X86_64:
            raise NotImplementedError(
                f"only linux-x64 ELF is supported (e_machine=0x{e_machine:x})")
        e_version = struct.unpack_from("<I", data, 20)[0]
        if e_version != 1:
            raise BunFormatError(f"unsupported ELF header version {e_version}")

        self.data = _immutable_bytes(data, "binary")
        self.e_type = e_type
        self.e_entry = struct.unpack_from("<Q", data, 24)[0]
        self.e_phoff = struct.unpack_from("<Q", data, 32)[0]
        self.e_shoff = struct.unpack_from("<Q", data, 40)[0]
        self.e_ehsize = struct.unpack_from("<H", data, 52)[0]
        self.e_phentsize = struct.unpack_from("<H", data, 54)[0]
        self.e_phnum = struct.unpack_from("<H", data, 56)[0]
        self.e_shentsize = struct.unpack_from("<H", data, 58)[0]
        self.e_shnum = struct.unpack_from("<H", data, 60)[0]
        self.e_shstrndx = struct.unpack_from("<H", data, 62)[0]
        if self.e_ehsize < 64:
            raise BunFormatError("ELF header size is smaller than ELF64_Ehdr")
        self._read_sections()
        self._read_segments()

    def _read_sections(self):
        if self.e_shentsize < 64:
            raise BunFormatError("ELF section header entries too small")
        if self.e_shnum == 0:
            raise NotImplementedError("extended ELF section numbering is unsupported")
        table_end = self.e_shoff + self.e_shentsize * self.e_shnum
        if self.e_shoff <= 0 or table_end > len(self.data):
            raise BunFormatError("ELF section header table out of range")
        if self.e_shstrndx >= self.e_shnum:
            raise BunFormatError("ELF section name string table index out of range")

        self.sections = []
        for i in range(self.e_shnum):
            o = self.e_shoff + i * self.e_shentsize
            section = {
                "index": i,
                "name_off": struct.unpack_from("<I", self.data, o)[0],
                "type": struct.unpack_from("<I", self.data, o + 4)[0],
                "flags": struct.unpack_from("<Q", self.data, o + 8)[0],
                "vaddr": struct.unpack_from("<Q", self.data, o + 16)[0],
                "foff": struct.unpack_from("<Q", self.data, o + 24)[0],
                "size": struct.unpack_from("<Q", self.data, o + 32)[0],
                "addralign": struct.unpack_from("<Q", self.data, o + 48)[0],
                "hdr_off": o,
            }
            align = section["addralign"]
            if align not in (0, 1) and align & (align - 1):
                raise BunFormatError(
                    f"ELF section {i} sh_addralign is not a power of two")
            if (section["type"] != ELF_SHT_NOBITS and section["size"] > 0
                    and section["foff"] + section["size"] > len(self.data)):
                raise BunFormatError(f"ELF section {i} payload runs past end of file")
            self.sections.append(section)

        shstr = self.sections[self.e_shstrndx]
        if shstr["type"] == ELF_SHT_NOBITS:
            raise BunFormatError("ELF section name string table has no file payload")
        if shstr["foff"] + shstr["size"] > len(self.data):
            raise BunFormatError("ELF section name string table out of range")
        names = self.data[shstr["foff"]:shstr["foff"] + shstr["size"]]
        for s in self.sections:
            if s["name_off"] >= len(names):
                raise BunFormatError(
                    f"ELF section {s['index']} name offset is outside .shstrtab")
            end = names.find(b"\x00", s["name_off"])
            if end < 0:
                raise BunFormatError(
                    f"ELF section {s['index']} name is not NUL-terminated")
            try:
                s["name"] = names[s["name_off"]:end].decode("utf-8")
            except UnicodeDecodeError as exc:
                raise BunFormatError(
                    f"ELF section {s['index']} name is not valid UTF-8") from exc

    def _read_segments(self):
        if self.e_phentsize < 56:
            raise BunFormatError("ELF program header entries too small")
        if self.e_phnum == 0:
            raise BunFormatError("ELF has no program headers")
        table_end = self.e_phoff + self.e_phentsize * self.e_phnum
        if self.e_phoff <= 0 or table_end > len(self.data):
            raise BunFormatError("ELF program header table out of range")
        self.segments = []
        for i in range(self.e_phnum):
            o = self.e_phoff + i * self.e_phentsize
            segment = {
                "index": i,
                "type": struct.unpack_from("<I", self.data, o)[0],
                "flags": struct.unpack_from("<I", self.data, o + 4)[0],
                "foff": struct.unpack_from("<Q", self.data, o + 8)[0],
                "vaddr": struct.unpack_from("<Q", self.data, o + 16)[0],
                "filesz": struct.unpack_from("<Q", self.data, o + 32)[0],
                "memsz": struct.unpack_from("<Q", self.data, o + 40)[0],
                "align": struct.unpack_from("<Q", self.data, o + 48)[0],
                "hdr_off": o,
            }
            if segment["filesz"] > 0 and segment["foff"] + segment["filesz"] > len(self.data):
                raise BunFormatError(f"ELF segment {i} payload runs past end of file")
            if segment["type"] == ELF_PT_LOAD:
                if segment["filesz"] > segment["memsz"]:
                    raise BunFormatError(f"PT_LOAD segment {i} has p_filesz > p_memsz")
                align = segment["align"]
                if align not in (0, 1) and align & (align - 1):
                    raise BunFormatError(f"PT_LOAD segment {i} p_align is not a power of two")
                if align not in (0, 1) and (segment["foff"] - segment["vaddr"]) % align:
                    raise BunFormatError(
                        f"PT_LOAD segment {i} violates p_offset/p_vaddr congruence")
            self.segments.append(segment)

    def virtual_file_offset(self, address, size, *, flags=None):
        """Map one virtual range through unique file-backed PT_LOAD data.

        Partial intersecting loads are ambiguous too. Requested permissions
        are exact, so consumers can require read-only data or executable code.
        """
        if (type(address) is not int or type(size) is not int or address < 0
                or size <= 0 or address + size > 1 << 64):
            raise BunFormatError("ELF virtual range has an invalid address or size")
        loads = [segment for segment in self.segments
                 if segment["type"] == ELF_PT_LOAD
                 and address < segment["vaddr"] + segment["memsz"]
                 and segment["vaddr"] < address + size]
        if len(loads) != 1:
            raise BunFormatError("ELF virtual range has no unique load mapping")
        segment = loads[0]
        delta = address - segment["vaddr"]
        if delta < 0 or size > segment["filesz"] - delta:
            raise BunFormatError("ELF virtual range is not fully file-backed")
        if flags is not None and segment["flags"] != flags:
            raise BunFormatError("ELF virtual range has unsupported load permissions")
        return segment["foff"] + delta

    def virtual_bytes(self, address, size, *, flags=None):
        """Return a read-only view of a checked virtual range in this ELF."""
        offset = self.virtual_file_offset(address, size, flags=flags)
        return memoryview(self.data)[offset:offset + size]

    def section(self, name):
        for s in self.sections:
            if s["name"] == name:
                return s
        return None


def _detect_non_elf_format(data):
    """Return a human label if this is a recognizably non-ELF executable, else None.
    Used to give a precise NotImplementedError instead of a vague parse failure."""
    if data[:4] == b"MZ\x90\x00" or data[:2] == b"MZ":
        return "PE/COFF (Windows)"
    macho_magics = {
        b"\xcf\xfa\xed\xfe",  # MH_MAGIC_64 (LE)
        b"\xce\xfa\xed\xfe",  # MH_MAGIC (LE)
        b"\xca\xfe\xba\xbe",  # FAT_MAGIC
        b"\xbe\xba\xfe\xca",  # FAT_MAGIC swapped
    }
    if data[:4] in macho_magics:
        return "Mach-O (macOS)"
    return None


# ---------------------------------------------------------------------------
# Bun blob parsing
# ---------------------------------------------------------------------------

def _detect_module_struct_size(modules_table_len):
    """Bun's module table is N records of either 36 or 52 bytes. Return the
    candidate size when only one divides the table length; return None when
    both divide (callers must validate both complete record interpretations) or
    neither does. Silent fallback ("just pick 52") would patch the wrong field offsets
    for a 36-byte build and look superficially fine, so we refuse it here.
    """
    div52 = (modules_table_len % 52) == 0
    div36 = (modules_table_len % 36) == 0
    if div52 and not div36:
        return 52
    if div36 and not div52:
        return 36
    return None  # ambiguous (both divide) or impossible (neither divides)




# ---------------------------------------------------------------------------
# PE32+ AMD64: last-section surgery, no third-party dependencies.
# See Microsoft PE/COFF specification (PE Format, Windows SDK).
# ---------------------------------------------------------------------------

def _align_up(value, alignment):
    return (value + alignment - 1) & -alignment


class Pe64:
    """Bounded PE32+ reader. Patch support is deliberately last-.bun-section only.

    RVAs, file positions and logical Bun payload sizes remain distinct. Other
    sections need not have unique names; only .bun must be unique. A certificate
    is validated as a bounded table, not authenticated. Editing strips that table;
    no-op writing preserves every byte. Arbitrary overlays are not guessed at.
    """

    def __init__(self, data):
        self.data = _immutable_bytes(data, "binary")
        data = self.data
        def require(offset, size, label):
            if offset < 0 or size < 0 or offset + size > len(data):
                raise BunFormatError(f"PE {label} is outside the file")
        require(0, 64, "DOS header")
        if data[:2] != b"MZ":
            raise BunFormatError("missing PE DOS magic")
        self.pe_off = struct.unpack_from("<I", data, 60)[0]
        if self.pe_off < 64:
            raise BunFormatError("PE signature overlaps DOS header")
        require(self.pe_off, 24, "COFF header")
        if data[self.pe_off:self.pe_off + 4] != b"PE\0\0":
            raise BunFormatError("missing PE signature")
        self.coff_off = self.pe_off + 4
        machine, count, _timestamp, symbols, symbol_count, optional_size, flags = (
            struct.unpack_from("<HHIIIHH", data, self.coff_off))
        self.machine = machine
        self.number_of_sections = count
        self.optional_size = optional_size
        self.characteristics = flags
        self.pointer_to_symbol_table = symbols
        self.number_of_symbols = symbol_count
        if machine != PE_MACHINE_AMD64:
            raise NotImplementedError("PE support requires AMD64 machine 0x8664")
        if not 1 <= count <= 96:
            raise BunFormatError("PE section count must be in 1..96")
        if not flags & 2 or flags & 0x2000:
            raise NotImplementedError("PE support requires an executable, not a DLL")
        if symbols or symbol_count:
            raise NotImplementedError("PE COFF symbol tables are not supported")
        self.optional_off = self.coff_off + 20
        require(self.optional_off, optional_size, "optional header")
        if optional_size < 112:
            raise BunFormatError("PE32+ optional header is too small")
        o = self.optional_off
        self.optional_magic = struct.unpack_from("<H", data, o)[0]
        if self.optional_magic != PE32_PLUS_MAGIC:
            raise NotImplementedError("only PE32+ is supported")
        self.image_base = struct.unpack_from("<Q", data, o + 24)[0]
        if self.image_base % 65536:
            raise BunFormatError("PE ImageBase is not 64-KiB aligned")
        self.section_alignment, self.file_alignment = struct.unpack_from("<II", data, o + 32)
        sa, fa = self.section_alignment, self.file_alignment
        if (sa < 4096 or sa & (sa - 1) or not 512 <= fa <= 65536
                or fa & (fa - 1) or sa < fa):
            raise NotImplementedError("unsupported PE section/file alignment")
        self.image_size, self.headers_size = struct.unpack_from("<II", data, o + 56)
        self.initialized_size = struct.unpack_from("<I", data, o + 8)[0]
        self.checksum_off = o + 64
        directory_count = struct.unpack_from("<I", data, o + 108)[0]
        self.number_of_rva_and_sizes = directory_count
        self.data_directories_off = o + 112
        if directory_count > 16 or 112 + directory_count * 8 > optional_size:
            raise BunFormatError("PE data-directory count exceeds supported header bounds")
        if directory_count < 5:
            raise NotImplementedError("PE header lacks Security Directory slot")
        self.directories = [struct.unpack_from("<II", data, o + 112 + i * 8)
                            for i in range(directory_count)]
        self.security_off = o + 112 + 4 * 8
        self.certificate_off, self.certificate_size = self.directories[4]
        self.section_table_off = o + optional_size
        require(self.section_table_off, count * 40, "section table")
        if (self.headers_size < self.section_table_off + count * 40
                or self.headers_size > len(data) or self.headers_size % fa
                or self.image_size % sa):
            raise BunFormatError("invalid PE SizeOfHeaders/SizeOfImage")
        self.sections = []
        for i in range(count):
            at = self.section_table_off + i * 40
            raw_name = data[at:at + 8].split(b"\0", 1)[0]
            try:
                name = raw_name.decode("ascii")
            except UnicodeError as exc:
                raise BunFormatError("non-ASCII PE section name") from exc
            vs, rva, rs, ro, reloc, line, nr, nl, sc = struct.unpack_from("<IIIIIIHHI", data, at + 8)
            if reloc or line or nr or nl:
                raise NotImplementedError("PE section relocation/line tables are unsupported")
            if rs:
                require(ro, rs, f"section[{i}] raw data")
                if ro < self.headers_size or ro % fa or rs % fa:
                    raise BunFormatError(f"PE section[{i}] has invalid raw alignment")
            if (rva < _align_up(self.headers_size, sa) or rva % sa
                    or rva + max(vs, rs) > self.image_size):
                raise BunFormatError(f"PE section[{i}] has invalid virtual extent")
            self.sections.append(dict(index=i, name=name, foff=ro, raw_size=rs,
                virtual_size=vs, rva=rva, vaddr=rva,
                size=vs, flags=sc, type=1, hdr_off=at, addralign=fa,
                vsize=vs, characteristics=sc))
        for key, length_key in (("foff", "raw_size"), ("rva", None)):
            spans = []
            for s in self.sections:
                length = s[length_key] if length_key else _align_up(max(s["virtual_size"], s["raw_size"]), sa)
                if length:
                    spans.append((s[key], s[key] + length))
            spans.sort()
            if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
                raise BunFormatError(f"PE sections overlap in {key} coordinates")
        bun = [s for s in self.sections if s["name"] == ".bun"]
        if not bun:
            raise NotImplementedError("PE has no Bun .bun section")
        if len(bun) != 1:
            raise BunFormatError("PE must contain exactly one .bun section")
        self.bun_section = bs = bun[0]
        if (bs["raw_size"] < 8 or not bs["flags"] & 0x40000000
                or not bs["flags"] & 0x40 or bs["flags"] & (0x20000000 | 0x20)):
            raise BunFormatError("PE .bun must be readable initialized data, not code")
        if bs["index"] != len(self.sections) - 1:
            raise BunFormatError("PE .bun must be the final section-table entry")
        if any(s is not bs and (s["rva"] >= bs["rva"] or
                (s["raw_size"] and s["foff"] + s["raw_size"] > bs["foff"]))
                for s in self.sections):
            raise NotImplementedError("PE .bun must be last in raw and virtual layout")
        # v5 supported both wrapper widths; retain that capability without
        # weakening v5.1's raw/virtual bounds. A candidate must end at the Bun
        # trailer (optionally followed by its one-byte pad). Raw section slack
        # is not part of the graph. Never guess if both forms validate.
        candidates = []
        limit = min(bs["raw_size"], bs["virtual_size"])
        start = bs["foff"]
        for width, fmt in ((8, "<Q"), (4, "<I")):
            blob_size = struct.unpack_from(fmt, data, start)[0]
            total = width + blob_size
            if blob_size < 32 + len(BUN_TRAILER) or total > limit:
                continue
            end = start + total
            at_trailer = data[end - len(BUN_TRAILER):end] == BUN_TRAILER
            before_pad = (data[end - 1:end] == b"\0" and
                data[end - len(BUN_TRAILER) - 1:end - 1] == BUN_TRAILER)
            if at_trailer or before_pad:
                candidates.append((width, total))
        if len(candidates) != 1:
            raise BunFormatError("PE .bun wrapper/trailer is invalid or ambiguous")
        self.section_header_size, payload_size = candidates[0]
        if any(memoryview(data)[start + payload_size:start + bs["raw_size"]]):
            raise BunFormatError("PE .bun contains nonzero bytes beyond its declared payload")
        # Shared graph reader sees the logical payload, not PE allocation padding.
        bs["size"] = payload_size
        self.raw_end = bs["foff"] + bs["raw_size"]
        self.certificate_gap = 0
        co, cs = self.certificate_off, self.certificate_size
        if bool(co) != bool(cs):
            raise BunFormatError("partial PE Security Directory")
        if cs:
            if co % 8 or co < self.raw_end or co + cs != len(data):
                raise NotImplementedError("only a final PE certificate table is supported")
            self.certificate_gap = co - self.raw_end
            if self.certificate_gap > 7 or any(data[self.raw_end:co]):
                raise BunFormatError("unrecognized bytes before PE certificate")
            at = co
            while at < co + cs:
                require(at, 8, "WIN_CERTIFICATE header")
                length, revision, kind = struct.unpack_from("<IHH", data, at)
                end = at + _align_up(length, 8)
                if length < 8 or end > co + cs or revision != 0x200 or kind != 2:
                    raise BunFormatError("unsupported or malformed WIN_CERTIFICATE record")
                if any(data[at + length:end]):
                    raise BunFormatError("nonzero PE certificate record padding")
                at = end
        elif self.raw_end != len(data):
            raise BunFormatError("unsigned PE overlay is unsupported")
        expected_image = _align_up(bs["rva"] + max(bs["virtual_size"], bs["raw_size"]), sa)
        if expected_image != self.image_size:
            raise BunFormatError("PE SizeOfImage disagrees with final section extent")
        if self.initialized_size < bs["raw_size"]:
            raise BunFormatError("PE SizeOfInitializedData is smaller than .bun allocation")
        for i, (rva, size) in enumerate(self.directories):
            if i == 4 or not size:
                continue
            offset = self.rva_to_file(rva, size)
            if offset + size > bs["foff"]:
                raise NotImplementedError("a PE data directory intersects the editable .bun tail")
        entry = struct.unpack_from("<I", data, o + 16)[0]
        if not any(s["rva"] <= entry < s["rva"] + s["virtual_size"]
                   and s["flags"] & 0x20000000 for s in self.sections):
            raise BunFormatError("PE entrypoint does not reference executable code")
        # Debug entries are a rare source of raw-file pointers outside sections.
        if len(self.directories) > 6 and self.directories[6][1]:
            dr, ds = self.directories[6]
            if ds % 28:
                raise BunFormatError("PE debug directory size is not a record multiple")
            do = self.rva_to_file(dr, ds)
            for at in range(do, do + ds, 28):
                size, address, pointer = struct.unpack_from("<III", data, at + 16)
                if size:
                    require(pointer, size, "debug payload")
                    if pointer + size > bs["foff"]:
                        raise NotImplementedError("PE debug payload in editable tail")
                    if address and self.rva_to_file(address, size) != pointer:
                        raise BunFormatError("PE debug RVA/raw pointer disagree")

    @property
    def size_of_image(self):
        return self.image_size

    @property
    def size_of_headers(self):
        return self.headers_size

    @property
    def size_of_initialized_data(self):
        return self.initialized_size

    @property
    def security_directory_off(self):
        return self.security_off

    def section(self, name):
        return next((s for s in self.sections if s["name"] == name), None)

    def rva_to_file(self, rva, size):
        if rva < self.headers_size and rva + size <= self.headers_size:
            return rva
        matches = [s for s in self.sections if s["rva"] <= rva
                   and rva + size <= s["rva"] + min(s["virtual_size"], s["raw_size"])]
        if len(matches) != 1:
            raise BunFormatError("PE directory RVA is not uniquely file-backed")
        return matches[0]["foff"] + rva - matches[0]["rva"]


def _read_container(data):
    return Pe64(data) if data[:2] == b"MZ" else Elf64(data)


def _valid_bun_name(name, container):
    prefixes = (b"B:/~BUN/", b"B:\\~BUN\\") if isinstance(container, Pe64) else (b"/$bunfs/",)
    return name.startswith(prefixes)


def _validate_container_patch_layout(container, section, *, for_resize):
    if isinstance(container, Pe64):
        # Pe64's constructor validated its entire supported patch layout.
        return dict(index=section["index"], foff=section["foff"],
                    filesz=section["raw_size"], memsz=section["virtual_size"])
    return _validate_elf_patch_layout(container, section, for_resize=for_resize)


def _required_container_shift_alignment(container, bun_end):
    # PE FileAlignment belongs outside the logical Bun payload. Pad the raw
    # allocation in the PE writer, not the graph, so same-size repatches do not grow.
    return 1 if isinstance(container, Pe64) else _required_file_shift_alignment(container, bun_end)


def _repack_blob_pe(orig_bytes, blob, section_header_size):
    pe = Pe64(orig_bytes)
    if section_header_size != pe.section_header_size:
        raise BunFormatError("PE wrapper width must match the input image")
    bs = pe.bun_section
    old_blob = memoryview(orig_bytes)[bs["foff"] + section_header_size:bs["foff"] + bs["size"]]
    if _buffers_equal(old_blob, blob):
        return orig_bytes
    logical = section_header_size + len(blob)
    raw_size = _align_up(logical, pe.file_alignment)
    image_size = _align_up(bs["rva"] + raw_size, pe.section_alignment)
    initialized_size = pe.initialized_size + raw_size - bs["raw_size"]
    if any(not 0 <= x <= 0xffffffff for x in (logical, raw_size, image_size, initialized_size)):
        raise BunFormatError("resized PE fields exceed u32 capacity")
    output = bytearray(bs["foff"] + raw_size)
    output[:bs["foff"]] = memoryview(orig_bytes)[:bs["foff"]]
    fmt = "<Q" if section_header_size == 8 else "<I"
    struct.pack_into(fmt, output, bs["foff"], len(blob))
    output[bs["foff"] + section_header_size:bs["foff"] + logical] = blob
    struct.pack_into("<I", output, bs["hdr_off"] + 8, logical)
    struct.pack_into("<I", output, bs["hdr_off"] + 16, raw_size)
    struct.pack_into("<I", output, pe.optional_off + 8, initialized_size)
    struct.pack_into("<I", output, pe.optional_off + 56, image_size)
    struct.pack_into("<I", output, pe.checksum_off, 0)
    struct.pack_into("<II", output, pe.security_off, 0, 0)
    return bytes(output)


def _repack_section_pe_parts(orig_bytes, payload_parts):
    """Compatibility entry point for an already-wrapped replacement section.

    Like the existing low-level ELF writer, this validates the outer container,
    not whether a deliberately supplied inner graph is runnable. Public source
    edits and explicit recovery use their own graph validation before this stage.
    """
    original = _immutable_bytes(orig_bytes, "binary")
    pe = Pe64(original)
    parts = [_immutable_bytes(part, "PE payload part") for part in payload_parts]
    payload = b"".join(parts)
    width = pe.section_header_size
    if len(payload) < width:
        raise BunFormatError("replacement PE section wrapper is truncated")
    length = struct.unpack_from("<Q" if width == 8 else "<I", payload)[0]
    if width + length != len(payload):
        raise BunFormatError("replacement PE section length does not match its wrapper")
    return _repack_blob_pe(original, memoryview(payload)[width:], width)


def _repack_blob_native(img, blob):
    """v5 helper alias, delegated to the single native writer dispatcher."""
    return _repack_blob(img.data, blob, img.section_header_size)


def _validate_pe_patch_layout(pe, section, *, for_resize):
    """v5 helper alias; Pe64 already validated the entire supported layout."""
    if not isinstance(pe, Pe64) or section is not pe.bun_section:
        raise BunFormatError("PE layout check requires its parsed .bun section")
    return section


def _repack_blob(orig_bytes, blob, section_header_size):
    if orig_bytes[:2] == b"MZ":
        return _repack_blob_pe(orig_bytes, blob, section_header_size)
    return _repack_blob_elf(orig_bytes, blob, section_header_size)


def _verify_reference_container(current, reference):
    if type(current.container) is not type(reference.container):
        raise BunFormatError("reference executable container type differs")
    if not isinstance(current.container, Pe64):
        return _verify_reference_elf(current, reference)
    c, r = current.container, reference.container
    cb, rb = current.bun_section, reference.bun_section
    # Wrapper width is part of the reference identity, not resize bookkeeping.
    if current.section_header_size != reference.section_header_size:
        raise BunFormatError("reference PE Bun wrapper width differs")
    if (cb["foff"], cb["rva"], cb["hdr_off"], c.section_table_off,
            len(c.sections), c.optional_off, c.image_base) != (
            rb["foff"], rb["rva"], rb["hdr_off"], r.section_table_off,
            len(r.sections), r.optional_off, r.image_base):
        raise BunFormatError("reference PE native placement differs")
    if c.initialized_size - cb["raw_size"] != r.initialized_size - rb["raw_size"]:
        raise BunFormatError("reference PE initialized data outside .bun differs")
    # Geometry is separately validated; no other native/header difference is allowed.
    masks = [(c.optional_off + 8, c.optional_off + 12),
             (c.optional_off + 56, c.optional_off + 60),
             (c.checksum_off, c.checksum_off + 4),
             (c.security_off, c.security_off + 8),
             (cb["hdr_off"] + 8, cb["hdr_off"] + 12),
             (cb["hdr_off"] + 16, cb["hdr_off"] + 20)]
    if not _equal_except(current._data_view[:cb["foff"]],
                         reference._data_view[:rb["foff"]], masks):
        raise BunFormatError("reference PE native bytes differ")
    if c.certificate_size and current.data != reference.data:
        raise BunFormatError("modified PE lineage must not retain a stale certificate")



class _NativeRuntimeMetadata:
    """Read caller-selected ClassInfo and Lookup tables from native rodata."""

    METHOD_NAMES = (
        'destroy', 'get_call_data', 'get_construct_data', 'put', 'put_by_index',
        'delete_property', 'delete_property_by_index', 'get_own_property_slot',
        'get_own_property_slot_by_index', 'get_own_property_names',
        'get_own_special_property_names', 'custom_has_instance',
        'define_own_property', 'prevent_extensions', 'is_extensible',
        'set_prototype', 'get_prototype', 'dump_to_stream', 'analyze_heap',
        'estimated_size', 'visit_children_slot', 'visit_children_abstract',
        'visit_output_constraints_slot', 'visit_output_constraints_abstract')

    def __init__(self, elf, compiler_identity):
        if compiler_identity != _CompiledProgramRecords._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported native ClassInfo/Lookup ABI identity')
        if not isinstance(elf, Elf64) or elf.e_type != 2:
            raise NotImplementedError('native class tables require a fixed-address x64 ELF')
        self.elf = elf
        self.ranges = []

    def _read(self, address, size, label, alignment=8):
        if type(address) is not int or address <= 0 or address % alignment:
            raise BunFormatError(f'native {label} has an unaligned address')
        try:
            data = self.elf.virtual_bytes(address, size, flags=4)
        except BunFormatError as error:
            raise BunFormatError(f'native {label}: {error}') from None
        self.ranges.append((address, size))
        return data

    def _text(self, address, size, label, *, nullable=False):
        if nullable and not address and not size:
            return None
        if not 1 <= size <= 1 << 20:
            raise BunFormatError(f'native {label} has an invalid ASCII extent')
        raw = bytes(self._read(address, size, label, alignment=1))
        if raw[-1] or b'\0' in raw[:-1]:
            raise BunFormatError(f'native {label} has an invalid ASCII terminator')
        try:
            return raw[:-1].decode('ascii')
        except UnicodeError:
            raise BunFormatError(f'native {label} is not ASCII') from None

    def class_info(self, address):
        raw = self._read(address, 248, 'ClassInfo')
        name_address, name_size, parent, table, snippet = struct.unpack_from('<5Q', raw)
        first_type, last_type, has_range = struct.unpack_from('<3B', raw, 40)
        if has_range not in (0, 1) or has_range and first_type > last_type:
            raise BunFormatError('native ClassInfo has an invalid optional type range')
        if parent and parent % 8 or table and table % 8:
            raise BunFormatError('native ClassInfo has an unaligned linked table')
        for target, size in ((parent, 248), (table, 40)):
            if target:
                self.elf.virtual_file_offset(target, size, flags=4)
        methods = struct.unpack_from('<24Q', raw, 48)
        for target in (snippet, *methods):
            if target:
                self.elf.virtual_file_offset(target, 1, flags=5)
        static_size, resizable, visit_kind = struct.unpack_from('<IBB', raw, 240)
        if resizable not in (0, 1):
            raise BunFormatError('native ClassInfo has an invalid resizable flag')
        name = self._text(name_address, name_size, 'class name')
        return dict(address=address, name=name, name_address=name_address,
                    name_size=name_size, parent=parent, static_properties=table,
                    check_subclass=snippet,
                    type_range=(first_type, last_type) if has_range else None,
                    methods=dict(zip(self.METHOD_NAMES, methods)), static_size=static_size,
                    is_resizable=bool(resizable), cell_visit_kind=visit_kind,
                    readonly_ranges=tuple(dict.fromkeys(self.ranges)))


    def property_table(self, address):
        raw = self._read(address, 40, 'property table')
        count, mask, seen_attributes = struct.unpack_from('<iiB', raw)
        class_for_this, values, index_address = struct.unpack_from('<3Q', raw, 16)
        if not 0 <= count <= 32768 or mask < 0 or (mask + 1) & mask:
            raise BunFormatError('native property table has an invalid count or mask')
        if class_for_this:
            if class_for_this % 8:
                raise BunFormatError('native property table has an unaligned class')
            self.elf.virtual_file_offset(class_for_this, 248, flags=4)
        if not count:
            if values or index_address or mask:
                raise BunFormatError('empty native property table retains an index')
            rows, indices = (), ()
        else:
            storage = self._read(values, count * 40, 'property values')
            rows, names = [], set()
            for index in range(count):
                at = index * 40
                key, size, attributes, intrinsic = struct.unpack_from('<QQIB', storage, at)
                payload = struct.unpack_from('<2Q', storage, at + 24)
                name = self._text(key, size, 'property key', nullable=True)
                if name is not None:
                    if name in names:
                        raise BunFormatError('native property table has duplicate public keys')
                    names.add(name)
                rows.append(dict(index=index, address=values + at, name=name,
                                 name_address=key, name_size=size, attributes=attributes,
                                 intrinsic=intrinsic, values=payload))
            buckets = mask + 1
            raw_index = self._read(index_address, buckets * 4, 'property hash buckets', alignment=2)
            decoded = {i: pair for i, pair in enumerate(struct.iter_unpack('<hh', raw_index))}
            # Extra collision records follow the bucket prefix. Their signed
            # 16-bit next indices and the value count bound every traversal.
            done = set()
            for bucket in range(buckets):
                visited, position = set(), bucket
                while position != -1 and position not in done:
                    if position in visited or position >= buckets + count:
                        raise BunFormatError('native property hash chain is cyclic or out of bounds')
                    visited.add(position)
                    if position not in decoded:
                        pair = self._read(index_address + position * 4, 4,
                                          'property hash collision', alignment=2)
                        decoded[position] = struct.unpack_from('<hh', pair)
                    value, next_index = decoded[position]
                    if not -1 <= value < count or next_index < -1:
                        raise BunFormatError('native property hash index is out of bounds')
                    if value == -1 and next_index != -1:
                        raise BunFormatError('empty native property bucket has a successor')
                    if next_index != -1:
                        if next_index >= buckets + count:
                            raise BunFormatError('native property hash successor is out of bounds')
                        if next_index not in decoded:
                            pair = self._read(index_address + next_index * 4, 4,
                                              'property hash collision', alignment=2)
                            decoded[next_index] = struct.unpack_from('<hh', pair)
                        # Lookup::entry only permits an absent value at the
                        # initial bucket. A successor is indexed immediately,
                        # including one reached through an earlier root.
                        if not 0 <= decoded[next_index][0] < count:
                            raise BunFormatError('native property hash successor has no value')
                    position = next_index
                done.update(visited)
            index_count = max(decoded) + 1
            full_index = self._read(index_address, index_count * 4, 'property hash index', alignment=2)
            indices = tuple(struct.iter_unpack('<hh', full_index))
            rows = tuple(rows)
        return dict(address=address, count=count, index_mask=mask,
                    seen_attributes=seen_attributes, class_for_this=class_for_this,
                    values_address=values, index_address=index_address,
                    rows=rows, indices=indices,
                    readonly_ranges=tuple(dict.fromkeys(self.ranges)))


class _LinkedBuiltinTable:
    """Decode BuiltinTableData at a caller-supplied virtual address.

    The image ABI supplies the record layout. The retained token hash checks
    its numeric namespace; the generated-source hash is compatibility data.
    Runtime ownership belongs to the caller's code proof. Compiler-only
    arrays may be absent and are not dereferenced.
    """

    KINDS = ('namespace', 'constructor', 'function', 'prototype', 'method',
             'accessor', 'data_property', 'constant', 'native_binding')
    MUTABILITIES = ('changes_on_its_own', 'constant_unless_written', 'always_locked')
    FLAGS = ('lists_all_members', 'is_global_object', 'is_locked_object', 'requires_holder_as_this',
             'is_deterministic', 'has_private_alias', 'is_own_property_of_instances', 'is_lazily_created',
             'starts_instance', 'loads_module_by_name', 'evaluates_text', 'runs_unseen_code',
             'is_compiler_helper', 'is_default_export', 'has_locked_members', 'is_closed_to_other_names')

    def __init__(self, elf, compiler_identity, address):
        if compiler_identity != _CompiledProgramRecords._X64_SCHEMA_IDENTITY:
            raise NotImplementedError('unsupported linked builtin-table ABI identity')
        if not isinstance(elf, Elf64) or elf.e_type != 2:
            raise NotImplementedError('linked builtin tables require a fixed-address x64 ELF')
        self._elf, self._data = elf, elf.data
        self._text_cache = {}
        if type(address) is not int or address < 0 or address % 8:
            raise BunFormatError('AOT builtin table address is not an aligned virtual address')
        self.address = address
        table_offset = self._file_offset(address, 696, 'builtin table')
        descriptions = self._sections('.bun_aot')
        if len(descriptions) != 1:
            raise BunFormatError('AOT runtime has ambiguous description sections')
        description = descriptions[0]
        offset, end = description['foff'], description['foff'] + description['size']
        hashes = []
        while offset < end:
            if end - offset < 16:
                raise BunFormatError('AOT runtime description is truncated')
            size = struct.unpack_from('<I', self._data, offset + 8)[0]
            if size < 16 or size % 8 or size > end - offset:
                raise BunFormatError('AOT runtime description has an invalid size')
            if self._data[offset:offset + 8] == b'BUNAOTTB':
                if size != 24:
                    raise BunFormatError('AOT builtin-table description has an invalid size')
                hashes.append(struct.unpack_from('<III', self._data, offset + 12))
            offset += size
        if len(hashes) != 1:
            raise BunFormatError('AOT runtime must describe exactly one builtin table')
        self.token_hash, self.table_hash, self.host_bindings_hash = hashes[0]
        try:
            selected = self._decode(table_offset)
        except UnicodeError:
            raise BunFormatError('AOT builtin text or token has an unsupported encoding') from None
        if selected['token_hash'] != self.token_hash:
            raise BunFormatError('AOT builtin table does not match the retained token namespace')
        self.offset = selected['offset']
        self._rows, self._names = selected['rows'], selected['names']
        self.locked_members = selected['locked']
        self.locked_objects = selected['locked_objects']
        self._closed, self._opened = selected['closed'], selected['opened']
        self._paths = {row['path']: row['number'] for row in self._rows}

    def _sections(self, name):
        sections = [s for s in self._elf.sections if s['name'] == name]
        if not sections:
            raise NotImplementedError(f'AOT linked table requires a read-only {name} section')
        spans = []
        for section in sections:
            if section['type'] != 1 or section['flags'] & 5:
                raise NotImplementedError(f'AOT linked table requires read-only {name} sections')
            if not section['flags'] & 2 or not section['size']:
                raise BunFormatError(f'AOT {name} is not allocated file data')
            if self._file_offset(section['vaddr'], section['size'], name) != section['foff']:
                raise BunFormatError(f'AOT {name} section and load mapping disagree')
            spans.append((section['foff'], section['foff'] + section['size']))
        spans.sort()
        if any(a[1] > b[0] for a, b in zip(spans, spans[1:])):
            raise BunFormatError(f'AOT {name} sections overlap')
        return tuple(sections)

    def _file_offset(self, address, size, label):
        try:
            return self._elf.virtual_file_offset(address, size, flags=4)
        except BunFormatError as error:
            raise BunFormatError(f'AOT {label}: {error}') from None

    def _texts(self, address):
        if address in self._text_cache:
            return self._text_cache[address]
        at = self._file_offset(address, 4, 'builtin text count')
        count = struct.unpack_from('<I', self._data, at)[0]
        if not 0 <= count <= 65533:
            raise BunFormatError('AOT builtin text count exceeds ID range')
        self._file_offset(address, 4 * (count + 2), 'builtin text offsets')
        starts = struct.unpack_from(f'<{count + 1}I', self._data, at + 4)
        if starts[0] or any(a >= b for a, b in zip(starts, starts[1:])):
            raise BunFormatError('AOT builtin text offsets are not increasing')
        self._file_offset(address, 4 * (count + 2) + starts[-1], 'builtin characters')
        first = at + 4 * (count + 2)
        texts = []
        for begin, end in zip(starts, starts[1:]):
            data = self._data[first + begin:first + end]
            if not data or data[-1] or b'\0' in data[:-1]:
                raise BunFormatError('AOT builtin text has an invalid terminator')
            texts.append(data[:-1].decode('utf-8'))
        result = tuple(texts)
        self._text_cache[address] = result
        return result

    def _span(self, at, width, limit, label):
        address, count = struct.unpack_from('<QQ', self._data, at)
        if count > limit:
            raise BunFormatError(f'AOT {label} count exceeds its ID range')
        if not count:
            return memoryview(b'')
        offset = self._file_offset(address, count * width, label)
        return memoryview(self._data)[offset:offset + count * width]

    def _ids(self, at, limit, label):
        view = self._span(at, 2, limit, label)
        result = tuple(x[0] for x in struct.iter_unpack('<H', view))
        if any(x >= limit for x in result) or tuple(sorted(set(result))) != result:
            raise BunFormatError(f'AOT {label} contains invalid or unsorted IDs')
        return result

    @staticmethod
    def _token(parts, qualified=False):
        rendered = ''
        for index, part in enumerate(parts):
            if part.startswith('@@@'):
                rendered += '[Symbol.for(' + json.dumps(part[3:], ensure_ascii=False) + ')]'
            elif part.startswith('@@'):
                rendered += '[Symbol.' + part[2:] + ']'
            else:
                rendered += ('.' if index else '') + part
        replacements = {'$': 'Dollar', '&': 'Ampersand', "'": 'Apostrophe',
                        '*': 'Asterisk', '+': 'Plus', chr(96): 'Backtick'}
        words = [''.join(replacements.get(c, c) for c in part)
                 for part in re.split(r'[.:/\-\[\]@%\s()"]+', rendered) if part]
        if qualified:
            return '_'.join(words)
        token = ''.join(word[0].upper() + word[1:] for word in words)
        return '_' + token if token[:1].isdigit() or token in ('Self', '_', 'ALL', 'COUNT') else token

    def _decode(self, offset):
        names = [self._texts(struct.unpack_from('<Q', self._data, offset + 128 + i * 8)[0])
                 for i in range(3)]
        if any(tuple(sorted(set(group))) != group for group in names):
            raise BunFormatError('AOT builtin text names are not in unique sorted order')
        all_names = (*names[0], *('@@' + x for x in names[1]), *('@@@' + x for x in names[2]))
        if len(all_names) > 65533 or len(set(all_names)) != len(all_names):
            raise BunFormatError('AOT builtin names exceed or duplicate their ID space')
        raw_rows = self._span(offset, 40, 65533, 'builtins')
        count = len(raw_rows) // 40
        if not count:
            raise BunFormatError('AOT builtin table is empty')
        rows = []
        for number, raw in enumerate(struct.iter_unpack('<6BHQ9H5Bx', raw_rows)):
            kind, origin, scope, mutability, prototype, platforms, flags, marks = raw[:8]
            holder, name, inherits, instance, same, first, length, overload, overload_count = raw[8:17]
            if (kind >= len(self.KINDS) or origin > 1 or scope > 1 or mutability > 2
                    or prototype > 2 or platforms & ~31 or name >= len(all_names)
                    or any(x != 65535 and x >= count for x in (holder, inherits, same))
                    or (length and (first >= count or length > count - first))
                    or any(x > 1 for x in raw[17:])):
                raise BunFormatError('AOT builtin row contains invalid enums or references')
            rows.append(dict(number=number, kind=self.KINDS[kind],
                origin=('engine', 'host')[origin], scope=('realm', 'module')[scope],
                mutability=self.MUTABILITIES[mutability], prototype_link=prototype,
                platforms=platforms, flags=flags, marks=marks,
                flag_names=tuple(name for bit, name in enumerate(self.FLAGS) if flags & (1 << bit)),
                holder=None if holder == 65535 else holder,
                name=all_names[name], name_number=name,
                inherits_from=None if inherits == 65535 else inherits,
                instance_class=None if instance == 65535 else instance,
                same_object_as=None if same == 65535 else same,
                first_member=None if first == 65535 else first, member_count=length,
                first_overload=None if overload == 65535 else overload, overload_count=overload_count,
                is_named_by_text=bool(raw[17]), is_added_at_first_read=bool(raw[18]),
                is_added_as_enumerable=bool(raw[19]), can_be_listed=bool(raw[20]),
                is_read_without_type=bool(raw[21])))
        if rows[0]['name'] != 'globalThis' or rows[0]['holder'] is not None:
            raise BunFormatError('AOT builtin zero is not its global root')
        for row in rows:
            path, current, seen = [], row['number'], set()
            while current is not None:
                if current in seen:
                    raise BunFormatError('AOT builtin holder cycle')
                seen.add(current)
                path.append(rows[current]['name'])
                current = rows[current]['holder']
            row['path'] = tuple(reversed(path))
            members = rows[row['first_member']:row['first_member'] + row['member_count']] if row['member_count'] else []
            if any(member['holder'] != row['number'] for member in members):
                raise BunFormatError('AOT builtin member range disagrees with holders')
            member_names = tuple(member['name_number'] for member in members)
            if tuple(sorted(set(member_names))) != member_names:
                raise BunFormatError('AOT builtin members are not in name order')
            if row['holder'] is not None:
                owner = rows[row['holder']]
                if (owner['first_member'] is None or not owner['first_member'] <= row['number']
                        < owner['first_member'] + owner['member_count']):
                    raise BunFormatError('AOT builtin holder does not own its member')
        if len({row['path'] for row in rows}) != count:
            raise BunFormatError('AOT builtin paths are ambiguous')
        qualified = self._ids(offset + 216, count, 'qualified builtin tokens')
        locked_objects = self._ids(offset + 584, count, 'locked builtin objects')
        locked = self._ids(offset + 648, count, 'locked builtin members')
        token_hash = 0x811c9dc5
        for row in rows:
            path = row['path'][1:] if row['path'][0] == 'globalThis' and len(row['path']) > 1 else row['path']
            if row['number'] not in qualified:
                token = self._token(path)
            elif row['holder'] is None:
                token = self._token(path) + '_'
            else:
                holder_path = rows[row['holder']]['path']
                if holder_path[0] == 'globalThis' and len(holder_path) > 1:
                    holder_path = holder_path[1:]
                token = self._token(holder_path) + '_' + self._token((row['name'],), True)
            for byte in token.encode('latin1') + b'\0':
                token_hash = ((token_hash ^ byte) * 0x1000193) & 0xffffffff
            row['table_locked'] = row['number'] in locked
        closed, opened, previous = {}, {}, -1
        view = self._span(offset + 632, 40, count, 'closed builtin keys')
        for at in range(0, len(view), 40):
            holder = struct.unpack_from('<H', view, at)[0]
            if not previous < holder < count:
                raise BunFormatError('AOT closed builtin holders are invalid or unsorted')
            previous = holder
            # Decode each embedded span by its actual file location.
            address, length = struct.unpack_from('<QQ', view, at + 8)
            address2, length2 = struct.unpack_from('<QQ', view, at + 24)
            def keys(address, length):
                if length > len(all_names):
                    raise BunFormatError('AOT closed-key count exceeds names')
                offset = self._file_offset(address, length * 2, 'closed keys') if length else 0
                data = memoryview(self._data)[offset:offset + length * 2]
                ids = struct.unpack_from(f'<{length}H', data)
                if any(x >= len(all_names) for x in ids) or tuple(sorted(set(ids))) != ids:
                    raise BunFormatError('AOT closed-key names are invalid or unsorted')
                return tuple(all_names[x] for x in ids)
            closed[holder], opened[holder] = keys(address, length), keys(address2, length2)
        return dict(offset=offset, rows=tuple(rows), names=all_names, locked=locked,
                    locked_objects=locked_objects, closed=closed, opened=opened, token_hash=token_hash)

    def builtin(self, number):
        _CompiledProgramRecords._index(number, len(self._rows), 'runtime builtin')
        return dict(self._rows[number])

    def find(self, path):
        number = self._paths.get(tuple(path))
        return self.builtin(number) if number is not None else None

    def closed_keys(self, holder):
        self.builtin(holder)
        return self._closed.get(holder, ())

    def open_names(self, holder):
        self.builtin(holder)
        return self._opened.get(holder, ())


class BunImage:
    """A parsed Bun graph in an ELF or PE32+ .bun section.

    Holds the raw file bytes, the located bun data blob, the offsets struct, and
    the module table, with enough metadata to apply surgical in-place edits and
    repack into a working ELF.
    """

    def __init__(self, data):
        self.data = _immutable_bytes(data, "binary")
        self.container = _read_container(self.data)
        self.elf = self.container if isinstance(self.container, Elf64) else None
        self.pe = self.container if isinstance(self.container, Pe64) else None
        self.container_kind = "PE" if self.pe is not None else "ELF"

        bun_sections = [s for s in self.container.sections if s["name"] == ".bun"]
        if not bun_sections:
            # No .bun section. Distinguish the trailing-overlay form (later
            # milestone) from "this is not a bun binary at all".
            if self._looks_like_overlay():
                raise NotImplementedError(
                    "this binary uses the bun trailing-overlay form (pre-2.1.83); "
                    "only the .bun-section form is supported in this milestone"
                )
            raise BunFormatError("no .bun section found; not a supported bun ELF")
        if len(bun_sections) != 1:
            raise BunFormatError("ELF contains more than one .bun section")
        self.bun_section = bun_sections[0]
        bs = self.bun_section
        if bs["type"] == ELF_SHT_NOBITS or bs["size"] == 0:
            raise BunFormatError(".bun section has no file payload")

        # Keep read-only views instead of copying the 100+ MB section twice.
        self._data_view = memoryview(self.data)
        sec = self._data_view[bs["foff"]:bs["foff"] + bs["size"]]
        if len(sec) != bs["size"]:
            raise BunFormatError(".bun section runs past end of file")

        # The section content is an N-byte length header followed by the bun data
        # blob, where header + blob == section size. Bun uses a u64 header in the
        # 64-bit form and a u32 header in the 32-bit form; detect by which makes
        # the arithmetic close.
        self.section_header_size = self._detect_section_header_size(sec)
        if self.section_header_size == 8:
            blob_len = struct.unpack_from("<Q", sec, 0)[0]
        else:
            blob_len = struct.unpack_from("<I", sec, 0)[0]
        if self.section_header_size + blob_len != len(sec):
            raise BunFormatError(".bun section length header inconsistent with section size")
        self.blob = sec[self.section_header_size:self.section_header_size + blob_len]

        if len(self.blob) < 32 + len(BUN_TRAILER):
            raise BunFormatError("bun blob too small to hold offsets and trailer")
        # The trailer is normally the last bytes of the blob. Some builds append a
        # single pad byte after it; locate the trailer so the offsets struct (which
        # sits immediately before the trailer) is found correctly in both cases.
        if bytes(self.blob[-len(BUN_TRAILER):]) == BUN_TRAILER:
            trailer_end = len(self.blob)
        elif bytes(self.blob[-len(BUN_TRAILER) - 1:-1]) == BUN_TRAILER:
            trailer_end = len(self.blob) - 1
        else:
            raise BunFormatError("bun trailer bytes not found at end of blob")

        # The 32-byte offsets struct sits immediately before the trailer.
        self.offsets_off = trailer_end - len(BUN_TRAILER) - 32
        (self.byte_count, self.modules_off, self.modules_len, self.entry_point_id,
         self.compile_argv_off, self.compile_argv_len, self.flags) = struct.unpack_from(
            "<QIIIIII", self.blob, self.offsets_off)

        unknown_flags = self.flags & ~BUN_KNOWN_FLAGS
        if unknown_flags:
            raise NotImplementedError(
                f"bun module graph uses unknown flag bits 0x{unknown_flags:x}; "
                "their optional-record layout cannot be remapped safely")
        if self.byte_count != self.offsets_off:
            raise BunFormatError(
                f"bun byte_count {self.byte_count} does not equal offsets position "
                f"{self.offsets_off}")

        # Bounds-check the module table and compile-argv range BEFORE any reads.
        # A crafted (modules_off, modules_len) could otherwise let struct.error
        # leak out of _read_modules; fail closed with BunFormatError instead.
        self._require_range("module table", self.modules_off, self.modules_len)
        self._require_range("compile-exec-argv", self.compile_argv_off, self.compile_argv_len)
        if self.modules_len == 0:
            raise BunFormatError("bun module table is empty")
        if self.modules_off + self.modules_len > self.offsets_off:
            raise BunFormatError("bun module table overlaps the offsets structure")

        size_from_length = _detect_module_struct_size(self.modules_len)
        if size_from_length is None:
            # Either both 36 and 52 divide (ambiguous) or neither does (corrupt).
            if self.modules_len % 36 != 0 and self.modules_len % 52 != 0:
                raise BunFormatError(
                    f"module table length {self.modules_len} divides neither 36 nor 52")
            # When both divide, validate every record under both interpretations.
            # Record 0 cannot distinguish the layouts because its name range is
            # at offset 0 in both. Subsequent record boundaries differ, so the
            # wrong interpretation reads source/table bytes as ranges and names.
            self.module_struct_size = self._disambiguate_module_struct_size()
        else:
            self.module_struct_size = size_from_length
        if self.modules_len % self.module_struct_size != 0:
            raise BunFormatError("module table length not a multiple of the record size")
        self.modules = self._read_modules()
        if not 0 <= self.entry_point_id < len(self.modules):
            raise BunFormatError("entry_point_id is outside the module table")
        self._parse_optional_records()
        self._validate_structure()

    def _disambiguate_module_struct_size(self):
        """Return the one record size whose complete table validates.

        Record 0 has the same name-range offset in both layouts, so inspecting
        it alone cannot distinguish 36 from 52. The record boundaries diverge
        after it. Validate every candidate record, including every range and
        every name, and accept a size only when the other interpretation fails.
        """
        def candidate_valid(ms):
            if self.modules_len < ms or self.modules_len % ms != 0:
                return False
            field_count = 6 if ms == 52 else 4
            tail = 48 if ms == 52 else 32
            for i in range(self.modules_len // ms):
                base = self.modules_off + i * ms
                ranges = [
                    struct.unpack_from("<II", self.blob, base + field * 8)
                    for field in range(field_count)
                ]

                # Original payloads precede the table. A compatible external
                # writer may append *source* after it. The full validator checks
                # that this source misses optional records, argv and other data.
                for field_index, (off, length) in enumerate(ranges):
                    if length == 0:
                        continue
                    end = off + length
                    limit = self.offsets_off if field_index == 1 else self.modules_off
                    if end < off or end > limit:
                        return False

                # The Linux serializer writes each key as a NUL-terminated path
                # below /$bunfs/. Check the terminator too: StringPointer.length
                # excludes it, and the runtime reads the field with slice_to_z.
                name_off, name_len = ranges[0]
                name_end = name_off + name_len
                if name_len == 0 or name_end >= self.modules_off:
                    return False
                name = bytes(self.blob[name_off:name_end])
                if not _valid_bun_name(name, self.container) or self.blob[name_end] != 0:
                    return False

                encoding, loader, module_format, side = struct.unpack_from(
                    "<BBBB", self.blob, base + tail)
                if (encoding > 2 or loader > BUN_MAX_LOADER
                        or module_format > 2 or side > 1):
                    return False
            return True

        valid = [ms for ms in (36, 52) if candidate_valid(ms)]
        if len(valid) == 1:
            return valid[0]
        if len(valid) == 2:
            raise BunFormatError(
                "ambiguous module table layout: both 36-byte and 52-byte records validate")
        raise BunFormatError(
            "module table matches neither 36-byte nor 52-byte record layout")

    def _looks_like_overlay(self):
        """Heuristic for the trailing-overlay form: the trailer near EOF with an
        8-byte total-byte-count after it."""
        tail = self.data[-(8 + len(BUN_TRAILER)):-8] if len(self.data) > 8 + len(BUN_TRAILER) else b""
        return tail == BUN_TRAILER

    @staticmethod
    def _detect_section_header_size(sec):
        if len(sec) < 8:
            raise BunFormatError(".bun section too small")
        as_u64 = struct.unpack_from("<Q", sec, 0)[0]
        if 8 + as_u64 == len(sec):
            return 8
        as_u32 = struct.unpack_from("<I", sec, 0)[0]
        if 4 + as_u32 == len(sec):
            return 4
        raise BunFormatError("could not determine .bun section length header form")

    def _require_range(self, label, offset, length):
        """Validate that [offset, offset+length) sits inside the bun blob.

        Zero-length ranges reserve no bytes and may use offset 0 or a placeholder
        offset. Non-empty ranges must be fully inside the blob.
        """
        if length == 0:
            if offset < 0:
                raise BunFormatError(f"{label} has negative offset")
            return
        if offset < 0 or length < 0:
            raise BunFormatError(f"{label} has negative offset/length")
        end = offset + length
        if end < offset or end > len(self.blob):
            raise BunFormatError(
                f"{label} range [{offset}, {end}) is outside the bun blob (size {len(self.blob)})")

    def _read_modules(self):
        ms = self.module_struct_size
        table = self.blob[self.modules_off:self.modules_off + self.modules_len]
        mods = []
        for i in range(self.modules_len // ms):
            base = i * ms

            def rng(field_off):
                return struct.unpack_from("<II", table, base + field_off)

            rec = {
                "index": i,
                "name": rng(0),
                "contents": rng(8),
                "sourcemap": rng(16),
                "bytecode": rng(24),
            }
            if ms == 52:
                rec["moduleInfo"] = rng(32)
                rec["bytecodeOriginPath"] = rng(40)
                tail = 48
            else:
                rec["moduleInfo"] = (0, 0)
                rec["bytecodeOriginPath"] = (0, 0)
                tail = 32
            enc, ldr, fmt, side = struct.unpack_from("<BBBB", table, base + tail)
            rec.update(encoding=enc, loader=ldr, module_format=fmt, side=side)
            for field in ("name", "contents", "sourcemap", "bytecode",
                          "moduleInfo", "bytecodeOriginPath"):
                f_off, f_len = rec[field]
                self._require_range(f"module[{i}].{field}", f_off, f_len)
            name_off, name_len = rec["name"]
            name_bytes = bytes(self.blob[name_off:name_off + name_len])
            try:
                rec["name_str"] = name_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise BunFormatError(f"module[{i}].name is not valid UTF-8") from exc
            rec["name_bytes"] = name_bytes
            mods.append(rec)
        return mods

    def _need_optional_bytes(self, at, size, label):
        end = at + size
        if at < 0 or size < 0 or end < at or end > self.offsets_off:
            raise BunFormatError(f"{label} record runs past the offsets structure")
        return end

    def _parse_optional_records(self):
        """Parse the flag-ordered records immediately following the module table.

        Record locations and every nested StringPointer are retained so the
        writer can remap them after a source splice. Treating this area as opaque
        is what originally left source hashes and shared-table pointers stale.
        """
        at = self.modules_off + self.modules_len
        module_count = len(self.modules)

        self.source_hashes_off = None
        self.source_hashes_len = 0
        self.builtin_bytecode = []
        self.bytecode_string_table_record_off = None
        self.bytecode_string_table = (0, 0)
        self.startup_module_count_record_off = None
        self.startup_module_count = 0
        self.module_info_string_table_record_off = None
        self.module_info_string_table = (0, 0)

        if self.flags & BUN_FLAG_HAS_SOURCE_HASHES:
            size = module_count * 4
            self._need_optional_bytes(at, size, "source-hash table")
            self.source_hashes_off = at
            self.source_hashes_len = size
            at += size

        if self.flags & BUN_FLAG_HAS_BUILTIN_BYTECODE:
            self._need_optional_bytes(at, 4, "builtin-bytecode count")
            count = struct.unpack_from("<I", self.blob, at)[0]
            count_off = at
            at += 4
            if count > (self.offsets_off - at) // 12:
                raise BunFormatError("builtin-bytecode count exceeds optional-record space")
            for i in range(count):
                self._need_optional_bytes(at, 12, f"builtin-bytecode[{i}]")
                builtin_id, off, length = struct.unpack_from("<III", self.blob, at)
                self._require_range(f"builtin-bytecode[{i}].bytes", off, length)
                self.builtin_bytecode.append({
                    "index": i,
                    "id": builtin_id,
                    "record_off": at,
                    "pointer_record_off": at + 4,
                    "bytes": (off, length),
                    "count_record_off": count_off,
                })
                at += 12

        if self.flags & BUN_FLAG_HAS_BYTECODE_STRING_TABLE:
            self._need_optional_bytes(at, 8, "bytecode-string-table pointer")
            self.bytecode_string_table_record_off = at
            self.bytecode_string_table = struct.unpack_from("<II", self.blob, at)
            self._require_range(
                "bytecode-string-table", *self.bytecode_string_table)
            at += 8

        if self.flags & BUN_FLAG_HAS_STARTUP_MODULE_COUNT:
            self._need_optional_bytes(at, 4, "startup-module count")
            self.startup_module_count_record_off = at
            self.startup_module_count = struct.unpack_from("<I", self.blob, at)[0]
            if self.startup_module_count > module_count:
                raise BunFormatError(
                    f"startup-module count {self.startup_module_count} exceeds "
                    f"module count {module_count}")
            at += 4

        if self.flags & BUN_FLAG_HAS_MODULE_INFO_STRING_TABLE:
            self._need_optional_bytes(at, 8, "module-info-string-table pointer")
            self.module_info_string_table_record_off = at
            self.module_info_string_table = struct.unpack_from("<II", self.blob, at)
            self._require_range(
                "module-info-string-table", *self.module_info_string_table)
            at += 8

        self.prelinked_module_graph_record_off = None
        self.prelinked_module_graph = (0, 0)
        self.prelinked_module_files = ()
        self.prelinked_module_graph_record_end = None
        self.runtime_options_record_off = None
        self.runtime_options = None
        self.runtime_options_bytes = b""

        if self.flags & BUN_FLAG_HAS_PRELINKED_MODULE_GRAPH:
            self._need_optional_bytes(at, 12, "prelinked-module-graph header")
            self.prelinked_module_graph_record_off = at
            off, length, count = struct.unpack_from("<III", self.blob, at)
            self._require_range("prelinked-module-graph", off, length)
            at += 12
            if count > module_count:
                raise BunFormatError("prelinked-module file count exceeds module count")
            self._need_optional_bytes(at, count * 4, "prelinked-module file map")
            files = tuple(struct.unpack_from("<I", self.blob, at + i * 4)[0]
                          for i in range(count))
            if any(index >= module_count for index in files):
                raise BunFormatError("prelinked-module file index is out of range")
            if len(set(files)) != count:
                raise BunFormatError("prelinked-module file map contains duplicate indices")
            # An empty record is the disabled-cache representation. Leaving a
            # map for an absent graph would attach indices to a nonexistent cache.
            if bool(length) != bool(count) or (not length and off):
                raise BunFormatError("prelinked-module graph and file map disagree")
            self.prelinked_module_graph = (off, length)
            self.prelinked_module_files = files
            at += count * 4
            self.prelinked_module_graph_record_end = at

        if self.flags & BUN_FLAG_HAS_RUNTIME_OPTIONS:
            self._need_optional_bytes(at, 8, "runtime-options")
            self.runtime_options_record_off = at
            self.runtime_options_bytes = bytes(self.blob[at:at + 8])
            self.runtime_options = struct.unpack("<II", self.runtime_options_bytes)
            # These are scalar flags/value bits, not StringPointers. Preserve
            # the exact bytes, including options this editor need not interpret.
            at += 8

        self.linked_bytecode_record_off = None
        self.linked_bytecode_payload = (0, 0)
        self.linked_bytecode_region_ends = ()
        if self.flags & BUN_FLAG_HAS_LINKED_BYTECODE_PAYLOAD:
            self._need_optional_bytes(at, BUN_LINKED_BYTECODE_RECORD_SIZE,
                                      "linked-bytecode payload")
            self.linked_bytecode_record_off = at
            off, length = struct.unpack_from("<II", self.blob, at)
            self._require_range("linked-bytecode payload", off, length)
            ends = struct.unpack_from(
                "<" + "I" * BUN_LINKED_BYTECODE_REGION_COUNT, self.blob, at + 8)
            if not length:
                raise BunFormatError("linked-bytecode payload is empty")
            if any(a > b for a, b in zip(ends, ends[1:])) or ends[-1] != length:
                raise BunFormatError("linked-bytecode region ends are not sorted or "
                                     "do not end at the payload length")
            self.linked_bytecode_payload = (off, length)
            self.linked_bytecode_region_ends = ends
            at += BUN_LINKED_BYTECODE_RECORD_SIZE

        self.compiled_program_record_off = None
        self.compiled_program_record_end = None
        self.compiled_program = (0, 0)
        self.compiled_program_flags = 0
        self.compiled_program_entries = ()
        self.compiled_program_source_path_order = ()
        self._compiled_program_paths = ()
        if self.flags & BUN_FLAG_HAS_COMPILED_PROGRAM:
            at = self._parse_compiled_program(at)

        self.optional_tail_off = self.modules_off + self.modules_len
        self.optional_tail_end = at

    @property
    def compiled_program_image(self):
        """Read-only view of the bounded BUNAOT01 image, or None for source graphs.

        The engine's internal image is opaque. This reader validates its graph
        descriptor, signature and extent, not the inner JSC AOT structures.
        """
        if self.compiled_program_record_off is None:
            return None
        off, length = self.compiled_program
        return self.blob[off:off + length]

    @property
    def compiled_program_records(self):
        """Checked read-only JSC records, or None for a source-bearing graph."""
        image = self.compiled_program_image
        if image is None:
            return None
        if not hasattr(self, '_compiled_records'):
            self._compiled_records = _CompiledProgramRecords(image)
        return self._compiled_records

    def builtin_table_at(self, address):
        """Decode records at a linked-table address established by the caller.

        This accessor checks records and their token namespace. Runtime
        ownership requires a separate proof of the actual code or binding.
        """
        records = self.compiled_program_records
        if records is None:
            raise NotImplementedError("linked builtin records require a compiled program")
        return _LinkedBuiltinTable(self.elf, records.compiler_identity, address)

    def native_class_info_at(self, address):
        """Decode an explicit ClassInfo address; current ownership is external."""
        records = self.compiled_program_records
        if records is None:
            raise NotImplementedError('native ClassInfo requires a compiled program')
        return _NativeRuntimeMetadata(self.elf, records.compiler_identity).class_info(address)

    def native_property_table_at(self, address):
        """Decode native public-key declarations and their checked hash links.

        The rows describe engine properties. Current object fields and the
        owning ClassInfo chain remain separate application-level observations.
        """
        records = self.compiled_program_records
        if records is None:
            raise NotImplementedError('native property tables require a compiled program')
        return _NativeRuntimeMetadata(self.elf, records.compiler_identity).property_table(address)

    def _parse_compiled_program(self, at):
        """Validate the compiled_program.rs record, without decoding engine data."""
        start = at

        def take(size, label):
            nonlocal at
            end = self._need_optional_bytes(at, size, "compiled-program " + label)
            result = self.blob[at:end]
            at = end
            return result

        def word(label):
            return struct.unpack("<I", take(4, label))[0]

        def text(value, label, *, allow_empty=True):
            if not allow_empty and not value:
                raise BunFormatError(f"compiled-program {label} is empty")
            if 0 in value:
                raise BunFormatError(f"compiled-program {label} contains NUL")
            try:
                return bytes(value).decode("utf-8", "strict")
            except UnicodeError as exc:
                raise BunFormatError(f"compiled-program {label} is not UTF-8") from exc

        paths = []

        def pointed_path(off, length, label):
            # append_entry_point_paths writes append_count_z for both pointers.
            # Even an empty path owns its NUL byte.
            if off + length >= self.modules_off:
                raise BunFormatError(f"compiled-program {label} is not before the module table")
            value = self.blob[off:off + length]
            decoded = text(value, label)
            if self.blob[off + length] != 0:
                raise BunFormatError(f"compiled-program {label} is not NUL-terminated")
            paths.append((label, off, length + 1))
            return decoded

        off, length, count, flags = struct.unpack("<IIII", take(16, "header"))
        unknown = flags & ~BUN_COMPILED_PROGRAM_KNOWN_FLAGS
        if unknown:
            raise NotImplementedError(
                f"compiled-program uses unknown flag bits 0x{unknown:x}")
        if not length:
            raise BunFormatError("compiled-program image is empty")
        if off + length > self.modules_off:
            raise BunFormatError("compiled-program image is not before the module table")
        if ((self.section_header_size + off) % 8 or length % 8):
            raise BunFormatError("compiled-program image is not 8-byte aligned")
        if bytes(self.blob[off:off + 8]) != BUN_COMPILED_PROGRAM_MAGIC:
            raise NotImplementedError("unsupported compiled-program image signature (expected BUNAOT01)")
        if count > len(self.modules):
            raise BunFormatError("compiled-program entry count exceeds module count")
        records = take(count * 16, "entry points")
        order = tuple(n[0] for n in struct.iter_unpack("<I", take(count * 4, "source-path order")))
        if sorted(order) != list(range(count)):
            raise BunFormatError("compiled-program source-path order is not a permutation")
        module_paths = take(count * 8, "module paths")
        entries = []
        previous_index = -1
        for i in range(count):
            file_index, module_id, source_off, source_len = struct.unpack_from("<IIII", records, i * 16)
            if not previous_index < file_index < len(self.modules):
                raise BunFormatError("compiled-program file indices are not strictly increasing or in range")
            previous_index = file_index
            module_off, module_len = struct.unpack_from("<II", module_paths, i * 8)
            entries.append({
                "file_index": file_index,
                "module_id": module_id,
                "source_path": pointed_path(source_off, source_len, f"entry[{i}].source_path"),
                "module_path": pointed_path(module_off, module_len, f"entry[{i}].module_path"),
            })

        def names(label, *, further=False):
            name_count = word(label + " count")
            size = word(label + " size")
            block = take(size, label)
            cursor = 0

            def get_word():
                nonlocal cursor
                if cursor + 4 > len(block):
                    raise BunFormatError(f"compiled-program {label} record is truncated")
                result = struct.unpack_from("<I", block, cursor)[0]
                cursor += 4
                return result

            def get_text(length):
                nonlocal cursor
                if cursor + length > len(block):
                    raise BunFormatError(f"compiled-program {label} path is truncated")
                result = bytes(block[cursor:cursor + length])
                cursor += length
                text(result, label)
                return result

            # Each record uses at least four words, even with empty strings.
            if name_count > size // 16:
                raise BunFormatError(f"compiled-program {label} count exceeds record space")
            previous = None
            if further:
                for _ in range(name_count):
                    length = get_word()
                    if length == 0xFFFFFFFF:
                        raise BunFormatError("compiled-program further package path is absent")
                    name = get_text(length)
                    for _ in range(2):
                        length = get_word()
                        if length != 0xFFFFFFFF:
                            get_text(length)
                    if get_word() not in (0, 1):
                        raise BunFormatError("compiled-program further package flag is invalid")
                    if previous is not None and name <= previous:
                        raise BunFormatError("compiled-program package names are not strictly sorted")
                    previous = name
            else:
                cursor = name_count * 16
                for i in range(name_count):
                    length, required, imported, hidden = struct.unpack_from("<IIII", block, i * 16)
                    if any(index != 0xFFFFFFFF and index >= count for index in (required, imported)):
                        raise BunFormatError("compiled-program package entry index is out of range")
                    if hidden & ~7:
                        raise NotImplementedError("compiled-program package uses unknown flags")
                    name = get_text(length)
                    if previous is not None and name <= previous:
                        raise BunFormatError("compiled-program package names are not strictly sorted")
                    previous = name
            if cursor != size:
                raise BunFormatError(f"compiled-program {label} has unconsumed bytes")

        names("package names")
        alias_count = word("path-alias count")
        aliases = take(alias_count * 16, "path-alias records")
        for folder_len, key_len, target_len, is_base_url in struct.iter_unpack("<IIII", aliases):
            if is_base_url not in (0, 1):
                raise BunFormatError("compiled-program path-alias flag is invalid")
            for size, label in ((folder_len, "alias folder"), (key_len, "alias key"),
                                (target_len, "alias target")):
                text(take(size, label), label)
        # These fields are byte strings or encoded lists defined by the resolver.
        # Their internal contents are not needed for read-only graph inspection.
        for flag, label in ((4, "root below working directory"), (16, "root folders"),
                            (32, "root from executable"), (128, "root on build machine"),
                            (256, "assets at root")):
            if flags & flag:
                value = take(word(label + " length"), label)
                if flag in (4, 32, 128):
                    text(value, label)
        if flags & 1024:
            word("levels above root")
        if flags & 64:
            names("further package names", further=True)
        for flag, label in ((2048, "refused data"), (4096, "build loaders"),
                            (8192, "filesystem-only files")):
            if flags & flag:
                take(word(label + " length"), label)

        self.compiled_program_record_off = start
        self.compiled_program_record_end = at
        self.compiled_program = (off, length)
        self.compiled_program_flags = flags
        self.compiled_program_entries = tuple(entries)
        self.compiled_program_source_path_order = order
        self._compiled_program_paths = tuple(paths)
        return at

    def _require_source_graph(self):
        if self.flags & BUN_FLAG_HAS_COMPILED_PROGRAM:
            raise NotImplementedError(
                "compiled-program graphs support read-only module and asset inspection; "
                "JavaScript source extraction, rewriting, compaction and recovery are unsupported")

    def _runtime_blob_vaddr(self):
        # PE section VirtualAddress is an RVA (v5 compatibility); runtime
        # alignment uses the absolute loaded address. ELF already uses VAs.
        base = self.pe.image_base if self.pe is not None else 0
        return base + self.bun_section["vaddr"] + self.section_header_size

    def _validate_structure(self):
        """Validate the serializer invariants the surgical writer depends on."""
        modules_end = self.modules_off + self.modules_len
        if self.optional_tail_off != modules_end or self.optional_tail_end > self.offsets_off:
            raise BunFormatError("optional records overlap the offsets structure")

        # compile_exec_argv is serialized after the optional records. Its
        # StringPointer length excludes the NUL terminator. A zero-length pointer
        # may be the (0,0) tombstone or point at the serializer's empty NUL.
        if self.compile_argv_len:
            end = self.compile_argv_off + self.compile_argv_len
            if self.compile_argv_off < self.optional_tail_end or end >= self.offsets_off:
                raise BunFormatError("compile-exec-argv is not after the optional records")
            if self.blob[end] != 0:
                raise BunFormatError("compile-exec-argv is not NUL-terminated")
            if 0 in self.blob[self.compile_argv_off:end]:
                raise BunFormatError("compile-exec-argv contains an interior NUL")
        elif self.compile_argv_off != 0:
            if not self.optional_tail_end <= self.compile_argv_off <= self.offsets_off:
                raise BunFormatError("empty compile-exec-argv placeholder is out of order")

        regions = []
        names = set()
        runtime_base = self._runtime_blob_vaddr()

        def add_region(label, off, length, terminator=0, alignment=None,
                       allow_after_table=False):
            if length == 0:
                return
            end = off + length
            owned_end = end + terminator
            before_table = owned_end <= self.modules_off
            after_table = (allow_after_table and off >= self.optional_tail_end
                           and owned_end <= self.offsets_off)
            if off < 0 or owned_end < end or not (before_table or after_table):
                raise BunFormatError(
                    f"{label} range (including terminator/padding) intersects "
                    "the module table or metadata tail")
            if terminator and any(self.blob[end:end + terminator]):
                raise BunFormatError(f"{label} is not correctly NUL-terminated")
            if alignment and (runtime_base + off) % alignment:
                raise BunFormatError(
                    f"{label} runtime address is not {alignment}-byte aligned")
            regions.append((off, owned_end, label))

        def add_bytecode(label, off, length, *, allow_empty=False):
            if self.linked_bytecode_record_off is None:
                add_region(label, off, length, alignment=BUN_BYTECODE_ALIGNMENT)
                return
            # Bun checks module lengths before using their entries, but selects
            # builtin entries by offset even when their recorded length is zero.
            if not length and allow_empty:
                return
            start, size = self.linked_bytecode_payload
            if not (start <= off < start + size and off + length == start + size):
                raise BunFormatError(
                    f"{label} must start inside the linked-bytecode payload "
                    "and end at its end")
            # These are overlapping views into one payload, not separately
            # allocated regions. Only the payload's start needs alignment.

        add_region("linked-bytecode payload", *self.linked_bytecode_payload,
                   alignment=BUN_BYTECODE_ALIGNMENT)
        add_region("compiled-program image", *self.compiled_program)
        for label, off, owned_length in self._compiled_program_paths:
            add_region("compiled-program " + label, off, owned_length)
        for m in self.modules:
            i = m["index"]
            if not 0 <= m["encoding"] <= 2:
                raise BunFormatError(f"module[{i}] has invalid Encoding {m['encoding']}")
            if not 0 <= m["loader"] <= BUN_MAX_LOADER:
                raise BunFormatError(f"module[{i}] has invalid Loader {m['loader']}")
            if not 0 <= m["module_format"] <= 2:
                raise BunFormatError(
                    f"module[{i}] has invalid ModuleFormat {m['module_format']}")
            if not 0 <= m["side"] <= 1:
                raise BunFormatError(f"module[{i}] has invalid FileSide {m['side']}")

            name = m["name_bytes"]
            if not _valid_bun_name(name, self.container):
                raise BunFormatError(f"module[{i}].name is not below /$bunfs/")
            if b"\x00" in name:
                raise BunFormatError(f"module[{i}].name contains an interior NUL")
            if name in names:
                raise BunFormatError(f"duplicate embedded module name {name!r}")
            names.add(name)

            add_region(f"module[{i}].name", *m["name"], terminator=1)
            contents_term = 2 if m["encoding"] == 2 else 1
            if m["encoding"] == 2:
                off, length = m["contents"]
                if length and ((runtime_base + off) % 2 or length % 2):
                    raise BunFormatError(
                        f"module[{i}].contents is invalid UTF-16 storage")
            add_region(
                f"module[{i}].contents", *m["contents"], terminator=contents_term,
                allow_after_table=(m["loader"] in _JS_LOADERS
                                   and m["module_format"] in (1, 2)))
            add_region(f"module[{i}].sourcemap", *m["sourcemap"])
            add_bytecode(f"module[{i}].bytecode", *m["bytecode"], allow_empty=True)
            add_region(f"module[{i}].moduleInfo", *m["moduleInfo"])
            add_region(
                f"module[{i}].bytecodeOriginPath", *m["bytecodeOriginPath"],
                terminator=1)
            origin_off, origin_len = m["bytecodeOriginPath"]
            if origin_len and 0 in self.blob[origin_off:origin_off + origin_len]:
                raise BunFormatError(
                    f"module[{i}].bytecodeOriginPath contains an interior NUL")

        for entry in self.builtin_bytecode:
            add_bytecode(f"builtin-bytecode[{entry['index']}].bytes", *entry["bytes"])
        add_region(
            "bytecode-string-table", *self.bytecode_string_table,
            alignment=BUN_BYTECODE_ALIGNMENT)
        add_region("module-info-string-table", *self.module_info_string_table)
        add_region("prelinked-module-graph", *self.prelinked_module_graph,
                   alignment=BUN_BYTECODE_ALIGNMENT)

        if self.compile_argv_len:
            regions.append((self.compile_argv_off,
                            self.compile_argv_off + self.compile_argv_len + 1,
                            "compile-exec-argv"))
        elif self.compile_argv_off and self.compile_argv_off < self.offsets_off:
            # Even an empty, allocated argv terminator must not be overwritten
            # by an appended source region. Placeholder at offsets_off owns none.
            if self.blob[self.compile_argv_off] != 0:
                raise BunFormatError("empty compile-exec-argv is not NUL-terminated")
            regions.append((self.compile_argv_off, self.compile_argv_off + 1,
                            "empty compile-exec-argv"))

        if len({entry["id"] for entry in self.builtin_bytecode}) != len(self.builtin_bytecode):
            raise BunFormatError("duplicate builtin-bytecode id")
        self.regions = tuple(sorted(regions, key=lambda r: (r[0], r[1], r[2])))
        regions = list(self.regions)
        for previous, current in zip(regions, regions[1:]):
            if previous[1] > current[0]:
                raise BunFormatError(
                    f"embedded regions overlap: {previous[2]} [{previous[0]}, "
                    f"{previous[1]}) and {current[2]} [{current[0]}, {current[1]})")

        if self.flags & BUN_FLAG_SOURCE_TEXT_CONTIGUOUS:
            contents = [r for r in regions
                        if r[2].startswith("module[") and r[2].endswith(".contents")]
            if contents:
                lo = min(r[0] for r in contents)
                hi = max(r[1] for r in contents)
                protected = [(self.modules_off, self.optional_tail_end, "module tables")]
                content_labels = {r[2] for r in contents}
                protected += [r for r in regions if r[2] not in content_labels]
                if any(_ranges_overlap(lo, hi, a, b) for a, b, _ in protected):
                    raise BunFormatError("SOURCE_TEXT_CONTIGUOUS spans non-source data")

    def source_hash(self, module):
        """Return a module's stored source hash, or 0 when the table is absent."""
        index = module if isinstance(module, int) else module["index"]
        if not 0 <= index < len(self.modules):
            raise BunFormatError(f"source-hash module index {index} is out of range")
        if self.source_hashes_off is None:
            return 0
        return struct.unpack_from("<I", self.blob, self.source_hashes_off + index * 4)[0]

    # -- module lookup ------------------------------------------------------

    @staticmethod
    def is_entrypoint_name(name):
        """Recognize Claude's packed entrypoint names across Bun generations.

        Modern native builds pack the bootstrap as plain `cli` (under either
        `/$bunfs/root/` or `B:/~BUN/root/`). Older builds used `claude`,
        `claude.exe`, or the source path. The offsets-struct entry_point_id is
        still authoritative; this name check is only a consistency check.
        """
        return (
            name == "cli"
            or name.endswith("/cli")
            or name == "claude"
            or name.endswith("/claude")
            or name == "claude.exe"
            or name.endswith("/claude.exe")
            or name == "src/entrypoints/cli.js"
            or name.endswith("/src/entrypoints/cli.js")
        )

    def bytecode_origin_path(self, rec):
        """Return the module's recorded pre-compile source path, or '' when it
        has none: the 36-byte record form has no such field, and a module built
        without bytecode leaves it empty."""
        off, length = rec.get("bytecodeOriginPath", (0, 0))
        if length == 0:
            return ""
        self._require_range(
            f"module[{rec.get('index', '?')}].bytecodeOriginPath", off, length)
        try:
            return bytes(self.blob[off:off + length]).decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BunFormatError(
                f"module[{rec.get('index', '?')}].bytecodeOriginPath is not UTF-8") from exc

    def is_entrypoint_record(self, rec):
        """True if `rec` is recognizable as the Claude entrypoint, by either of
        two checks. Both are needed because each one goes blind on builds the
        other still reads:

          - The module name is the path bun packed the file under, and it gets
            renamed: 2.1.232 changed it from src/entrypoints/cli.js to plain
            cli, which the name check does not match.
          - bytecodeOriginPath is the source path bun records alongside the
            bytecode. It survived that rename, but it is absent in the 36-byte
            record form and empty in any module compiled without bytecode.
        """
        if self.bytecode_origin_path(rec).endswith(ENTRYPOINT_ORIGIN_SUFFIX):
            return True
        return self.is_entrypoint_name(rec["name_str"])

    def entrypoint_module(self):
        """Return the entrypoint module record.

        Prefer the offsets-struct `entry_point_id` (the value bun itself uses to
        dispatch at startup); if the module at that index is also recognizable
        as the entrypoint by name or by recorded source path, return it. If
        neither check recognizes it, refuse with BunFormatError rather than
        silently falling back to a search, since a silent fallback could patch
        the wrong module and still pass superficial smoke tests. Out-of-range
        indices are invalid, even when a recognizable module exists elsewhere.
        """
        if 0 <= self.entry_point_id < len(self.modules):
            indexed = self.modules[self.entry_point_id]
            if (self.is_entrypoint_record(indexed)
                    or (indexed["name_str"].replace("\\", "/") in ("/$bunfs/root/cli", "B:/~BUN/root/cli")
                        and indexed["loader"] in _JS_LOADERS
                        and indexed["module_format"] in (1, 2))):
                return indexed
            raise BunFormatError(
                f"entry_point_id and the entrypoint checks disagree: bun says "
                f"module {self.entry_point_id} ({indexed['name_str']!r}, source "
                f"path {self.bytecode_origin_path(indexed)!r}) is the "
                f"entrypoint, but neither its name nor its recorded source path "
                f"identifies it as the Claude entrypoint. Refusing to silently "
                f"patch a different module.")
        raise BunFormatError("entry_point_id is outside the module table")

    def read_field(self, rec, field):
        off, length = rec[field]
        # Records produced by _read_modules are already range-checked; this is a
        # defensive guard for callers that hand in synthesized records.
        self._require_range(f"module[{rec.get('index', '?')}].{field}", off, length)
        return bytes(self.blob[off:off + length])

    def source_modules(self):
        """Return the embedded modules represented by extract_js().

        Older Claude binaries use one bundled CJS entrypoint plus separate CJS
        native-addon wrappers. Newer Bun code splitting stores the program as
        many ESM chunks. Both forms contain independently executable JavaScript
        records, so omitting the non-entrypoint records would make the advertised
        editing surface incomplete. Include every JS-like ESM/CJS module and let
        the reversible multi-module envelope preserve their identities.
        """
        self._require_source_graph()
        entrypoint = self.entrypoint_module()
        modules = [
            m for m in self.modules
            if m["loader"] in _JS_LOADERS and m["module_format"] in (1, 2)
        ]
        if not any(m["index"] == entrypoint["index"] for m in modules):
            raise BunFormatError(
                f"entrypoint module {entrypoint['index']} is not an executable "
                f"JavaScript record (Loader={entrypoint['loader']}, "
                f"ModuleFormat={entrypoint['module_format']})")
        if len(modules) == 1:
            modules = [entrypoint]

        for m in modules:
            source = self.read_source(m)  # strict decoding, including NUL rejection
            if len(modules) > 1 and _MULTI_MODULE_MARKER in source:
                raise BunFormatError(
                    f"module {m['index']} contains the reserved bundle marker")
        return modules

    def read_source(self, rec):
        """Return strict UTF-8 source without newline or Unicode normalization.

        read_field(..., "contents") remains the raw-storage accessor. UTF-16
        with unpaired surrogates is refused, rather than replacing characters.
        """
        self._require_source_graph()
        if rec["loader"] not in _JS_LOADERS or rec["module_format"] not in (1, 2):
            raise BunFormatError(f"module[{rec['index']}] is not executable JavaScript")
        raw = self.read_field(rec, "contents")
        encoding = rec["encoding"]
        try:
            codec = BUN_TEXT_ENCODINGS[encoding]
            if encoding == 1 and raw.isascii():
                source = raw
            else:
                source = raw.decode(codec, "strict").encode("utf-8", "strict")
        except (KeyError, UnicodeError) as exc:
            raise BunFormatError(
                f"module[{rec['index']}] has invalid source encoding {encoding}") from exc
        if b"\x00" in source:
            raise BunFormatError(f"module[{rec['index']}] source contains an interior NUL")
        return source

    def extract_js(self):
        """Return the complete patchable JavaScript source.

        Source is returned as UTF-8, without Unicode or newline normalization.
        A single-module build returns its source directly. Multi-module CJS/ESM
        builds add reversible comment markers; repack_with_js() maps each edit
        back to its original record. Use read_field() for original storage bytes.
        """
        modules = self.source_modules()
        if len(modules) == 1:
            return self.read_source(modules[0])
        return _join_source_modules(self, modules)


# ---------------------------------------------------------------------------
# Surgical in-place edit of the bun blob
# ---------------------------------------------------------------------------

def _apply_blob_edits(img, edits):
    """Apply owned-region edits and return a remapped bun blob.

    Public callers edit module ``contents``. The lower-level mapping remains
    useful to tests, but every changed source module is handled specially:
    source hash, bytecode, module-info and sourcemap are detached so neither JSC
    evaluation nor Bun's import/export analysis can silently use stale state.
    An effective edit also detaches the source-dependent prelinked graph and
    its file map. Fixed-size runtime options are preserved byte-for-byte.

    All StringPointers in the module table and optional tail are remapped. The
    original physical cache bytes stay in the blob as unreachable padding; this
    keeps the operation surgical and avoids a full graph reserialization.
    """
    img._require_source_graph()
    blob = img.blob
    ms = img.module_struct_size
    field_order = _FIELD_ORDER_52 if ms == 52 else _FIELD_ORDER_36

    if not isinstance(edits, dict):
        raise TypeError("edits must be a dict keyed by (module_index, field_name)")

    # Resolve and normalize each effective edit. Identity replacements are
    # deliberately discarded: they must not invalidate compiled state, which is
    # what keeps the no-op round trip byte-identical.
    edit_list = []
    zero_length_contents = []
    changed_source_modules = set()
    source_encodings = {}
    multiple_sources = sum(m["loader"] in _JS_LOADERS and m["module_format"] in (1, 2)
                           for m in img.modules) > 1
    edited_values = {}
    for key, replacement in edits.items():
        if not (isinstance(key, tuple) and len(key) == 2):
            raise BunFormatError("edit keys must be (module_index, field_name)")
        mi, field = key
        if type(mi) is not int or not 0 <= mi < len(img.modules):
            raise BunFormatError(f"edit module index {mi!r} is out of range")
        if field not in field_order:
            raise BunFormatError(
                f"field {field!r} is not present in the {ms}-byte module record")
        if not isinstance(replacement, (bytes, bytearray, memoryview)):
            raise TypeError(f"replacement for module[{mi}].{field} is not bytes-like")
        new_bytes = bytes(replacement)
        if len(new_bytes) > 0xFFFFFFFF:
            raise BunFormatError(f"replacement for module[{mi}].{field} exceeds u32 length")

        rec = img.modules[mi]
        off, length = rec[field]
        if field == "contents":
            # Public and low-level source replacements are UTF-8, not raw
            # storage. This semantic comparison preserves an original UTF-16
            # or Latin-1 body byte-for-byte on a no-op.
            is_source = rec["loader"] in _JS_LOADERS and rec["module_format"] in (1, 2)
            if is_source:
                _validate_utf8_source(new_bytes, f"module[{mi}] replacement")
                if multiple_sources and _MULTI_MODULE_MARKER in new_bytes:
                    raise BunFormatError(
                        f"module[{mi}] replacement contains the reserved bundle marker")
                if img.read_source(rec) == new_bytes:
                    continue
                source_encodings[mi] = 1 if rec["encoding"] == 1 and new_bytes.isascii() else 0
            else:
                # The private raw-field API is also used for ASCII text assets.
                # It must not silently transcode a non-source binary field.
                if blob[off:off + length] == new_bytes:
                    continue
                if rec["encoding"] != 1 or not new_bytes.isascii():
                    raise NotImplementedError("non-source contents edits require ASCII Latin-1")
            changed_source_modules.add(mi)
        elif blob[off:off + length] == new_bytes:
            continue
        if field == "bytecode" and img.linked_bytecode_record_off is not None:
            raise BunFormatError("cannot edit an individual linked-bytecode entry")
        edited_values[(mi, field)] = new_bytes
        if length == 0 and new_bytes:
            if field != "contents":
                raise BunFormatError(
                    f"cannot grow zero-length field module[{mi}].{field} "
                    f"(offset={off}): the field reserves no bytes in the blob")
            zero_length_contents.append((mi, new_bytes))
            continue
        if field == "contents":
            # Own both bytes and terminator. UTF-16 uses two terminator bytes;
            # the new UTF-8/ASCII representation uses one, with no dead copy.
            old_term = 2 if rec["encoding"] == 2 else 1
            edit_list.append((off, length + old_term, mi, field, new_bytes + b"\0"))
        else:
            edit_list.append((off, length, mi, field, new_bytes))

    # Empty source fields own no bytes to replace. Allocate their new UTF-8
    # source (plus NUL) immediately before the module table, then point the
    # record at that inserted island. Clear SOURCE_TEXT_CONTIGUOUS because the
    # new source may no longer belong to the serializer's original source run.
    zero_length_lookup = {}
    zero_length_block = bytearray()
    for mi, new_bytes in sorted(zero_length_contents, key=lambda item: item[0]):
        relative = len(zero_length_block)
        zero_length_block.extend(new_bytes)
        zero_length_block.append(0)
        zero_length_lookup[(mi, "contents")] = (relative, len(new_bytes))
    if zero_length_block:
        edit_list.append((
            img.modules_off, 0, -1, "zero-length-source-allocation",
            bytes(zero_length_block),
        ))

    edit_list.sort(key=lambda e: (e[0], e[1], e[2], e[3]))
    for a, b in zip(edit_list, edit_list[1:]):
        if a[0] + a[1] > b[0]:
            raise BunFormatError(
                f"overlapping blob edits are not supported: module[{a[2]}].{a[3]} "
                f"and module[{b[2]}].{b[3]}")

    def make_deltas(splices):
        return [
            (off + length, len(new_bytes) - length)
            for (off, length, _mi, _field, new_bytes) in splices
        ]

    def remap_with(pos, deltas):
        shift = 0
        for end, delta in deltas:
            if pos >= end:
                shift += delta
        value = pos + shift
        if value < 0 or value > 0xFFFFFFFF:
            raise BunFormatError(f"remapped bun offset {value} does not fit StringPointer")
        return value

    # Length-changing source edits can move later UTF-16 bodies or bytecode.
    # Insert the minimum zero padding immediately before each affected region,
    # in original-offset order, so its runtime address remains valid. Padding
    # is unreferenced and therefore does not change extracted JavaScript.
    runtime_base = img._runtime_blob_vaddr()
    alignment_targets = []
    for m in img.modules:
        if (m["encoding"] == 2 and m["contents"][1]
                and m["index"] not in changed_source_modules):
            alignment_targets.append(
                (m["contents"][0], 2, f"module[{m['index']}].contents"))
    for m in img.modules:
        if (img.linked_bytecode_record_off is None
                and m["index"] not in changed_source_modules):
            off, length = m["bytecode"]
            if length:
                alignment_targets.append(
                    (off, BUN_BYTECODE_ALIGNMENT,
                     f"module[{m['index']}].bytecode"))
    for entry in img.builtin_bytecode:
        off, length = entry["bytes"]
        if length and img.linked_bytecode_record_off is None:
            alignment_targets.append(
                (off, BUN_BYTECODE_ALIGNMENT,
                 f"builtin-bytecode[{entry['index']}].bytes"))
    if img.linked_bytecode_payload[1]:
        alignment_targets.append(
            (img.linked_bytecode_payload[0], BUN_BYTECODE_ALIGNMENT,
             "linked-bytecode payload"))
    if img.bytecode_string_table[1]:
        alignment_targets.append(
            (img.bytecode_string_table[0], BUN_BYTECODE_ALIGNMENT,
             "bytecode-string-table"))
    disable_prelinked = bool(edited_values) and img.prelinked_module_graph_record_off is not None
    if img.prelinked_module_graph[1] and not disable_prelinked:
        alignment_targets.append(
            (img.prelinked_module_graph[0], BUN_BYTECODE_ALIGNMENT,
             "prelinked-module-graph"))

    splice_list = list(edit_list)
    padding_serial = 0
    for off, alignment, label in sorted(
            alignment_targets, key=lambda item: (item[0], -item[1], item[2])):
        current_deltas = make_deltas(splice_list)
        new_off = remap_with(off, current_deltas)
        padding = (-(runtime_base + new_off)) % alignment
        if padding:
            # Internal insertions sort before an owned edit at the same offset,
            # making remap(off) point to the real region after its padding.
            splice_list.append(
                (off, 0, -1, f"alignment-padding-{padding_serial}:{label}",
                 b"\x00" * padding))
            padding_serial += 1
            splice_list.sort(key=lambda e: (e[0], 0 if e[1] == 0 else 1, e[2], e[3]))

    # The ELF metadata after `.bun` has its own modular-alignment contract. A
    # source edit of (say) +30 bytes must not move an 8-byte-aligned .symtab by
    # +30. Add unreferenced bytes immediately before the Bun offsets struct so
    # the complete section delta preserves every shifted object's original
    # residue without disturbing any source/cache region.
    current_delta = sum(delta for _end, delta in make_deltas(splice_list))
    bun_end = img.bun_section["foff"] + img.bun_section["size"]
    file_alignment = _required_container_shift_alignment(img.container, bun_end)
    file_padding = (-current_delta) % file_alignment
    if file_padding:
        splice_list.append((
            img.offsets_off, 0, -1, "elf-file-alignment-padding",
            b"\x00" * file_padding,
        ))
        splice_list.sort(key=lambda e: (e[0], 0 if e[1] == 0 else 1, e[2], e[3]))

    deltas = make_deltas(splice_list)

    def remap(pos):
        return remap_with(pos, deltas)

    # One mutable output buffer; memoryview slices avoid materializing every
    # unchanged source/bytecode run as an intermediate bytes object.
    new_size = len(blob) + sum(delta for _end, delta in deltas)
    if new_size < 0:
        raise BunFormatError("edits would produce a negative bun blob size")
    out = bytearray(new_size)
    source_cursor = 0
    dest_cursor = 0
    for off, length, _mi, _field, new_bytes in splice_list:
        unchanged = blob[source_cursor:off]
        out[dest_cursor:dest_cursor + len(unchanged)] = unchanged
        dest_cursor += len(unchanged)
        out[dest_cursor:dest_cursor + len(new_bytes)] = new_bytes
        dest_cursor += len(new_bytes)
        source_cursor = off + length
    tail = blob[source_cursor:]
    out[dest_cursor:dest_cursor + len(tail)] = tail

    new_modules_off = remap(img.modules_off)
    new_offsets_off = remap(img.offsets_off)
    # Unlike module tombstones, compile_exec_argv's zero-length pointer normally
    # names a real NUL after the optional records, so keep it in the same place
    # relative to shifted metadata.
    new_compile_argv_off = remap(img.compile_argv_off)
    edit_lookup = edited_values

    # Rebuild each fixed-size record in place. Only pointers/lengths and stale
    # cache fields change; enum bytes and record order are preserved.
    for m in img.modules:
        rc = new_modules_off + m["index"] * ms
        changed_source = m["index"] in changed_source_modules
        for field in field_order:
            off, length = m[field]
            edited = edit_lookup.get((m["index"], field))
            zero_alloc = zero_length_lookup.get((m["index"], field))
            if changed_source and field in ("sourcemap", "bytecode", "moduleInfo"):
                new_off, new_length = 0, 0
            elif zero_alloc is not None:
                relative, new_length = zero_alloc
                new_off = remap(img.modules_off) - len(zero_length_block) + relative
            elif edited is not None:
                new_off = remap(off) if length else off
                new_length = len(edited)
            else:
                new_off = remap(off) if length else off
                new_length = length
            struct.pack_into("<II", out, rc, new_off, new_length)
            rc += 8
        struct.pack_into(
            "<BBBB", out, rc,
            source_encodings.get(m["index"], m["encoding"]),
            m["loader"], m["module_format"], m["side"])

    # Optional-tail records are not part of modules_ptr.length. They still carry
    # pointers into the pre-table data and therefore need the same coordinate
    # transform as module fields.
    if img.source_hashes_off is not None:
        new_hashes_off = remap(img.source_hashes_off)
        for mi in changed_source_modules:
            struct.pack_into("<I", out, new_hashes_off + mi * 4, 0)

    for entry in img.builtin_bytecode:
        record_off = remap(entry["pointer_record_off"])
        off, length = entry["bytes"]
        struct.pack_into("<II", out, record_off, remap(off) if length else off, length)

    if img.bytecode_string_table_record_off is not None:
        record_off = remap(img.bytecode_string_table_record_off)
        off, length = img.bytecode_string_table
        struct.pack_into("<II", out, record_off, remap(off) if length else off, length)

    if img.module_info_string_table_record_off is not None:
        record_off = remap(img.module_info_string_table_record_off)
        off, length = img.module_info_string_table
        struct.pack_into("<II", out, record_off, remap(off) if length else off, length)

    if img.prelinked_module_graph_record_off is not None:
        record_off = remap(img.prelinked_module_graph_record_off)
        if disable_prelinked:
            # The cached link graph depends on source imports/exports. Detach
            # BOTH the graph pointer and its file-index map after any effective
            # edit. Keep the physical cache/map bytes as inert padding so an
            # equal-size edit does not reflow or duplicate module bodies.
            struct.pack_into("<III", out, record_off, 0, 0, 0)
            if img.runtime_options_record_off is not None:
                # Record order is flag-defined: runtime options now immediately
                # follow the empty 12-byte prelink record. The old map bytes and
                # old options copy remain unreferenced; argv stays where remapped.
                out[record_off + 12:record_off + 20] = img.runtime_options_bytes
        else:
            off, length = img.prelinked_module_graph
            struct.pack_into("<II", out, record_off,
                             remap(off) if length else off, length)

    if img.linked_bytecode_record_off is not None:
        record_off = remap(img.linked_bytecode_record_off)
        if disable_prelinked:
            record_off = remap(img.prelinked_module_graph_record_off) + 12
            if img.runtime_options_record_off is not None:
                record_off += 8
        off, length = img.linked_bytecode_payload
        struct.pack_into("<II", out, record_off, remap(off), length)
        struct.pack_into("<" + "I" * BUN_LINKED_BYTECODE_REGION_COUNT,
                         out, record_off + 8, *img.linked_bytecode_region_ends)

    # Rewrite the fixed trailer struct. byte_count is exactly the offset of this
    # struct in the serialized graph.
    struct.pack_into("<Q", out, new_offsets_off, new_offsets_off)
    struct.pack_into("<I", out, new_offsets_off + 8, new_modules_off)
    struct.pack_into("<I", out, new_offsets_off + 12, img.modules_len)
    struct.pack_into("<I", out, new_offsets_off + 16, img.entry_point_id)
    struct.pack_into("<I", out, new_offsets_off + 20, new_compile_argv_off)
    struct.pack_into("<I", out, new_offsets_off + 24, img.compile_argv_len)
    new_flags = img.flags
    if zero_length_block:
        new_flags &= ~BUN_FLAG_SOURCE_TEXT_CONTIGUOUS
    struct.pack_into("<I", out, new_offsets_off + 28, new_flags)
    return out


def _wrap_section(blob, section_header_size):
    """Materialize a wrapped section payload for low-level callers/tests."""
    if section_header_size == 8:
        header = struct.pack("<Q", len(blob))
    else:
        header = struct.pack("<I", len(blob))
    wrapped = bytearray(len(header) + len(blob))
    wrapped[:len(header)] = header
    wrapped[len(header):] = blob
    return wrapped


# ---------------------------------------------------------------------------
# ELF repack for a .bun-section size change
# ---------------------------------------------------------------------------

def _section_has_payload(s):
    return s["type"] != ELF_SHT_NOBITS and s["size"] > 0


def _required_file_shift_alignment(elf, bun_end):
    """Modular alignment every file object shifted after `.bun` must retain.

    A shift divisible by ``sh_addralign`` preserves each section's original
    file-offset residue (including producer-specific layouts that are not at
    residue zero). Preserve natural alignment of a relocated ELF header table
    as well. Every admitted alignment is a power of two, so the maximum is
    their least common multiple.
    """
    required = 1
    for section in elf.sections:
        if _section_has_payload(section) and section["foff"] >= bun_end:
            required = max(required, section["addralign"] or 1)
    if elf.e_shoff >= bun_end:
        required = max(required, 8)
    if elf.e_phoff >= bun_end:
        required = max(required, 8)
    return required


def _ranges_overlap(a_start, a_end, b_start, b_end):
    return max(a_start, b_start) < min(a_end, b_end)


def _find_containing_load_segments(elf, sec):
    sec_file_end = sec["foff"] + sec["size"]
    sec_virt_end = sec["vaddr"] + sec["size"]
    result = []
    for seg in elf.segments:
        if seg["type"] != ELF_PT_LOAD:
            continue
        contains_file = (
            seg["foff"] <= sec["foff"]
            and sec_file_end <= seg["foff"] + seg["filesz"]
        )
        contains_virt = (
            seg["vaddr"] <= sec["vaddr"]
            and sec_virt_end <= seg["vaddr"] + seg["memsz"]
        )
        if contains_file and contains_virt:
            result.append(seg)
    return result


def _validate_elf_patch_layout(elf, bs, *, for_resize):
    """Validate ownership and, optionally, the nonzero-resize geometry.

    Returns the unique PT_LOAD containing `.bun`. `for_resize=True` enforces
    the narrower canonical-writer scope: `.bun` is writable and is the final
    allocated/mapped payload, so changing its size cannot trample a later
    virtual mapping whose addresses we do not rewrite.
    """
    bun_off = bs["foff"]
    bun_end = bun_off + bs["size"]
    bun_vaddr = bs["vaddr"]
    bun_vend = bun_vaddr + bs["size"]

    if not (bs["flags"] & ELF_SHF_ALLOC):
        raise BunFormatError(".bun section is not allocated into memory")
    if not (bs["flags"] & ELF_SHF_WRITE):
        raise BunFormatError(".bun section is not writable")

    overlapping = []
    for section in elf.sections:
        if section["index"] == bs["index"] or not _section_has_payload(section):
            continue
        if _ranges_overlap(
                bun_off, bun_end,
                section["foff"], section["foff"] + section["size"]):
            overlapping.append(section)
    if overlapping:
        raise BunFormatError(
            ".bun overlaps other section payloads: "
            + ", ".join(s["name"] or f"<{s['index']}>" for s in overlapping))

    ph_end = elf.e_phoff + elf.e_phentsize * elf.e_phnum
    sh_end = elf.e_shoff + elf.e_shentsize * elf.e_shnum
    if _ranges_overlap(bun_off, bun_end, elf.e_phoff, ph_end):
        raise BunFormatError(".bun overlaps the ELF program-header table")
    if _ranges_overlap(bun_off, bun_end, elf.e_shoff, sh_end):
        raise BunFormatError(".bun overlaps the ELF section-header table")

    containing_loads = _find_containing_load_segments(elf, bs)
    if len(containing_loads) != 1:
        raise BunFormatError(
            f".bun must be covered by exactly one PT_LOAD (found {len(containing_loads)})")
    containing = containing_loads[0]
    if not (containing["flags"] & ELF_PF_WRITE):
        raise BunFormatError("the PT_LOAD containing .bun is not writable")
    if (bs["foff"] - containing["foff"]
            != bs["vaddr"] - containing["vaddr"]):
        raise BunFormatError(
            ".bun file offset and virtual address disagree within its PT_LOAD")

    intersecting_segments = []
    for seg in elf.segments:
        if seg["index"] == containing["index"] or seg["filesz"] == 0:
            continue
        if _ranges_overlap(
                bun_off, bun_end,
                seg["foff"], seg["foff"] + seg["filesz"]):
            intersecting_segments.append(seg)
    if intersecting_segments:
        raise BunFormatError(
            ".bun intersects unrelated file-backed segments: "
            + ", ".join(f"{seg['index']}:{seg['type']}" for seg in intersecting_segments))

    if not for_resize:
        return containing

    # Extending a segment with a pre-existing zero-fill tail would move the
    # virtual start of that tail without relocating symbols that may point into
    # it. The shipped section-form Claude layout has no such tail: Bun's final
    # writable mapping is fully file-backed after injection.
    if containing["filesz"] != containing["memsz"]:
        raise BunFormatError(
            "cannot resize .bun inside a PT_LOAD with a zero-fill memory tail")

    containing_file_end = containing["foff"] + containing["filesz"]
    mapped_tail = memoryview(elf.data)[bun_end:containing_file_end]
    if any(mapped_tail):
        raise BunFormatError(
            "cannot resize .bun before nonzero unsectioned bytes in its PT_LOAD")

    # A section or auxiliary program header that names bytes after `.bun` has
    # its own file/virtual-address relationship. The writer shifts file offsets
    # but intentionally does not rewrite arbitrary sh_addr/p_vaddr consumers,
    # so admit only anonymous zero padding in the containing mapping's tail and
    # no independently-described payload after the section.
    described_tail_sections = [
        section for section in elf.sections
        if section["index"] != bs["index"]
        and _section_has_payload(section)
        and bun_end <= section["foff"] < containing_file_end
    ]
    if described_tail_sections:
        raise BunFormatError(
            "cannot resize .bun before section payloads in its PT_LOAD tail: "
            + ", ".join(s["name"] or f"<{s['index']}>"
                        for s in described_tail_sections))

    later_aux_segments = [
        seg for seg in elf.segments
        if seg["index"] != containing["index"]
        and seg["type"] != ELF_PT_LOAD
        and seg["filesz"] > 0
        and seg["foff"] >= bun_end
    ]
    if later_aux_segments:
        raise BunFormatError(
            "cannot resize .bun before later file-backed segments: "
            + ", ".join(f"{seg['index']}:{seg['type']}"
                        for seg in later_aux_segments))

    # The writer changes neither sh_addr nor any later p_vaddr. Require `.bun`
    # to be the final allocated section, including SHT_NOBITS sections that have
    # no file payload but do occupy virtual memory.
    later_allocated = []
    overlapping_allocated_vaddr = []
    for section in elf.sections:
        if section["index"] == bs["index"] or not (section["flags"] & ELF_SHF_ALLOC):
            continue
        section_vend = section["vaddr"] + section["size"]
        if section["size"] and _ranges_overlap(
                bun_vaddr, bun_vend, section["vaddr"], section_vend):
            overlapping_allocated_vaddr.append(section)
        elif (section["vaddr"] >= bun_vend
              or (_section_has_payload(section) and section["foff"] >= bun_end)):
            later_allocated.append(section)
    if overlapping_allocated_vaddr:
        raise BunFormatError(
            ".bun overlaps allocated virtual sections: "
            + ", ".join(s["name"] or f"<{s['index']}>"
                        for s in overlapping_allocated_vaddr))
    if later_allocated:
        raise BunFormatError(
            "cannot resize .bun before later allocated sections: "
            + ", ".join(s["name"] or f"<{s['index']}>" for s in later_allocated))

    load_segments = [seg for seg in elf.segments if seg["type"] == ELF_PT_LOAD]
    later_loads = [
        seg for seg in load_segments
        if seg["index"] != containing["index"]
        and (
            seg["index"] > containing["index"]
            or seg["foff"] + seg["filesz"] > containing["foff"] + containing["filesz"]
            or seg["vaddr"] + seg["memsz"] > containing["vaddr"] + containing["memsz"]
        )
    ]
    if later_loads:
        raise BunFormatError(
            "cannot resize .bun unless its containing PT_LOAD is final: "
            + ", ".join(str(seg["index"]) for seg in later_loads))
    return containing


def _repack_section_elf_parts(orig_bytes, payload_parts):
    """Replace `.bun` from bytes-like parts without first joining the payload."""
    orig_bytes = orig_bytes if isinstance(orig_bytes, bytes) else bytes(orig_bytes)
    parts = tuple(memoryview(part) for part in payload_parts)
    payload_size = sum(len(part) for part in parts)
    elf = Elf64(orig_bytes)
    bun_sections = [section for section in elf.sections if section["name"] == ".bun"]
    if len(bun_sections) != 1:
        raise BunFormatError("expected exactly one .bun section during repack")
    bs = bun_sections[0]

    bun_off = bs["foff"]
    orig_size = bs["size"]
    bun_end = bun_off + orig_size
    growth = payload_size - orig_size
    new_file_size = len(orig_bytes) + growth
    if new_file_size < 0:
        raise BunFormatError(".bun resize would produce a negative file size")

    required_alignment = _required_file_shift_alignment(elf, bun_end)
    if growth % required_alignment:
        raise BunFormatError(
            f".bun resize delta {growth} violates required file alignment "
            f"{required_alignment}")

    containing = _validate_elf_patch_layout(elf, bs, for_resize=bool(growth))
    if growth:
        new_filesz = containing["filesz"] + growth
        new_memsz = containing["memsz"] + growth
        if new_filesz < 0 or new_memsz < 0 or new_filesz > new_memsz:
            raise BunFormatError(".bun resize would make the containing PT_LOAD invalid")

    # Allocate exactly one mutable final-size file buffer. The caller may pass
    # `[length_header, blob_bytearray]`, avoiding a second 100+ MB wrapped copy.
    new_bytes = bytearray(new_file_size)
    new_bytes[:bun_off] = orig_bytes[:bun_off]
    write_at = bun_off
    for part in parts:
        new_bytes[write_at:write_at + len(part)] = part
        write_at += len(part)
    new_bun_end = write_at
    new_bytes[new_bun_end:] = orig_bytes[bun_end:]

    def shift_if_after(value):
        return value + growth if value >= bun_end else value

    new_phoff = shift_if_after(elf.e_phoff)
    new_shoff = shift_if_after(elf.e_shoff)
    struct.pack_into("<Q", new_bytes, 32, new_phoff)
    struct.pack_into("<Q", new_bytes, 40, new_shoff)

    for section in elf.sections:
        header_off = new_shoff + section["index"] * elf.e_shentsize
        if section["index"] == bs["index"]:
            struct.pack_into("<Q", new_bytes, header_off + 32, payload_size)
        elif _section_has_payload(section) and section["foff"] >= bun_end:
            struct.pack_into("<Q", new_bytes, header_off + 24, section["foff"] + growth)

    for seg in elf.segments:
        header_off = new_phoff + seg["index"] * elf.e_phentsize
        if seg["index"] == containing["index"]:
            struct.pack_into("<Q", new_bytes, header_off + 32, seg["filesz"] + growth)
            struct.pack_into("<Q", new_bytes, header_off + 40, seg["memsz"] + growth)
        elif seg["filesz"] > 0 and seg["foff"] >= bun_end:
            struct.pack_into("<Q", new_bytes, header_off + 8, seg["foff"] + growth)

    return bytes(new_bytes)


def _repack_section_elf(orig_bytes, wrapped):
    """Replace `.bun` with one already-wrapped bytes-like payload."""
    return _repack_section_elf_parts(orig_bytes, (wrapped,))


def _repack_blob_elf(orig_bytes, blob, section_header_size):
    """Wrap and repack a blob without materializing a full wrapped copy."""
    if section_header_size == 8:
        header = struct.pack("<Q", len(blob))
    else:
        header = struct.pack("<I", len(blob))
    return _repack_section_elf_parts(orig_bytes, (header, blob))


# ---------------------------------------------------------------------------
# Multi-module source representation
# ---------------------------------------------------------------------------

def _join_source_modules(img, modules):
    out = bytearray(_MULTI_MODULE_HEADER)
    for module in modules:
        contents = img.read_source(module)
        if _MULTI_MODULE_MARKER in contents:
            raise BunFormatError(
                f"module {module['index']} contains the reserved bundle marker")
        name = img.read_field(module, "name")
        out += _MULTI_MODULE_MARKER
        out += str(module["index"]).encode("ascii")
        out += b" "
        out += name.hex().encode("ascii")
        out += b"\n"
        out += contents
    return bytes(out)


def split_extracted_js(extracted, *, single_module=False):
    """Split extract_js() output into (index, name, contents) records.

    Legacy single-module output returns one record with index and name set to
    None. Malformed multi-module markers raise BunFormatError instead of letting
    repacking assign edited source to the wrong embedded module.
    """
    data = _immutable_bytes(extracted, "extracted source")
    if single_module or not data.startswith(_MULTI_MODULE_HEADER):
        return [(None, None, data)]

    records = []
    seen = set()
    pos = len(_MULTI_MODULE_HEADER)
    while pos < len(data):
        if not data.startswith(_MULTI_MODULE_MARKER, pos):
            raise BunFormatError("malformed multi-module bundle marker")
        metadata_start = pos + len(_MULTI_MODULE_MARKER)
        metadata_end = data.find(b"\n", metadata_start)
        if metadata_end < 0:
            raise BunFormatError("unterminated multi-module bundle marker")
        metadata = data[metadata_start:metadata_end].split(b" ", 1)
        if len(metadata) != 2:
            raise BunFormatError("malformed multi-module bundle metadata")
        try:
            index = int(metadata[0])
            name = bytes.fromhex(metadata[1].decode("ascii"))
        except (ValueError, UnicodeDecodeError):
            raise BunFormatError("malformed multi-module bundle metadata") from None
        if index < 0 or index in seen or not name:
            raise BunFormatError("invalid multi-module bundle index or name")
        seen.add(index)

        contents_start = metadata_end + 1
        next_pos = data.find(_MULTI_MODULE_MARKER, contents_start)
        contents_end = len(data) if next_pos < 0 else next_pos
        records.append((index, name, data[contents_start:contents_end]))
        if next_pos < 0:
            pos = len(data)
        else:
            pos = next_pos

    if not records:
        raise BunFormatError("multi-module bundle contains no modules")
    return records


def changed_js_modules(original, modified, *, single_module=False):
    """Return records whose contents changed between two extraction results."""
    before = split_extracted_js(original, single_module=single_module)
    after = split_extracted_js(modified, single_module=single_module)
    before_ids = [(index, name) for index, name, _ in before]
    after_ids = [(index, name) for index, name, _ in after]
    if before_ids != after_ids:
        raise BunFormatError("multi-module bundle markers changed during patching")
    return [
        new
        for old, new in zip(before, after)
        if old[2] != new[2]
    ]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

def _immutable_bytes(value, label):
    if not isinstance(value, (bytes, bytearray, memoryview)):
        raise TypeError(f"{label} must be bytes-like")
    return value if isinstance(value, bytes) else bytes(value)


def _validate_utf8_source(source, label):
    if b"\0" in source:
        raise BunFormatError(f"{label} contains an interior NUL")
    try:
        source.decode("utf-8", "strict")
    except UnicodeError as exc:
        raise BunFormatError(f"{label} is not valid UTF-8") from exc


def _check_source_digest(data, expected):
    if expected is None:
        return
    if (not isinstance(expected, str) or len(expected) != 64
            or any(c not in "0123456789abcdef" for c in expected)):
        raise BunFormatError("expected_sha256 must be 64 lowercase hexadecimal characters")
    if hashlib.sha256(data).hexdigest() != expected:
        raise BunFormatError("binary changed since source extraction (SHA-256 mismatch)")


def extract_js_with_digest(data):
    """Return (executable_sha256, UTF8_envelope) from one immutable snapshot.

    Pass the digest as expected_sha256 when repacking. This binds edits to bytes,
    not a pathname, and is not an installation lock or signature verification.
    """
    data = _immutable_bytes(data, "binary")
    return hashlib.sha256(data).hexdigest(), extract_js(data)


def repack_module_sources(data, replacements, *, expected_sha256):
    """Replace explicit (index, full_name_bytes, UTF8_source_bytes) records.

    All targets are validated before output allocation. The required digest
    prevents stale work; callers with known in-memory snapshots can explicitly
    pass None to opt out. Inputs are never written or executed by this API.
    """
    data = _immutable_bytes(data, "binary")
    _check_source_digest(data, expected_sha256)
    img = _bun_image(data)
    allowed = {m["index"] for m in img.source_modules()}
    edits = {}
    for replacement in replacements:
        if not isinstance(replacement, (tuple, list)) or len(replacement) != 3:
            raise BunFormatError("replacement must be (index, name_bytes, source_bytes)")
        mi, name, contents = replacement
        if type(mi) is not int or mi not in allowed:
            raise BunFormatError(f"replacement module index {mi!r} is not executable JavaScript")
        key = (mi, "contents")
        if key in edits:
            raise BunFormatError(f"duplicate replacement module index {mi}")
        name = _immutable_bytes(name, "module name")
        if img.modules[mi]["name_bytes"] != name:
            raise BunFormatError(f"replacement name does not match module index {mi}")
        contents = _immutable_bytes(contents, "replacement source")
        _validate_utf8_source(contents, f"module[{mi}] replacement")
        edits[key] = contents
    new_blob = _apply_blob_edits(img, edits)
    return _repack_blob(img.data, new_blob, img.section_header_size)


def _buffers_equal(a, b):
    """Bound temporary comparison copies to 1 MiB (inputs may be views)."""
    if len(a) != len(b):
        return False
    for pos in range(0, len(a), 1 << 20):
        if bytes(a[pos:pos + (1 << 20)]) != bytes(b[pos:pos + (1 << 20)]):
            return False
    return True


def _equal_except(a, b, allowed_ranges):
    if len(a) != len(b):
        return False
    cursor = 0
    for start, end in sorted(allowed_ranges):
        if not 0 <= start <= end <= len(a):
            raise BunFormatError("invalid identity-comparison range")
        if start > cursor and not _buffers_equal(a[cursor:start], b[cursor:start]):
            return False
        cursor = max(cursor, end)
    return _buffers_equal(a[cursor:], b[cursor:])


def _verify_reference_elf(current, reference):
    """Verify a tail-resized ELF differs only in known geometry, not native code.

    Also checks all non-Bun tail bytes, including section headers and assets.
    Nothing is identified by scanning for apparent padding or a version string.
    """
    c, r = current.elf, reference.elf
    cb, rb = current.bun_section, reference.bun_section
    if (cb["foff"], cb["vaddr"], cb["index"], current.section_header_size) != (
            rb["foff"], rb["vaddr"], rb["index"], reference.section_header_size):
        raise BunFormatError("reference has a different Bun placement/header")
    cl = _validate_elf_patch_layout(c, cb, for_resize=True)
    rl = _validate_elf_patch_layout(r, rb, for_resize=True)
    for key in ("e_phoff", "e_phentsize", "e_phnum", "e_shentsize", "e_shnum", "e_shstrndx"):
        if getattr(c, key) != getattr(r, key):
            raise BunFormatError(f"reference ELF differs in {key}")
    if cl["index"] != rl["index"] or cl["hdr_off"] != rl["hdr_off"]:
        raise BunFormatError("reference has a different containing segment")
    ce, re = cl["foff"] + cl["filesz"], rl["foff"] + rl["filesz"]
    if c.e_phoff + c.e_phnum * c.e_phentsize > cb["foff"]:
        raise BunFormatError("reference compaction requires program headers before .bun")
    if c.e_shoff < ce or r.e_shoff < re or c.e_shoff - ce != r.e_shoff - re:
        raise BunFormatError("reference compaction requires matching file-only tails")
    if len(current.data) - ce != len(reference.data) - re:
        raise BunFormatError("reference has different non-Bun tail length")

    prefix_mask = [(40, 48), (cl["hdr_off"] + 32, cl["hdr_off"] + 48)]
    if not _equal_except(current._data_view[:cb["foff"]],
                         reference._data_view[:rb["foff"]], prefix_mask):
        raise BunFormatError("reference native executable bytes do not match")

    # Validate each field before masking the locations that a tail resize edits.
    masks = []
    delta = ce - re
    for cs, rs in zip(c.sections, r.sections):
        co = cs["hdr_off"] - ce
        if co < 0:
            raise BunFormatError("section header is outside the file-only tail")
        if cs["index"] == cb["index"]:
            masks.append((co + 32, co + 40))  # validated .bun extent
        elif _section_has_payload(rs) and rs["foff"] >= re:
            if cs["foff"] != rs["foff"] + delta:
                raise BunFormatError("reference tail section offset does not match")
            masks.append((co + 24, co + 32))
    if not _equal_except(current._data_view[ce:], reference._data_view[re:], masks):
        raise BunFormatError("reference non-Bun tail bytes do not match")


def compact_with_reference(data, reference_data, *, expected_sha256=None,
                           reference_sha256=None):
    """Recover append-writer overhead using a verified matching original.

    This is separate from ordinary repacking: a no-op never compacts implicitly.
    Accepted lineage keeps the original native executable, original Bun prefix,
    assets, cached payloads and optional records byte-exact, except for explicit
    JS source pointers/encoding and their cache tombstones. The prelinked cache
    may be disabled, with identical runtime options moved after its empty record.
    All new live sources
    must be after the original offsets structure; their compiled views must be
    detached. Only after that proof are the current UTF-8 sources replayed
    surgically onto the original. No input is written or executed.

    Reverted sources can regain their matching original caches. Unknown native,
    asset, argv, policy, or prefix changes are rejected instead of discarded.
    Unsupported old relocation/rebuild writers are not guessed at. There is no
    blind gap sweeping and no attempt to strip every historical cache payload.
    The original still must be trusted by the caller; hashes bind bytes but are
    not authenticity verification. Returns the input when canonical already or
    when replay would not make the file smaller.
    """
    data = _immutable_bytes(data, "binary")
    reference_data = _immutable_bytes(reference_data, "reference binary")
    _check_source_digest(data, expected_sha256)
    _check_source_digest(reference_data, reference_sha256)
    current, reference = _bun_image(data), _bun_image(reference_data)
    current_sources, reference_sources = current.source_modules(), reference.source_modules()
    _verify_reference_container(current, reference)
    if (current.module_struct_size, current.modules_len, current.entry_point_id) != (
            reference.module_struct_size, reference.modules_len, reference.entry_point_id):
        raise BunFormatError("reference module graph identity does not match")
    if [(m["index"], m["name_bytes"]) for m in current_sources] != [
            (m["index"], m["name_bytes"]) for m in reference_sources]:
        raise BunFormatError("reference executable module identities do not match")
    if (current.flags & ~BUN_FLAG_SOURCE_TEXT_CONTIGUOUS
            != reference.flags & ~BUN_FLAG_SOURCE_TEXT_CONTIGUOUS):
        raise BunFormatError("reference runtime policy/optional flags differ")
    if current.runtime_options_bytes != reference.runtime_options_bytes:
        raise BunFormatError("reference runtime options differ")
    if any(m["contents"][1] and m["contents"][0] >= reference.modules_off
           for m in reference.modules):
        raise BunFormatError("reference is not an original pre-table source layout")
    if data == reference_data:
        return data

    # A canonical output of this function is already compact. Exact regeneration
    # proves idempotence without accepting arbitrary changes to original regions.
    appended = [m for m in current_sources
                if m["contents"][0] >= current.optional_tail_end]
    replacements = [(m["index"], m["name_bytes"], current.read_source(m))
                    for m in current_sources]
    if not appended:
        candidate = repack_module_sources(reference_data, replacements, expected_sha256=None)
        if candidate == data:
            return data
        raise BunFormatError("binary is neither a verified append lineage nor canonical replay")
    if current.modules_off != reference.modules_off:
        raise BunFormatError("appended lineage moved the original module table")
    if current.offsets_off < reference.offsets_off:
        raise BunFormatError("binary truncated the reference Bun prefix")
    expected_optional_end = reference.optional_tail_end
    prelink_disabled = (bool(reference.prelinked_module_graph[1])
                        and current.prelinked_module_graph == (0, 0)
                        and not current.prelinked_module_files)
    masks = []
    if prelink_disabled:
        at = reference.prelinked_module_graph_record_off
        if current.prelinked_module_graph_record_off != at:
            raise BunFormatError("reference prelinked record placement differs")
        expected_optional_end = at + 12
        masks.append((at, at + 12))  # validated empty pointer/count
        if reference.runtime_options_record_off is not None:
            if current.runtime_options_record_off != at + 12:
                raise BunFormatError("reference runtime-options placement differs")
            expected_optional_end += 8
            masks.append((at + 12, at + 20))  # exact same scalar bytes, checked above
    if current.linked_bytecode_payload != reference.linked_bytecode_payload or (
            current.linked_bytecode_region_ends != reference.linked_bytecode_region_ends):
        raise BunFormatError("reference linked-bytecode descriptor differs")
    if reference.linked_bytecode_record_off is not None:
        expected_record = (expected_optional_end if prelink_disabled
                           else reference.linked_bytecode_record_off)
        if current.linked_bytecode_record_off != expected_record:
            raise BunFormatError("reference linked-bytecode record placement differs")
        if prelink_disabled:
            expected_optional_end += BUN_LINKED_BYTECODE_RECORD_SIZE
            masks.append((expected_record, expected_optional_end))
    if (current.compile_argv_off, current.compile_argv_len,
            current.optional_tail_off, current.optional_tail_end) != (
            reference.compile_argv_off, reference.compile_argv_len,
            reference.optional_tail_off, expected_optional_end):
        raise BunFormatError("reference argv/optional record placement differs")
    source_indices = {m["index"] for m in current_sources}
    ms = current.module_struct_size
    for cm, rm in zip(current.modules, reference.modules):
        i = cm["index"]
        at = current.modules_off + i * ms
        if _buffers_equal(current.blob[at:at + ms], reference.blob[at:at + ms]):
            if current.source_hash(i) != reference.source_hash(i):
                raise BunFormatError(f"unmodified module[{i}] has a changed source hash")
            continue
        if i not in source_indices:
            raise BunFormatError(f"non-JavaScript module[{i}] changed")
        for field in ("name", "loader", "module_format", "side"):
            if cm[field] != rm[field]:
                raise BunFormatError(f"module[{i}] identity/discriminants changed")
        off, length = cm["contents"]
        if off < reference.offsets_off:
            raise BunFormatError(f"module[{i}] was not appended after the original graph")
        if off + length > current.offsets_off:
            raise BunFormatError(f"module[{i}] appended source is out of bounds")
        if any(cm[field] != (0, 0) for field in ("bytecode", "moduleInfo", "sourcemap")):
            raise BunFormatError(f"appended module[{i}] retains compiled state")
        if cm["bytecodeOriginPath"] not in ((0, 0), rm["bytecodeOriginPath"]):
            raise BunFormatError(f"appended module[{i}] has an unknown origin override")
        if current.source_hash(i) != 0:
            raise BunFormatError(f"appended module[{i}] retains a source hash")
        masks.append((at, at + ms))
        if current.source_hashes_off is not None:
            masks.append((current.source_hashes_off + i * 4,
                          current.source_hashes_off + i * 4 + 4))
    if not _equal_except(current.blob[:reference.offsets_off],
                         reference.blob[:reference.offsets_off], masks):
        raise BunFormatError("reference Bun prefix differs outside allowed source metadata")

    # All retained opaque bytecode is identical to the original and therefore
    # cannot depend on appended bytes that did not exist when it was compiled.
    # Current sources are replayed; assets and runtime are verified above.
    candidate = repack_module_sources(reference_data, replacements, expected_sha256=None)
    return candidate if len(candidate) < len(data) else data


# ---------------------------------------------------------------------------
# Explicit import of tweakcc's shipped full-graph reserializer
# ---------------------------------------------------------------------------


def _tweakcc_entrypoint_name(name):
    """The exact POSIX name predicate in tweakcc a806feb's isClaudeModule()."""
    return (name in (b"claude", b"claude.exe", b"cli", b"src/entrypoints/cli.js")
            or name.endswith((b"/claude", b"/claude.exe", b"/cli",
                              b"/src/entrypoints/cli.js")))


class _TweakccRebuildImage(BunImage):
    """Bounded recovery reader, NOT a declaration that the input is runnable.

    Recognize the exact rebuildBunData packing used at a806feb: every field,
    including empty fields, owns one trailing NUL and has the next sequential
    offset; records follow the fields, followed immediately by argv and offsets.
    It has no optional records even when flags advertise them. Compiled payloads
    are read ONLY as opaque bounded bytes, never executed or treated as caches.
    Ordinary BunImage remains strict. This reader serves recovery,
    extract_tweakcc_js(), and the modules and extract commands, which fall back
    to it unless --strict is given. Repacking never falls back to it.
    """

    def _parse_optional_records(self):
        self._require_source_graph()
        self.compiled_program_record_off = None
        self.compiled_program_record_end = None
        self.compiled_program = (0, 0)
        self.compiled_program_flags = 0
        self.compiled_program_entries = ()
        self.compiled_program_source_path_order = ()
        self._compiled_program_paths = ()
        # The known writer omits these records. Do not read their advertised
        # locations, which can alias argv, offsets, or lie outside the section.
        self.optional_tail_off = self.modules_off + self.modules_len
        self.optional_tail_end = self.optional_tail_off
        self.source_hashes_off = None
        self.builtin_bytecode = []
        self.bytecode_string_table = (0, 0)
        self.bytecode_string_table_record_off = None
        self.module_info_string_table = (0, 0)
        self.module_info_string_table_record_off = None
        self.startup_module_count = 0
        self.startup_module_count_off = None
        self.prelinked_module_graph_record_off = None
        self.prelinked_module_graph_record_end = None
        self.prelinked_module_graph = (0, 0)
        self.prelinked_module_files = ()
        self.runtime_options_record_off = None
        self.runtime_options = None
        self.runtime_options_bytes = b""
        self.linked_bytecode_record_off = None
        self.linked_bytecode_payload = (0, 0)
        self.linked_bytecode_region_ends = ()

    def _validate_structure(self):
        fields = _FIELD_ORDER_52 if self.module_struct_size == 52 else _FIELD_ORDER_36
        cursor = 0
        names = set()
        for m in self.modules:
            for field in fields:
                off, length = m[field]
                # Checking *empty* pointers is essential: the known writer
                # serializes an allocated NUL, not an arbitrary tombstone.
                if off != cursor or off + length >= self.modules_off:
                    raise BunFormatError("not the recognized tweakcc sequential-field layout")
                if self.blob[off + length] != 0:
                    raise BunFormatError("tweakcc rebuilt field lacks its NUL terminator")
                cursor += length + 1
            name = m["name_bytes"]
            if not _valid_bun_name(name, self.container) or b"\0" in name or name in names:
                raise BunFormatError("invalid or duplicate tweakcc rebuilt module name")
            names.add(name)
            if (m["encoding"] not in (0, 1, 2)
                    or not 0 <= m["loader"] <= BUN_MAX_LOADER
                    or m["module_format"] not in (0, 1, 2)
                    or m["side"] not in (0, 1)):
                raise BunFormatError("invalid tweakcc rebuilt module discriminant")
            origin = self.read_field(m, "bytecodeOriginPath")
            if b"\0" in origin:
                raise BunFormatError("tweakcc rebuilt origin contains NUL")
            try:
                origin.decode("utf-8", "strict")
            except UnicodeError as exc:
                raise BunFormatError("tweakcc rebuilt origin is not UTF-8") from exc
        if cursor != self.modules_off:
            raise BunFormatError("tweakcc rebuilt fields do not end at the module table")
        table_end = self.modules_off + self.modules_len
        if (self.compile_argv_off != table_end
                or table_end + self.compile_argv_len + 1 != self.offsets_off
                or self.blob[self.offsets_off - 1] != 0):
            raise BunFormatError("not the recognized tweakcc table/argv/offsets layout")
        if self.offsets_off + 32 + len(BUN_TRAILER) != len(self.blob):
            raise BunFormatError("unexpected bytes after tweakcc rebuild trailer")
        if b"\0" in bytes(self.blob[table_end:self.offsets_off - 1]):
            raise BunFormatError("tweakcc rebuilt argv contains NUL")
        self.entrypoint_module()
        _validate_container_patch_layout(self.container, self.bun_section, for_resize=True)

    def read_source(self, rec):
        # The shipped string-based writer emits modifiedClaudeJs as UTF-8 but
        # leaves the original encoding tag unchanged. Only its name-selected
        # modules have that contract; unselected source keeps stored semantics.
        if _tweakcc_entrypoint_name(rec["name_bytes"]):
            if rec["loader"] not in _JS_LOADERS or rec["module_format"] not in (1, 2):
                raise BunFormatError("tweakcc target is not executable JavaScript")
            if rec["encoding"] == 2:
                raise BunFormatError(
                    "ambiguous UTF-16-tagged tweakcc target; reference recovery required")
            raw = self.read_field(rec, "contents")
            _validate_utf8_source(raw, f"tweakcc module[{rec['index']}] source")
            return raw
        return super().read_source(rec)


def extract_tweakcc_js(data, *, expected_sha256=None):
    """Recover UTF-8 editing text from a recognized full-rebuild output.

    This validates bounded recovery structure, NOT executable viability. Source
    customizations written by tweakcc's UTF-8 string API are recovered even when
    stale Latin-1 tags would make the damaged executable decode them differently.
    Native code, assets, and opaque caches are never executed during extraction.
    """
    data = _immutable_bytes(data, "binary")
    _check_source_digest(data, expected_sha256)
    return _TweakccRebuildImage(data).extract_js()


def _rebuild_without_caches(current):
    """Create a source/asset-only graph after recognizing the broken serializer.

    This exceptional repair intentionally rebuilds the graph. No live compiled
    data is relocated: all compilation artifacts are dropped, while module
    identities, source text, asset contents and runtime policy bits are retained.
    The normal source-edit path remains surgical and byte-identical on no-ops.
    """
    if current.flags & BUN_FLAG_HAS_RUNTIME_OPTIONS:
        raise BunFormatError(
            "tweakcc discarded runtime options; a matching reference is required")
    source_modules = current.source_modules()
    if any(not m["contents"][1] and m["bytecode"][1] for m in source_modules):
        raise BunFormatError("empty source with active bytecode is ambiguous; reference required")
    sources = {m["index"]: current.read_source(m) for m in source_modules}
    fields = _FIELD_ORDER_52 if current.module_struct_size == 52 else _FIELD_ORDER_36
    out = bytearray()
    records = []

    def put(value, terminator=1, alignment=1):
        if not value:
            return (0, 0)
        out.extend(b"\0" * (-(current._runtime_blob_vaddr() + len(out)) % alignment))
        offset = len(out)
        if offset + len(value) + terminator > 0xFFFFFFFF:
            raise BunFormatError("recovered Bun graph exceeds u32 offsets")
        out.extend(value)
        out.extend(b"\0" * terminator)
        return offset, len(value)

    for m in current.modules:
        record = {field: (0, 0) for field in fields}
        record["name"] = put(m["name_bytes"])
        if m["index"] in sources:
            record["contents"] = put(sources[m["index"]])
            encoding = 0  # valid across old/new runtimes; no UTF-16 ambiguity
        else:
            encoding = m["encoding"]
            raw = current.read_field(m, "contents")
            if encoding == 2 and len(raw) % 2:
                raise BunFormatError("UTF-16 asset has an odd byte length")
            record["contents"] = put(raw, 2 if encoding == 2 else 1,
                                     2 if encoding == 2 else 1)
        records.append((record, encoding, m))
    table_off = len(out)
    table_len = len(records) * current.module_struct_size
    for record, encoding, m in records:
        for field in fields:
            out.extend(struct.pack("<II", *record[field]))
        out.extend(struct.pack("<BBBB", encoding, m["loader"], m["module_format"], m["side"]))
    argv = bytes(current.blob[current.compile_argv_off:
                              current.compile_argv_off + current.compile_argv_len])
    argv_off = len(out)
    out.extend(argv)
    out.append(0)
    alignment = _required_container_shift_alignment(
        current.container, current.bun_section["foff"] + current.bun_section["size"])
    projected_size = current.section_header_size + len(out) + 32 + len(BUN_TRAILER)
    out.extend(b"\0" * (-(projected_size - current.bun_section["size"]) % alignment))
    offsets_off = len(out)
    if offsets_off > 0xFFFFFFFF:
        raise BunFormatError("recovered Bun graph exceeds u32 offsets")
    # Preserve all four autoload-policy bits. All compiled flags/tables, source
    # layout hints, and the cross-compiled-bytecode indicator are now obsolete.
    out.extend(struct.pack("<QIIIIII", offsets_off, table_off, table_len,
                           current.entry_point_id, argv_off, len(argv), current.flags & 0xF))
    out.extend(BUN_TRAILER)
    result = _repack_blob(current.data, out, current.section_header_size)
    recovered = BunImage(result)
    if recovered.extract_js() != current.extract_js():
        raise BunFormatError("recovered source does not match imported customizations")
    # No opaque bytecode or native asset is decoded/rebuilt as JavaScript.
    for before, after in zip(current.modules, recovered.modules):
        if before["index"] not in sources and not _buffers_equal(
                current.read_field(before, "contents"), recovered.read_field(after, "contents")):
            raise BunFormatError("recovery altered an asset")
    return result


def recover_tweakcc(data, reference_data=None, *, expected_sha256=None,
                    reference_sha256=None):
    """Import the recognized current-main tweakcc full-rebuild format.

    With a trusted original: validate native ELF/tail identity, all module
    identities, argv, flags and every surviving non-source payload; only the
    current writer's name-selected UTF-8 source replacements may differ. Replay
    those sources onto the reference using the normal surgical writer, restoring
    omitted optional tables and preserving caches for unmodified source.

    Without a reference: explicitly discard ALL stale compilation artifacts,
    build a source/asset-only graph and clear their flag bits. This can reduce
    size substantially but loses precompiled startup performance. Missing source,
    unknown layouts, unsafe ELF geometry and ambiguous target encodings fail.
    A newer runtime-options record lost by this serializer cannot be reconstructed
    without a trusted reference; source-only recovery refuses to guess defaults.

    This is repair, not a no-op or a promise to shrink. Reference restoration may
    increase size because missing metadata/caches are restored. No files are
    written and neither damaged input nor output is executed. The caller must
    trust native code and, when supplied, the matching reference's authenticity.
    Supported ELF lineage is tail replacement at the same .bun base; historical
    relocation/BUN_COMPILED rewrites are not accepted by reference recovery.
    """
    data = _immutable_bytes(data, "binary")
    _check_source_digest(data, expected_sha256)
    current = _TweakccRebuildImage(data)
    if reference_data is None:
        if reference_sha256 is not None:
            raise BunFormatError("reference_sha256 requires reference_data")
        return _rebuild_without_caches(current)
    reference_data = _immutable_bytes(reference_data, "reference binary")
    _check_source_digest(reference_data, reference_sha256)
    reference = BunImage(reference_data)
    reference_sources = {m["index"] for m in reference.source_modules()}
    _verify_reference_container(current, reference)
    if (current.module_struct_size, current.modules_len, current.entry_point_id,
            current.flags) != (reference.module_struct_size, reference.modules_len,
                               reference.entry_point_id, reference.flags):
        raise BunFormatError("reference module graph identity or flags differ")
    if not _buffers_equal(
            current.blob[current.compile_argv_off:current.compile_argv_off + current.compile_argv_len],
            reference.blob[reference.compile_argv_off:reference.compile_argv_off + reference.compile_argv_len]):
        raise BunFormatError("reference compile-exec-argv differs")
    load = _validate_container_patch_layout(current.container, current.bun_section, for_resize=True)
    end = current.bun_section["foff"] + current.bun_section["size"]
    # A recognized tail replacement zero-fills the rest of the allocation. Do
    # not silently discard unrelated payload in slack outside .bun during repair.
    slack = current._data_view[end:load["foff"] + load["filesz"]]
    if any(slack):
        raise BunFormatError("unrecognized nonzero bytes after rebuilt .bun")
    replacements = []
    for cm, rm in zip(current.modules, reference.modules):
        i = cm["index"]
        if any(cm[k] != rm[k] for k in ("index", "name_bytes", "encoding", "loader",
                                        "module_format", "side")):
            raise BunFormatError(f"reference module[{i}] identity/encoding differs")
        for field in ("sourcemap", "bytecode", "moduleInfo", "bytecodeOriginPath"):
            if not _buffers_equal(current.read_field(cm, field), reference.read_field(rm, field)):
                raise BunFormatError(f"reference module[{i}].{field} differs")
        raw = current.read_field(cm, "contents")
        old_raw = reference.read_field(rm, "contents")
        if raw == old_raw:
            continue
        if i not in reference_sources or not _tweakcc_entrypoint_name(cm["name_bytes"]):
            raise BunFormatError(f"reference module[{i}] is not a tweakcc source target")
        # This branch also resolves a stale UTF-16 tag: a changed Buffer emitted
        # by the current string writer must be UTF-8, regardless of its tag.
        _validate_utf8_source(raw, f"tweakcc replacement module[{i}]")
        replacements.append((i, cm["name_bytes"], raw))
    # Exact sequential field ownership + byte comparison of every protected
    # field covers the complete rewritten graph. Its only omitted data are the
    # known optional tables, recovered from the caller's trusted original.
    return repack_module_sources(reference_data, replacements, expected_sha256=None)



def _tweakcc_rebuild_or_none(data):
    """Return the tweakcc reader's image of `data`, or None when `data` is not a
    recognized tweakcc full rebuild."""
    try:
        return _TweakccRebuildImage(data)
    except (BunFormatError, NotImplementedError):
        return None


def _bun_image(data, *, tweakcc=False):
    """Parse `data` with the strict reader.

    When the strict reader refuses a recognized tweakcc full rebuild, raise an
    error that names it, or with `tweakcc=True` return the tweakcc reader's
    image for reading. recover_tweakcc() turns such a binary into one the
    writer can patch.
    """
    try:
        return BunImage(data)
    except BunFormatError as exc:
        rebuild = _tweakcc_rebuild_or_none(data)
        if rebuild is None:
            raise
        if tweakcc:
            return rebuild
        raise BunFormatError(
            f"tweakcc full rebuild; run recover-tweakcc to make it patchable "
            f"(strict reader: {exc})") from exc


def can_handle(data):
    """Return True if `data` is a bun .bun-section ELF64 we can patch."""
    try:
        image = BunImage(data)
        image.source_modules()
        _validate_container_patch_layout(image.container, image.bun_section, for_resize=True)
        return True
    except (BunFormatError, NotImplementedError):
        return False


def extract_js(data):
    """Extract the complete patchable JavaScript source from a bun binary."""
    return _bun_image(data).extract_js()


def repack_with_js(data, new_js, *, expected_sha256=None):
    """Return a binary with source edits from extract_js() applied.

    Single-module builds replace the entrypoint contents. Multi-module CJS/ESM
    builds map each edited region back to its original record using the
    extraction markers.
    Changed modules have stale source hashes, bytecode, module-info and
    sourcemaps detached; unchanged modules retain those regions. Module and
    optional-tail pointers plus ELF metadata are adjusted for the combined
    source-length delta.
    """
    data = _immutable_bytes(data, "binary")
    _check_source_digest(data, expected_sha256)
    img = _bun_image(data)
    modules = img.source_modules()
    records = split_extracted_js(new_js, single_module=len(modules) == 1)

    if len(modules) == 1:
        if len(records) != 1 or records[0][0] is not None:
            raise BunFormatError("single-module binary received multi-module source")
        if records[0][2] == img.read_source(modules[0]):
            return img.data
        edits = {(modules[0]["index"], "contents"): records[0][2]}
    else:
        if len(records) == 1 and records[0][0] is None:
            raise BunFormatError(
                "multi-module binary requires the envelope returned by extract_js()")
        expected = [
            (module["index"], img.read_field(module, "name"))
            for module in modules
        ]
        received = [(index, name) for index, name, _ in records]
        if received != expected:
            raise BunFormatError("multi-module bundle markers do not match the binary")
        edits = {
            (module["index"], "contents"): contents
            for module, (_, _, contents) in zip(modules, records)
            if contents != img.read_source(module)
        }
        if not edits:
            return img.data

    new_blob = _apply_blob_edits(img, edits)
    return _repack_blob(img.data, new_blob, img.section_header_size)


def repack_unchanged(data):
    """Run the full identity-edit and ELF-rewrite pipeline.

    The result must equal the input exactly for both single-module and split ESM
    builds. This checks every source-module range that the public API can edit.
    """
    img = _bun_image(data)
    edits = {
        (module["index"], "contents"): img.read_source(module)
        for module in img.source_modules()
    }
    new_blob = _apply_blob_edits(img, edits)
    return _repack_blob(img.data, new_blob, img.section_header_size)


def detect_format(data):
    """Describe actual container support; do not equate recognition with patchability."""
    data = _immutable_bytes(data, "binary")
    kind = "PE/COFF" if data[:2] == b"MZ" else "ELF"
    other = _detect_non_elf_format(data)
    if other and kind != "PE/COFF":
        return other
    try:
        container = _read_container(data)
    except NotImplementedError as exc:
        return f"{kind} (unsupported: {exc})"
    except BunFormatError as exc:
        return f"{kind} (malformed: {exc})" if kind == "PE/COFF" else "unknown"
    try:
        image = BunImage(data)
        image.source_modules()
        _validate_container_patch_layout(container, image.bun_section, for_resize=True)
    except NotImplementedError as exc:
        return f"bun {kind} (unsupported: {exc})"
    except BunFormatError as exc:
        if _tweakcc_rebuild_or_none(data) is None:
            return f"bun {kind} (malformed: {exc})"
        return f"bun {kind} (tweakcc full rebuild; explicit recover-tweakcc required)"
    return f"bun {kind} (PE32+ x64, .bun section, supported)" if kind == "PE/COFF" else f"bun {kind} (.bun section, supported)"


# ---------------------------------------------------------------------------
# Self-test / CLI
# ---------------------------------------------------------------------------

def _byte_stability_gates(path):
    """Run byte-stability checks against a real binary at `path` (read-only):
      1. no-op repack is byte-identical
      2. a length-growing edit round-trips and invalidates stale compiled views
      3. determinism: two identical edits produce identical bytes
    Does NOT execute the produced binary; `_selftest` runs the test harness for
    that. Returns 0 on pass.
    """
    with open(path, "rb") as f:
        data = f.read()

    fmt = detect_format(data)
    print(f"format: {fmt}")
    if not can_handle(data):
        print("FAIL: handler cannot parse this binary")
        return 1

    img = BunImage(data)
    ep = img.entrypoint_module()
    source_modules = img.source_modules()
    js = img.extract_js()
    print(f"entrypoint: {ep['name_str']}")
    print(f"module struct size: {img.module_struct_size}  section header size: {img.section_header_size}")
    print(f"JS source: {len(js)} bytes across {len(source_modules)} module(s)  "
          f"sha256 {hashlib.sha256(js).hexdigest()[:16]}")
    print(f"bytecode: {sum(m['bytecode'][1] for m in source_modules)} bytes "
          f"(retained only for unchanged modules)")

    # Gate 1: no-op byte identity.
    noop = repack_unchanged(data)
    gate1 = noop == data
    print(f"GATE 1 no-op byte-identical: {gate1}")
    if not gate1:
        for i in range(min(len(noop), len(data))):
            if noop[i] != data[i]:
                print(f"  first diff at {i} (0x{i:x}); lengths {len(noop)} vs {len(data)}")
                break
        return 1

    # Gate 3 (determinism, done before gate 2 so we can reuse one build): two
    # independent length-changing edits must be byte-identical.
    needle = b"(Claude Code)"
    insert = b"\n(patched)"
    i = js.find(needle)
    if i < 0:
        print("WARN: '(Claude Code)' not found; using a generic length-changing edit")
        patched_js = js + b"\n//selftest-marker"
    else:
        patched_js = js[:i + len(needle)] + insert + js[i + len(needle):]

    out_a = repack_with_js(data, patched_js)
    out_b = repack_with_js(data, patched_js)
    gate3 = out_a == out_b
    print(f"GATE 3 determinism (identical bytes across runs): {gate3} "
          f"sha256 {hashlib.sha256(out_a).hexdigest()[:16]}")

    # Gate 2: UTF-8 editing length and stored length are not identical when a
    # changed Latin-1/UTF-16 module is converted to encoding 0. Account for its
    # old terminator too, then allow only nonnegative alignment overhead.
    expected_delta = len(patched_js) - len(js)
    actual_delta = len(out_a) - len(data)
    after = BunImage(out_a)
    re_extracted = after.extract_js()
    gate2_roundtrip = re_extracted == patched_js
    changed_records = changed_js_modules(js, patched_js, single_module=len(source_modules) == 1)
    if len(source_modules) == 1:
        changed_indices = [source_modules[0]["index"]] if changed_records else []
    else:
        changed_indices = [index for index, _name, _contents in changed_records]
    storage_delta = 0
    for index, (_mi, _name, source) in zip(changed_indices, changed_records):
        old = img.modules[index]
        length = old["contents"][1]
        old_size = length + (2 if old["encoding"] == 2 else 1) if length else 0
        storage_delta += len(source) + 1 - old_size
    if img.pe is not None:
        raw_delta = after.pe.bun_section["raw_size"] - img.pe.bun_section["raw_size"]
        gate2_size = (expected_delta > 0
                      and len(after.blob) - len(img.blob) >= storage_delta
                      and actual_delta == raw_delta - img.pe.certificate_size - img.pe.certificate_gap)
    else:
        gate2_size = expected_delta > 0 and actual_delta >= storage_delta
    gate2_invalidated = bool(changed_indices) and all(
        after.source_hash(index) == 0
        and after.modules[index]["bytecode"] == (0, 0)
        and after.modules[index]["moduleInfo"] == (0, 0)
        and after.modules[index]["sourcemap"] == (0, 0)
        for index in changed_indices
    )
    geometry_detail = ("PE raw alignment/certificate policy" if img.pe is not None
                       else f"{actual_delta - storage_delta} alignment bytes")
    print(f"GATE 2 length-changing edit: UTF-8 source delta {expected_delta}; "
          f"storage delta {storage_delta}; file delta {actual_delta} "
          f"({geometry_detail}); "
          f"size-valid={gate2_size}; re-extract={gate2_roundtrip}; "
          f"compiled-state-invalidated={gate2_invalidated}")

    ok = gate1 and gate2_size and gate2_roundtrip and gate2_invalidated and gate3
    print(f"BYTE-STABILITY GATES {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


# The standalone harness next to this file. It runs the synthetic checks, the
# format guards and the real-binary gates, which execute patched copies of the
# binary with --version.
TEST_HARNESS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_bun_handler.py")


def _run_test_harness(path):
    """Run TEST_HARNESS on the binary at `path` and return its exit code.

    CLAUDE_NATIVE_BINARY is set to `path`, so an inherited value cannot make the
    harness test a different binary. CLAUDE_PFG_STRICT_GATES and
    CLAUDE_PFG_STRICT_GATES_WAIVE are inherited, so they can still turn a skipped
    gate into a failure. The harness writes to this process's stdout and stderr.
    """
    binary = os.path.abspath(path)
    flags = [flag for flag, on in (("-I", sys.flags.isolated),
                                   ("-B", sys.flags.dont_write_bytecode)) if on]
    sys.stdout.flush()
    return subprocess.run([sys.executable, *flags, TEST_HARNESS, binary],
                          env=dict(os.environ, CLAUDE_NATIVE_BINARY=binary)).returncode


def _selftest(path):
    """Run the byte-stability gates, then the test harness, on the binary at `path`.

    The harness runs only when the byte-stability checks pass. Returns 0 only
    when both pass.
    """
    if not os.path.isfile(TEST_HARNESS):
        print(f"SELFTEST FAIL: test harness not found: {TEST_HARNESS}")
        return 1
    if _byte_stability_gates(path) != 0:
        print("test harness not run because the byte-stability checks failed")
        print("SELFTEST FAIL")
        return 1
    print()
    rc = _run_test_harness(path)
    if rc != 0:
        print(f"SELFTEST FAIL (test harness exit code {rc})")
        return 1
    print("SELFTEST PASS")
    return 0


def _write_new_file(path, data, *, mode=0o600):
    """Publish a complete new file; never overwrite an existing path or inode.

    A same-directory temporary file is fsynced before exclusive hard-link
    publication. Failure leaves existing files/symlinks alone. This is not an
    in-place installer or a lock against independent installation updates.
    """
    data = _immutable_bytes(data, "output bytes")
    directory = os.path.dirname(os.path.abspath(path))
    fd, temporary = tempfile.mkstemp(prefix=".bun-handler-", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            # POSIX modes do not express Windows ACLs. mkstemp uses an exclusive
            # new file on both hosts; leave the Windows directory ACL in charge.
            if hasattr(os, "fchmod"):
                os.fchmod(stream.fileno(), mode)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        os.unlink(temporary)


def _write_new_executable(path, data):
    """Publish a complete new mode-0700 executable without overwriting anything."""
    _write_new_file(path, data, mode=0o700)


def _check_compile_output(path):
    """Reject a known bad destination before executing the compiler."""
    if os.path.lexists(path):
        raise FileExistsError(f"output already exists: {path}")
    directory = os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(directory):
        raise NotADirectoryError(f"output directory does not exist or is not a directory: {directory}")


def _usage():
    print("usage: bun_handler.py <command> <binary> [args]", file=sys.stderr)
    print("  detect <binary>                 print detected format", file=sys.stderr)
    print("  modules [--strict] <binary>     list the module table as TSV", file=sys.stderr)
    print("  extract [--strict] <binary> [out.js]  extract complete patchable JS", file=sys.stderr)
    print("    modules and extract read a tweakcc full rebuild with the tweakcc reader;", file=sys.stderr)
    print("    --strict refuses it instead", file=sys.stderr)
    print("  compile <runtime> <build.json> <new-output>  execute its embedded Bun compiler", file=sys.stderr)
    print("  recompile <runtime> <new-output> [--source edited.js]  rebuild its embedded graph", file=sys.stderr)
    print("  selftest <binary>               run byte-stability gates, then test_bun_handler.py", file=sys.stderr)
    print("  recover-tweakcc <binary> <new-output> [--reference <original>]", file=sys.stderr)
    print("  compact <binary> <reference> <new-output>  recover verified append overhead", file=sys.stderr)


def _without_strict(args):
    """Return `args` without --strict, and whether --strict was among them."""
    kept = [arg for arg in args if arg != "--strict"]
    return kept, len(kept) < len(args)


def _read_for_cli(path, strict):
    """Parse `path` for modules and extract: the strict reader, or the tweakcc
    reader for a recognized tweakcc full rebuild unless `strict`."""
    with open(path, "rb") as f:
        image = _bun_image(f.read(), tweakcc=not strict)
    if isinstance(image, _TweakccRebuildImage):
        print("note: tweakcc full rebuild, read with the tweakcc reader; "
              "recover-tweakcc writes a patchable binary from it", file=sys.stderr)
    return image


def main(argv):
    if len(argv) < 2:
        _usage()
        return 2
    cmd = argv[0]
    path = argv[1]
    if cmd == "detect":
        try:
            with open(path, "rb") as f:
                print(detect_format(f.read()))
        except OSError as exc:
            print(f"detect failed: {exc}", file=sys.stderr)
            return 1
        return 0
    if cmd == "modules":
        args, strict = _without_strict(argv[1:])
        if len(args) != 1:
            _usage()
            return 2
        try:
            img = _read_for_cli(args[0], strict)
        except (OSError, BunFormatError, NotImplementedError) as exc:
            print(f"modules failed: {exc}", file=sys.stderr)
            return 1
        print(f"# record size {img.module_struct_size}, {len(img.modules)} modules, "
              f"entry point {img.entry_point_id}")
        print("index\tname\tcontents\tbytecode\tsourcemap\tloader\tencoding\tformat\tside")
        for m in img.modules:
            print(m["index"], m["name_str"], m["contents"][1], m["bytecode"][1],
                  m["sourcemap"][1], m["loader"], m["encoding"], m["module_format"],
                  m["side"], sep="\t")
        return 0
    if cmd == "extract":
        args, strict = _without_strict(argv[1:])
        if len(args) not in (1, 2):
            _usage()
            return 2
        try:
            js = _read_for_cli(args[0], strict).extract_js()
        except (OSError, BunFormatError, NotImplementedError) as exc:
            print(f"extract failed: {exc}", file=sys.stderr)
            return 1
        if len(args) == 2:
            try:
                _write_new_file(args[1], js)
            except OSError as exc:
                print(f"extract failed: {exc}", file=sys.stderr)
                return 1
            print(f"wrote {args[1]} ({len(js)} bytes)")
        else:
            sys.stdout.buffer.write(js)
        return 0
    if cmd == "compile":
        if len(argv) != 4:
            _usage()
            return 2
        import json
        # python -I omits the script directory; compiler helpers are siblings.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from embedded_compiler import compile_with_embedded_runtime, EmbeddedCompileError
        try:
            _check_compile_output(argv[3])
            with open(path, "rb") as stream:
                runtime = stream.read()
            with open(argv[2], encoding="utf-8") as stream:
                try:
                    options = json.load(stream)
                except json.JSONDecodeError as exc:
                    raise ValueError(f"{argv[2]}:{exc.lineno}:{exc.colno}: {exc.msg}") from exc
            result = compile_with_embedded_runtime(
                runtime, options, working_directory=os.path.dirname(os.path.abspath(argv[2])))
            _write_new_executable(argv[3], result.executable)
        except (OSError, ValueError, EmbeddedCompileError) as exc:
            print(f"compile failed: {exc}", file=sys.stderr)
            return 1
        for diagnostic in result.diagnostics:
            print('build diagnostic: ' + diagnostic, file=sys.stderr, flush=True)
        print(f"wrote {argv[3]} ({len(result.executable)} bytes), compiled with "
              f"Bun {result.runtime_version} ({result.runtime_revision})", flush=True)
        return 0
    if cmd == "recompile":
        if len(argv) not in (3, 5) or (len(argv) == 5 and argv[3] != "--source"):
            _usage()
            return 2
        # python -I omits the script directory; compiler helpers are siblings.
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from embedded_compiler import EmbeddedCompileError
        from recompile_graph import recompile_with_embedded_runtime
        try:
            _check_compile_output(argv[2])
            with open(path, "rb") as stream:
                runtime = stream.read()
            modified_source = None
            if len(argv) == 5:
                with open(argv[4], "rb") as stream:
                    modified_source = stream.read()
            result = recompile_with_embedded_runtime(runtime, modified_source)
            _write_new_executable(argv[2], result.executable)
        except (OSError, ValueError, EmbeddedCompileError) as exc:
            print(f"recompile failed: {exc}", file=sys.stderr)
            return 1
        for diagnostic in result.diagnostics:
            print('build diagnostic: ' + diagnostic, file=sys.stderr, flush=True)
        print(f"wrote {argv[2]} ({len(result.executable)} bytes), rebuilt with "
              f"Bun {result.runtime_version} ({result.runtime_revision})", flush=True)
        return 0
    if cmd == "selftest":
        try:
            return _selftest(path)
        except (OSError, BunFormatError, NotImplementedError) as exc:
            print(f"selftest failed: {exc}", file=sys.stderr)
            return 1
    if cmd == "recover-tweakcc":
        if len(argv) not in (3, 5) or (len(argv) == 5 and argv[3] != "--reference"):
            _usage()
            return 2
        try:
            with open(path, "rb") as stream:
                original = stream.read()
            reference = None
            if len(argv) == 5:
                with open(argv[4], "rb") as stream:
                    reference = stream.read()
            result = recover_tweakcc(original, reference)
            _write_new_executable(argv[2], result)
        except (OSError, BunFormatError, NotImplementedError) as exc:
            print(f"recover-tweakcc failed: {exc}", file=sys.stderr)
            return 1
        print(f"wrote {argv[2]}: {len(original)} -> {len(result)} bytes")
        print("policy: " + ("verified reference replay" if reference is not None
                            else "source/asset-only; all compiled caches discarded"))
        print(f"sha256: {hashlib.sha256(result).hexdigest()}")
        return 0
    if cmd == "compact":
        if len(argv) != 4:
            _usage()
            return 2
        try:
            with open(path, "rb") as stream:
                original = stream.read()
            with open(argv[2], "rb") as stream:
                reference = stream.read()
            result = compact_with_reference(original, reference)
            _write_new_executable(argv[3], result)
        except (OSError, BunFormatError, NotImplementedError) as exc:
            print(f"compact failed: {exc}", file=sys.stderr)
            return 1
        print(f"wrote {argv[3]}: {len(original)} -> {len(result)} bytes; "
              f"recovered {len(original) - len(result)} bytes")
        print(f"sha256: {hashlib.sha256(result).hexdigest()}")
        return 0
    _usage()
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
