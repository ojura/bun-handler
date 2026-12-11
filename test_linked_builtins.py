"""Decode the supplied linked-table address without choosing its runtime owner."""
import struct
import unittest

import bun_handler as h
from test_aot_records import change, image_fixture

IDENTITY = h._CompiledProgramRecords._X64_SCHEMA_IDENTITY


def fixture(*, base=0x400000):
    data = bytearray(0x4300)
    names = b'\0.rodata\0.bun_aot\0.shstrtab\0'
    data[0x4000:0x4000 + len(names)] = names
    struct.pack_into('<16sHHIQQQIHHHHHH', data, 0,
        b'\x7fELF\x02\x01\x01' + bytes(9), 2, 62, 1, 0, 64, 0x4100, 0,
        64, 56, 1, 64, 5, 4)
    struct.pack_into('<IIQQQQQQ', data, 64, 1, 4, 0, base, base, 0x4000, 0x4000, 4096)
    for index, name, offset, size, flags in (
            (1, '.rodata', 0x1000, 0x1000, 2),
            (2, '.rodata', 0x2000, 0x1000, 2),
            (3, '.bun_aot', 0x3000, 24, 2),
            (4, '.shstrtab', 0x4000, len(names), 0)):
        struct.pack_into('<IIQQQQIIQQ', data, 0x4100 + index * 64,
            names.index(name.encode()), 1 if flags else 3, flags,
            base + offset if flags else 0, offset, size, 0, 0, 8, 0)

    table, rows, text_at, empty, locks, closed, closed_names = (
        0x1100, 0x1500, 0x1800, 0x1900, 0x1940, 0x1960, 0x1990)
    texts = ['Proxy', 'String', 'absent', 'globalThis', 'prototype', 'trim']
    chars = b''.join(x.encode() + b'\0' for x in texts)
    starts = [0]
    for text in texts:
        starts.append(starts[-1] + len(text) + 1)
    struct.pack_into('<I7I', data, text_at, len(texts), *starts)
    data[text_at + 32:text_at + 32 + len(chars)] = chars
    struct.pack_into('<II', data, empty, 0, 0)
    struct.pack_into('<QQ', data, table, base + rows, 5)
    struct.pack_into('<QQQ', data, table + 128, base + text_at, base + empty, base + empty)
    struct.pack_into('<QQ', data, table + 648, base + locks, 2)
    struct.pack_into('<HH', data, locks, 1, 2)
    struct.pack_into('<QQ', data, table + 632, base + closed, 1)
    struct.pack_into('<H6xQQQQ', data, closed, 3, base + closed_names, 1, 0, 0)
    struct.pack_into('<H', data, closed_names, 2)
    for number, (kind, mutable, holder, name, first, count) in enumerate((
            (0, 2, 65535, 3, 1, 2),
            (1, 2, 0, 0, 65535, 0),
            (1, 2, 0, 1, 3, 1),
            (3, 2, 2, 4, 4, 1),
            (4, 1, 3, 5, 65535, 0))):
        struct.pack_into('<6BHQ9H5Bx', data, rows + number * 40,
            kind, 0, 0, mutable, 2, 31, 0, 0,
            holder, name, 65535, 65535, 65535, first, count, 65535, 0,
            0, 0, 0, 0, 0)
    token_hash = 0x811c9dc5
    for byte in b'GlobalThis\0Proxy\0String\0StringPrototype\0StringPrototypeTrim\0':
        token_hash = ((token_hash ^ byte) * 0x1000193) & 0xffffffff
    struct.pack_into('<8sIIII', data, 0x3000, b'BUNAOTTB', 24, token_hash, 123, 456)
    return bytes(data)


def view(data=None, *, address=0x401100, identity=IDENTITY):
    return h._LinkedBuiltinTable(h.Elf64(fixture() if data is None else data), identity, address)


def two_tables():
    data = bytearray(fixture())
    data[0x2000:0x3000] = data[0x1000:0x2000]
    for at in (0x2100, 0x2180, 0x2188, 0x2190, 0x2378, 0x2388, 0x2968):
        struct.pack_into('<Q', data, at, struct.unpack_from('<Q', data, at)[0] + 0x1000)
    data[0x2500 + 4 * 40 + 3] = 2
    struct.pack_into('<HH', data, 0x2940, 1, 4)
    struct.pack_into('<H', data, 0x2990, 5)
    return bytes(data)


def rename_first_storage(data):
    data = bytearray(data)
    old = b'\0.rodata\0.bun_aot\0.shstrtab\0'
    names = old + b'.actual_builtin_storage\0'
    data[0x4000:0x4000 + len(names)] = names
    struct.pack_into('<I', data, 0x4100 + 64, len(old))
    struct.pack_into('<Q', data, 0x4100 + 4 * 64 + 32, len(names))
    return bytes(data)


class LinkedBuiltinTests(unittest.TestCase):
    def test_section_offsets_use_the_checked_image_directory(self):
        data, where = image_fixture()
        records = h._CompiledProgramRecords(data)
        for name, offset in where['sections'].items():
            self.assertEqual(records.section_offset(name), offset)
            self.assertEqual(records.section(name), data[offset:offset + len(records.section(name))])
        with self.assertRaises(KeyError):
            records.section_offset('UnknownSection')

    def test_whole_object_lock_list_and_row_flags_are_distinct(self):
        data = bytearray(fixture())
        struct.pack_into('<QQ', data, 0x1100 + 584, 0x401948, 1)
        struct.pack_into('<H', data, 0x1948, 3)
        struct.pack_into('<H', data, 0x1500 + 3 * 40 + 6, 5)
        result = view(bytes(data))
        self.assertEqual(result.locked_objects, (3,))
        self.assertEqual(result.builtin(3)['flag_names'], ('lists_all_members', 'is_locked_object'))
        self.assertFalse(result.builtin(3)['table_locked'])
        # The decoder reports both retained facts. A consumer establishing a
        # runtime lock must require the appropriate row flag AND list entry.
        changed = view(change(bytes(data), 0x1500 + 3 * 40 + 6, '<H', 0))
        self.assertEqual(changed.locked_objects, (3,))
        self.assertEqual(changed.builtin(3)['flag_names'], ())
        for ids in ((5,), (3, 3), (3, 1)):
            bad = bytearray(data)
            struct.pack_into('<Q', bad, 0x1100 + 584 + 8, len(ids))
            struct.pack_into(f'<{len(ids)}H', bad, 0x1948, *ids)
            with self.subTest(ids=ids), self.assertRaises(h.BunFormatError):
                view(bytes(bad))
        with self.assertRaises(h.BunFormatError):
            view(change(bytes(data), 0x1100 + 584, '<Q', 0x500000))

    def test_prepare_proxy_allocation_uses_the_checked_runtime_abi(self):
        data, _ = image_fixture(compiler_identity=IDENTITY)
        self.assertEqual(h._CompiledProgramRecords(data).runtime_operation_offset('PrepareProxyAllocation'), 0xf40)
        unknown, _ = image_fixture(compiler_identity=bytes(16))
        with self.assertRaises(NotImplementedError):
            h._CompiledProgramRecords(unknown).runtime_operation_offset('PrepareProxyAllocation')

    def test_explicit_address_preserves_numeric_identity_paths_and_policies(self):
        for base in (0x400000, 0x180000000):
            with self.subTest(base=base):
                table = view(fixture(base=base), address=base + 0x1100)
                self.assertEqual(table.address, base + 0x1100)
                proxy = table.find(('globalThis', 'Proxy'))
                self.assertEqual((proxy['number'], proxy['kind'], proxy['holder']),
                                 (1, 'constructor', 0))
                self.assertEqual(proxy['mutability'], 'always_locked')
                self.assertTrue(proxy['table_locked'])
                trim = table.find(('globalThis', 'String', 'prototype', 'trim'))
                self.assertEqual((trim['number'], trim['mutability'], trim['table_locked']),
                                 (4, 'constant_unless_written', False))
                self.assertEqual(table.closed_keys(3), ('absent',))
                self.assertEqual(table.open_names(3), ())
                self.assertIsNone(table.find(('missing',)))
                proxy['name'] = 'changed'
                self.assertEqual(table.builtin(1)['name'], 'Proxy')
                for bad in (-1, 5, True):
                    with self.assertRaises(h.BunFormatError):
                        table.builtin(bad)

    def test_unused_matching_table_never_changes_the_explicit_address(self):
        data = two_tables()
        actual, unused = view(data), view(data, address=0x402100)
        self.assertEqual(actual.token_hash, unused.token_hash)
        self.assertEqual(actual.builtin(4)['mutability'], 'constant_unless_written')
        self.assertFalse(actual.builtin(4)['table_locked'])
        self.assertEqual(actual.closed_keys(3), ('absent',))
        self.assertEqual(unused.builtin(4)['mutability'], 'always_locked')
        self.assertTrue(unused.builtin(4)['table_locked'])
        self.assertEqual(unused.closed_keys(3), ('trim',))

    def test_actual_storage_name_does_not_select_an_unused_table(self):
        table = view(rename_first_storage(two_tables()))
        self.assertEqual(table.address, 0x401100)
        self.assertEqual(table.builtin(4)['mutability'], 'constant_unless_written')
        self.assertFalse(table.builtin(4)['table_locked'])

    def test_invalid_actual_table_is_refused_even_when_an_unused_one_is_valid(self):
        data = change(two_tables(), 0x1500 + 4 * 40 + 3, '<B', 3)
        self.assertEqual(view(data, address=0x402100).builtin(4)['mutability'], 'always_locked')
        with self.assertRaises(h.BunFormatError):
            view(data)

    def test_compatibility_token_hash_checks_the_explicit_id_namespace(self):
        with self.assertRaises(h.BunFormatError):
            view(change(fixture(), 0x300c, '<I', 0))
        data = bytearray(fixture())
        data[0x1800 + 32:0x1800 + 37] = b'Proxx'
        with self.assertRaises(h.BunFormatError):
            view(bytes(data))

    def test_generated_source_hash_is_a_recorded_value_and_rows_supply_semantics(self):
        data = change(fixture(), 0x1500 + 4 * 40 + 3, '<B', 2)
        table = view(change(data, 0x3010, '<I', 999))
        self.assertEqual(table.table_hash, 999)
        self.assertEqual(table.builtin(4)['mutability'], 'always_locked')
        self.assertFalse(table.builtin(4)['table_locked'])

    def test_unknown_abi_and_relocated_pointer_forms_are_refused(self):
        with self.assertRaisesRegex(NotImplementedError, 'ABI identity'):
            view(identity=bytes(16))
        with self.assertRaisesRegex(NotImplementedError, 'fixed-address'):
            view(change(fixture(), 16, '<H', 3))

    def test_address_must_be_an_aligned_readonly_table_extent(self):
        for address in (None, True, -1, 0x401101, 0x600000, 0x403ff8):
            with self.subTest(address=address), self.assertRaises(h.BunFormatError):
                view(address=address)
        for at, fmt, value in (
            (68, '<I', 6),
            (64 + 32, '<Q', 0x1900),
            (0x1100, '<Q', 0x600000),
            (0x1100 + 648, '<Q', 0x403fff),
        ):
            with self.subTest(at=at), self.assertRaises(h.BunFormatError):
                view(change(fixture(), at, fmt, value))

    def test_overlapping_full_or_partial_loads_do_not_supply_a_unique_mapping(self):
        for partial in (False, True):
            with self.subTest(partial=partial):
                data = bytearray(fixture())
                struct.pack_into('<H', data, 56, 2)
                if partial:
                    struct.pack_into('<IIQQQQQQ', data, 120, 1, 4,
                        0x1108, 0x401108, 0x401108, 8, 8, 1)
                else:
                    data[120:176] = data[64:120]
                with self.assertRaises(h.BunFormatError):
                    view(bytes(data))

    def test_runtime_description_must_be_unique_and_fully_mapped(self):
        data = bytearray(fixture())
        data[0x3018:0x3030] = data[0x3000:0x3018]
        struct.pack_into('<Q', data, 0x4100 + 3 * 64 + 32, 48)
        with self.assertRaises(h.BunFormatError):
            view(bytes(data))
        for at, fmt, value in (
            (0x3008, '<I', 16),
            (0x3008, '<I', 32),
            (0x4100 + 3 * 64 + 24, '<Q', 0x3008),
        ):
            with self.subTest(at=at), self.assertRaises(h.BunFormatError):
                view(change(fixture(), at, fmt, value))

    def test_names_and_holder_relationships_are_checked(self):
        mutations = (
            (0x1800 + 8, '<I', 0),
            (0x1500 + 4 * 40 + 16, '<H', 4),
            (0x1500 + 4 * 40 + 18, '<H', 65535),
            (0x1940, '<HH', (2, 1)),
            (0x1990, '<H', 65535),
        )
        for at, fmt, value in mutations:
            with self.subTest(at=at), self.assertRaises(h.BunFormatError):
                values = value if isinstance(value, tuple) else (value,)
                view(change(fixture(), at, fmt, *values))

    def test_canonical_virtual_reads_report_entrypoint_and_permissions(self):
        data = change(fixture(), 24, '<Q', 0x401100)
        elf = h.Elf64(data)
        self.assertEqual((elf.e_type, elf.e_entry), (2, 0x401100))
        self.assertEqual(elf.virtual_file_offset(0x401100, 16, flags=4), 0x1100)
        self.assertEqual(bytes(elf.virtual_bytes(0x401100, 16, flags=4)), data[0x1100:0x1110])
        self.assertTrue(elf.virtual_bytes(0x401100, 16).readonly)
        with self.assertRaises(h.BunFormatError):
            elf.virtual_bytes(0x401100, 16, flags=5)
        for address, length in ((True, 1), (0x401100, True), (0x401100, 0), (0x401100, -1),
                                (2 ** 64 - 1, 8), (0x403fff, 2)):
            with self.subTest(address=address, length=length), self.assertRaises(h.BunFormatError):
                elf.virtual_bytes(address, length)


if __name__ == '__main__':
    unittest.main()
