"""Image-owned builtin cell keys and member policies; no native execution."""
import struct
import unittest
import bun_handler as h
from test_aot_records import image_fixture

IDENTITY = h._CompiledProgramRecords._X64_SCHEMA_IDENTITY


def program_tables(cells=(), policies=()):
    data, where = image_fixture(compiler_identity=IDENTITY)
    data = bytearray(data)
    for name, offset, words in (
            ('builtinCells', 1280, cells), ('constantAndUnlockedBuiltinMembers', 1344, policies)):
        index, _ = h._CompiledProgramRecords.TABLES[name]
        struct.pack_into('<II', data, where['program'] + 68 + index * 8, offset, len(words))
        struct.pack_into(f'<{len(words)}I', data, where['program'] + offset, *words)
    return h._CompiledProgramRecords(bytes(data))


class ImageBuiltinCellTests(unittest.TestCase):
    def test_builtin_cell_index_and_kind_are_distinct_from_builtin_number(self):
        records = program_tables(cells=(857, 0x1000001, 0x2000002, 0x3000003))
        self.assertEqual(records.builtin_cell(0),
            dict(number=0, encoded=857, kind='object', builtin=857))
        self.assertEqual([records.builtin_cell(i)['kind'] for i in range(4)],
                         ['object', 'getter', 'setter', 'value'])
        for key in (0x4000000, 65533, 65535, 0x10000):
            with self.subTest(key=key), self.assertRaises(h.BunFormatError):
                program_tables(cells=(key,)).builtin_cell(0)
        with self.assertRaises(h.BunFormatError):
            records.builtin_cell(857)

    def test_retained_policy_preserves_holder_order_and_opened_name_pairs(self):
        records = program_tables(policies=(4, 1, 0x40000003, 0x80000002,
                                          0xc0000001, 0xc0000017))
        self.assertEqual(records.builtin_member_policy(),
            dict(constants=(4, 1), asked_by_byte=(3,), unlocked=(2,),
                 opened_names=((1, 23),)))
        for words in ((1, 1), (0x80000002, 0x80000001), (0xc0000001,),
                      (0x40000001, 2), (65535,), (0xc000ffff, 0xc0000001)):
            with self.subTest(words=words), self.assertRaises(h.BunFormatError):
                program_tables(policies=words).builtin_member_policy()

    def test_builtin_access_requires_known_abi(self):
        data, _ = image_fixture()
        records = h._CompiledProgramRecords(data)
        for method, args in ((records.builtin_cell, (0,)), (records.builtin_member_policy, ())):
            with self.assertRaises(NotImplementedError):
                method(*args)
        known = program_tables()
        self.assertEqual(known.runtime_operation_offset('BuiltinCell'), 0x848)
        self.assertEqual(known.runtime_operation_offset('GetPropertyEnumerator'), 0x610)
        self.assertEqual(known.runtime_operation_offset('EnumeratorNext'), 0x618)
        self.assertEqual(known.instance_layout()['builtin_cells_pointer'], -24)
