"""Sparse closure-cell and retained kind/count decoder boundaries."""
import struct
import unittest

import bun_handler as h
from test_aot_records import change, image_fixture


def fixture(*, count=2, cells=12, groups=(3, 1), facts=((8, 2, 0),),
            fact_numbers=None, large=()):
    data, where = image_fixture(closure_count=count)
    out = bytearray(data)
    base = where['program']
    struct.pack_into('<I', out, base + 48, cells)
    locations = {}
    def table(name, offset, raw):
        index, width = h._CompiledProgramRecords.TABLES[name]
        struct.pack_into('<II', out, base + 68 + index * 8, offset, len(raw) // width)
        out[base + offset:base + offset + len(raw)] = raw
        locations[name] = base + offset
    numbers = (0,) * count if fact_numbers is None else fact_numbers
    table('closureFactNumbers', 1120, struct.pack(f'<{len(numbers)}H', *numbers))
    table('closureFacts', 1200, b''.join(struct.pack('<HBB', *row) for row in facts))
    table('closureCells', 1216, struct.pack(f'<{len(groups)}I', *groups))
    table('functionsWithLargeCounts', 1280, b''.join(
        function.to_bytes(3, 'little') + struct.pack('<BBH', refs, captures, length)
        for function, refs, captures, length in large))
    return bytes(out), dict(base=base, locations=locations)


class AotClosureFactsTests(unittest.TestCase):
    def test_sparse_sequences_cross_group_boundary(self):
        data, _ = fixture(count=33, groups=(0x80000001, 1, 1, 8))
        records = h._CompiledProgramRecords(data)
        self.assertEqual([records.closure_cell_number(n) for n in (0, 1, 30, 31, 32)],
                         [1, 0, 0, 2, 8])
        for n in (-1, True, 33):
            with self.subTest(n=n), self.assertRaises(h.BunFormatError):
                records.closure_cell_number(n)

    def test_sparse_list_and_absent_cell(self):
        data, _ = fixture(groups=(3, 0x80000002, 9, 3))
        records = h._CompiledProgramRecords(data)
        self.assertEqual([records.closure_cell_number(n) for n in (0, 1)], [9, 3])
        empty, _ = fixture(cells=0, groups=(0, 0))
        self.assertEqual(h._CompiledProgramRecords(empty).closure_cell_number(1), 0)

    def test_sparse_malformed_group_and_cell_extents(self):
        variants = ((3,), (4, 1), (3, 11), (3, 0x80000002),
                    (3, 0xffffffff), (3, 0x80000002, 12, 1))
        for words in variants:
            data, _ = fixture(groups=words)
            with self.subTest(words=words), self.assertRaises(h.BunFormatError):
                h._CompiledProgramRecords(data).closure_cell_number(0)
        # An invalid later group is rejected even when querying an earlier one.
        data, _ = fixture(count=33, groups=(1, 1, 2, 1))
        with self.assertRaises(h.BunFormatError):
            h._CompiledProgramRecords(data).closure_cell_number(0)

    def test_retained_kind_flags_and_compact_counts(self):
        kind = (1 << 0) | (1 << 3) | (1 << 4) | (2 << 9) | (1 << 12) | (1 << 15)
        data, _ = fixture(facts=((kind, 254, 0xe3),))
        records = h._CompiledProgramRecords(data)
        result = records.closure_facts(1)
        self.assertEqual((result['number'], result['function_id'], result['fact_number']), (1, 11, 0))
        self.assertEqual((result['length'], result['captures'], result['capture_references']), (254, 14, 3))
        self.assertEqual((result['callable_kind'], result['accessor_kind']), ('arrow', 'setter'))
        self.assertTrue(result['is_slim'])
        self.assertTrue(result['is_async'])
        self.assertTrue(result['closures_get_only_listed_names'])
        self.assertTrue(result['has_inferred_name'])
        self.assertFalse(result['is_constructor'])
        for n in (-1, True, 2):
            with self.subTest(n=n), self.assertRaises(h.BunFormatError):
                records.closure_facts(n)

    def test_retained_facts_require_complete_index_and_valid_kind(self):
        variants = ({'fact_numbers': (0,)}, {'fact_numbers': (1, 0)},
                    {'facts': ((3 << 9, 2, 0),)}, {'facts': ((3 << 12, 2, 0),)})
        for args in variants:
            data, _ = fixture(**args)
            with self.subTest(args=args), self.assertRaises(h.BunFormatError):
                h._CompiledProgramRecords(data).closure_facts(0)

    def test_large_counts_use_full_function_identity_and_selected_sentinels(self):
        for length, captures in ((255, 255), (255, 0x21), (3, 255)):
            data, _ = fixture(facts=((8, length, captures),),
                              large=((10, 16, 31, 300), (11, 17, 32, 301)))
            result = h._CompiledProgramRecords(data).closure_facts(1)
            self.assertEqual(result['length'], 301 if length == 255 else 3)
            self.assertEqual(result['captures'], 32 if captures == 255 else 2)
            self.assertEqual(result['capture_references'], 17 if captures == 255 else 1)

    def test_large_counts_refuse_missing_unsorted_duplicate_and_foreign_function(self):
        variants = ((), ((11, 16, 20, 300),), ((9, 16, 20, 300),),
                    ((12, 16, 20, 300),),
                    ((11, 16, 20, 300), (10, 16, 20, 300)),
                    ((10, 16, 20, 300), (10, 16, 20, 300)))
        for large in variants:
            data, _ = fixture(facts=((8, 255, 255),), large=large)
            with self.subTest(large=large), self.assertRaises(h.BunFormatError):
                h._CompiledProgramRecords(data).closure_facts(0)


if __name__ == '__main__':
    unittest.main()
