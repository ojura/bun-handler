"""Compiled field-name indexing stays distinct from a native load contract."""
import struct
import unittest

import bun_handler as h
from test_aot_records import change, image_fixture


def fixture():
    data, where = image_fixture()
    data = bytearray(data)
    base = where['program']
    struct.pack_into('<5I', data, base + 28, 3, 3, 6, 2, 4)
    struct.pack_into('<I', data, base + 976 + 8, 3)

    def table(name, at, fmt, *values):
        index, width = h._CompiledProgramRecords.TABLES[name]
        payload = struct.pack(fmt, *values)
        struct.pack_into('<II', data, base + 68 + index * 8, at, len(payload) // width)
        data[base + at:base + at + len(payload)] = payload

    table('layouts', 1280, '<4I', 0, 928, 1344, 976)
    struct.pack_into('<IIIIHHIiI', data, base + 1344, 0, 4, 2, 40, 1, 0, 1, 0, 0)
    struct.pack_into('<IHHI', data, base + 1376, 1, 0, 224, 32)
    # Row pointers are stored in descending shape order. Their entries are
    # addressed by name, and the index flags are independent of its low 13 bits.
    table('fieldTable', 1200, '<10I', 4, 0, 0, (1 << 16) | 3, 0, 0,
          0, (1 << 16) | 4, 0, 0)
    table('fieldRecordIndices', 1240, '<8H', 0, 0xe000, 0, 0, 0, 0x8000, 0, 0)
    return bytes(data), base


class FieldTableTests(unittest.TestCase):
    def setUp(self):
        self.data, self.base = fixture()

    def records(self, data=None):
        return h._CompiledProgramRecords(self.data if data is None else data)

    def test_reverse_rows_name_index_and_record_flags(self):
        r = self.records()
        for shape, offset, index, flags in ((1, 24, 1, 0xe000), (2, 32, 5, 0x8000)):
            with self.subTest(shape=shape):
                field = r.field_for_name(shape, 1)
                self.assertEqual((field['name'], field['name_number'], field['index']), ('setting', 1, 0))
                self.assertEqual((field['offset'], field['representation']), (offset, 'js_value'))
                self.assertEqual((field['table_form'], field['table_operand']), ('inline_value', offset // 8))
                self.assertEqual(field['table_entry'], (1 << 16) | offset // 8)
                self.assertEqual((field['table_index'], field['table_record_flags']), (index, flags))
        self.assertEqual(r.field_for_name(1, 1)['offset'], 24)

    def test_absent_and_unrepresented_names(self):
        r = self.records()
        for name in (0, 2, 3, 4, 65535, 65536, 0xffffffff):
            with self.subTest(name=name):
                self.assertIsNone(r.field_for_name(1, name))
        # A packed table cell belonging to another row has a different name.
        data = change(self.data, self.base + 1216, '<I', (3 << 16) | 7)
        self.assertIsNone(self.records(data).field_for_name(1, 2))

    def test_invalid_queries(self):
        r = self.records()
        for shape in (True, -1, 0, 4):
            with self.subTest(shape=shape), self.assertRaises(h.BunFormatError):
                r.field_for_name(shape, 1)
        with self.assertRaises(NotImplementedError):
            r.field_for_name(3, 1)
        for name in (True, -1, 1 << 32, 'setting'):
            with self.subTest(name=name), self.assertRaises(h.BunFormatError):
                r.field_for_name(1, name)

    def test_dimensions_and_every_row_are_bounded(self):
        mutations = ((40, '<I', 1), (44, '<I', 65537),
                     (68 + 10 * 8 + 4, '<I', 1), (68 + 11 * 8 + 4, '<I', 7),
                     (1200, '<I', 5), (1204, '<I', 9))
        for at, fmt, value in mutations:
            with self.subTest(at=at, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, self.base + at, fmt, value)).field_for_name(1, 1)

    def test_missing_entry_and_wrong_record_references_are_rejected(self):
        mutations = ((1212, '<I', 0), (1212, '<I', (2 << 16) | 3),
                     (1242, '<H', 1), (1242, '<H', 0xffff),
                     (960, '<I', 0), (1284, '<I', 0))
        for at, fmt, value in mutations:
            with self.subTest(at=at, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, self.base + at, fmt, value)).field_for_name(1, 1)

    def test_table_load_form_is_preserved_separately_from_field_storage(self):
        forms = ('inline_value', 'inline_int32', 'inline_narrow_cell', 'out_of_line_value', 'field')
        for form, name in enumerate(forms):
            data = change(self.data, self.base + 1212, '<I', (1 << 16) | (form << 13) | 29)
            field = self.records(data).field_for_name(1, 1)
            self.assertEqual((field['table_form'], field['table_operand']), (name, 29))
            self.assertEqual((field['representation'], field['offset']), ('js_value', 24))
        for form in (5, 6, 7):
            data = change(self.data, self.base + 1212, '<I', (1 << 16) | (form << 13))
            with self.subTest(form=form), self.assertRaises(h.BunFormatError):
                self.records(data).field_for_name(1, 1)


if __name__ == '__main__':
    unittest.main()
