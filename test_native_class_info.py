"""Read explicit native class/property records without assigning a live owner."""
import struct
import unittest
from unittest.mock import PropertyMock, patch

import bun_handler as h
from test_aot_records import change, image_fixture
from test_linked_builtins import fixture as elf_fixture

IDENTITY = h._CompiledProgramRecords._X64_SCHEMA_IDENTITY


def fixture(*, base=0x400000):
    data = bytearray(elf_fixture(base=base))
    data.extend(bytes(0x6000 - len(data)))
    data[0x1000:0x2000] = bytes(0x1000)
    struct.pack_into('<H', data, 56, 2)
    struct.pack_into('<IIQQQQQQ', data, 120, 1, 5, 0x5000, base + 0x5000,
                     base + 0x5000, 0x100, 0x100, 4096)
    data[0x5000] = 0xc3
    data[0x1d00:0x1d0d] = b'GlobalObject\0'
    struct.pack_into('<5Q', data, 0x1100, base + 0x1d00, 13, 0, base + 0x1400, 0)
    struct.pack_into('<3B', data, 0x1128, 64, 64, 1)
    struct.pack_into('<24Q', data, 0x1130, *((base + 0x5000,) * 24))
    struct.pack_into('<IBB', data, 0x11f0, 4096, 0, 0)
    struct.pack_into('<iiB7xQQQ', data, 0x1400, 3, 3, 4, 0, base + 0x1500, base + 0x1800)
    text = 0x1900
    for number, (name, flags, intrinsic, payload) in enumerate((
            ('parseInt', 0x804, 0, (0x2f0, 0)),
            ('parseFloat', 0x804, 0, (0x2f8, 0)),
            ('isNaN', 0x104, 7, (base + 0x5000, 1)))):
        raw = name.encode() + b'\0'
        data[text:text + len(raw)] = raw
        struct.pack_into('<QQIB3xQQ', data, 0x1500 + number * 40,
                         base + text, len(raw), flags, intrinsic, *payload)
        text += len(raw)
    for number, pair in enumerate(((0, 4), (2, -1), (-1, -1), (-1, -1), (1, -1))):
        struct.pack_into('<hh', data, 0x1800 + number * 4, *pair)
    return bytes(data)


def view(data=None, *, identity=IDENTITY):
    return h._NativeRuntimeMetadata(h.Elf64(fixture() if data is None else data), identity)


class NativeClassInfoTests(unittest.TestCase):
    def test_explicit_relocated_class_and_property_rows(self):
        for base in (0x400000, 0x180000000):
            with self.subTest(base=base):
                v = view(fixture(base=base))
                c = v.class_info(base + 0x1100)
                self.assertEqual((c['name'], c['type_range'], c['static_size']),
                                 ('GlobalObject', (64, 64), 4096))
                self.assertEqual(c['methods']['analyze_heap'], base + 0x5000)
                t = view(fixture(base=base)).property_table(c['static_properties'])
                self.assertEqual(t['rows'][0]['name'], 'parseInt')
                self.assertEqual(t['rows'][0]['values'], (0x2f0, 0))
                self.assertEqual((t['rows'][2]['attributes'], t['rows'][2]['intrinsic']), (0x104, 7))
                self.assertEqual(t['rows'][2]['values'], (base + 0x5000, 1))
                self.assertEqual(len(t['indices']), 5)
                self.assertIn((base + 0x1500, 120), t['readonly_ranges'])
                self.assertIn((base + 0x1800, 20), t['readonly_ranges'])

    def test_public_api_uses_the_configured_compiler_identity(self):
        data, _ = image_fixture(compiler_identity=IDENTITY)
        records = h._CompiledProgramRecords(data)
        image = object.__new__(h.BunImage)
        image.elf = h.Elf64(fixture())
        with patch.object(h.BunImage, 'compiled_program_records', new_callable=PropertyMock) as selected:
            selected.return_value = records
            c = image.native_class_info_at(0x401100)
            self.assertEqual(image.native_property_table_at(c['static_properties'])['count'], 3)
            selected.return_value = None
            with self.assertRaises(NotImplementedError):
                image.native_class_info_at(0x401100)
        self.assertEqual(records.native_intrinsic_number('ParseIntIntrinsic'), 185)
        self.assertEqual(records.native_intrinsic_number('NoIntrinsic'), 0)
        self.assertEqual(records.native_global_layout()['structure_class_info_offset'], 88)
        self.assertEqual(records.native_global_layout()['cell_property_attribute'], 0x800)
        unknown, _ = image_fixture(compiler_identity=bytes(16))
        unknown = h._CompiledProgramRecords(unknown)
        for method, args in ((unknown.native_global_layout, ()),
                             (unknown.native_intrinsic_number, ('ParseIntIntrinsic',))):
            with self.assertRaises(NotImplementedError):
                method(*args)
        with self.assertRaises(NotImplementedError):
            view(identity=bytes(16))

    def test_class_extents_permissions_and_pointer_types(self):
        for address in (True, 0x401100 + 1, 0x403ff0, 0x405000, -8, 0, 1.0):
            with self.subTest(address=address), self.assertRaises(h.BunFormatError):
                view().class_info(address)
        with self.assertRaises(h.BunFormatError):
            view(change(fixture(), 0x1130, '<Q', 0x401000)).class_info(0x401100)
        with self.assertRaises(h.BunFormatError):
            view(change(fixture(), 64 + 4, '<I', 6)).class_info(0x401100)

    def test_optional_range_flags_and_link_alignment(self):
        for offset, fmt, value in ((0x112a, '<B', 2), (0x1128, '<B', 65),
                                   (0x11f4, '<B', 2), (0x1110, '<Q', 0x401001),
                                   (0x1118, '<Q', 0x401401), (0x1110, '<Q', 0x403ff8),
                                   (0x1118, '<Q', 0x405000)):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                view(change(fixture(), offset, fmt, value)).class_info(0x401100)
        raw = change(fixture(), 0x112a, '<B', 0)
        self.assertIsNone(view(raw).class_info(0x401100)['type_range'])

    def test_full_property_extent_is_checked(self):
        for address in (0x403fc0, 0x405000, 0x401501):
            with self.subTest(address=address), self.assertRaises(h.BunFormatError):
                view(change(fixture(), 0x1418, '<Q', address)).property_table(0x401400)
        for count in (-1, 32769, 0x7fffffff):
            with self.subTest(count=count), self.assertRaises(h.BunFormatError):
                view(change(fixture(), 0x1400, '<i', count)).property_table(0x401400)
        for mask in (-1, 2, 0x7fffffff):
            with self.subTest(mask=mask), self.assertRaises(h.BunFormatError):
                view(change(fixture(), 0x1404, '<i', mask)).property_table(0x401400)

    def test_ascii_public_names_are_exact_and_unique(self):
        for offset, value in ((0x1900, 0xff), (0x1902, 0), (0x1908, ord('x'))):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                view(change(fixture(), offset, '<B', value)).property_table(0x401400)
        data = bytearray(fixture())
        data[0x1528:0x1538] = data[0x1500:0x1510]
        with self.assertRaises(h.BunFormatError):
            view(bytes(data)).property_table(0x401400)
        for address, size in ((0, 9), (0x401900, 0), (0x403fff, 9), (0x401900, 1 << 21)):
            data = change(fixture(), 0x1500, '<QQ', address, size)
            with self.subTest(address=address, size=size), self.assertRaises(h.BunFormatError):
                view(data).property_table(0x401400)

    def test_hash_links_are_bounded_and_acyclic(self):
        for offset, pair in ((0x1800, (3, -1)), (0x1800, (-2, -1)),
                             (0x1800, (0, -2)), (0x1800, (0, 7)),
                             (0x1810, (1, 0)), (0x1808, (-1, 4))):
            data = change(fixture(), offset, '<hh', *pair)
            with self.subTest(offset=offset, pair=pair), self.assertRaises(h.BunFormatError):
                view(data).property_table(0x401400)
        data = bytearray(fixture())
        data[0x3ff0:0x4000] = data[0x1800:0x1810]
        struct.pack_into('<Q', data, 0x1420, 0x403ff0)
        with self.assertRaises(h.BunFormatError):
            view(bytes(data)).property_table(0x401400)

    def test_hash_successors_cannot_select_an_empty_bucket(self):
        for offset, pair in ((0x1810, (-1, -1)), (0x1800, (0, 2)),
                             (0x180c, (0, 2))):
            with self.subTest(offset=offset, pair=pair), self.assertRaises(h.BunFormatError):
                view(change(fixture(), offset, '<hh', *pair)).property_table(0x401400)
        self.assertEqual(view().property_table(0x401400)['indices'][2], (-1, -1))

    def test_null_keys_and_empty_table_have_distinct_forms(self):
        data = change(fixture(), 0x1528, '<QQ', 0, 0)
        self.assertIsNone(view(data).property_table(0x401400)['rows'][1]['name'])
        data = bytearray(fixture())
        data[0x1400:0x1428] = bytes(40)
        self.assertEqual(view(bytes(data)).property_table(0x401400)['rows'], ())
        struct.pack_into('<Q', data, 0x1418, 0x401500)
        with self.assertRaises(h.BunFormatError):
            view(bytes(data)).property_table(0x401400)


if __name__ == '__main__':
    unittest.main()
