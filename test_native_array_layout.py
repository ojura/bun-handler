"""Known-ABI array fields and retained builtin method families."""
import unittest
import bun_handler as h
from test_aot_records import image_fixture


class NativeArrayLayoutTests(unittest.TestCase):
    def records(self, known=True):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY if known else bytes(16))
        return h._CompiledProgramRecords(data)

    def test_dense_array_header_and_storage_fields(self):
        layout = self.records().native_array_layout()
        self.assertEqual(layout, dict(header_size=16, structure_id_offset=0, indexing_type_offset=4,
            type_offset=5, type_info_flags_offset=6, array_type=0x30, flag_is_pristine=0x40,
            flag_is_array=1, flag_copy_on_write=0x10, indexing_shape_mask=0x0e,
            indexing_mode_mask=0x1f, contiguous_shape=8, butterfly_offset=8,
            indexing_header_size=8, public_length_offset=-8, vector_length_offset=-4,
            element_size=8, maximum_vector_length=0x10000000))
        for mode in (9,25):
            self.assertEqual(mode & layout['indexing_shape_mask'], layout['contiguous_shape'])
            self.assertTrue(mode & layout['flag_is_array'])
        for mode in (5,7,11,15):
            self.assertNotEqual(mode & layout['indexing_shape_mask'], layout['contiguous_shape'])
        with self.assertRaises(NotImplementedError):
            self.records(False).native_array_layout()

    def test_single_character_cache_is_distinct_from_closure_cells(self):
        layout = self.records().instance_layout()
        self.assertEqual((layout['closure_cells'], layout['single_character_strings'],
                          layout['number_of_single_character_strings']), (0x50,0x58,256))
        with self.assertRaises(NotImplementedError):
            self.records(False).instance_layout()

    def test_builtin_method_families_require_known_identity(self):
        names = ('CallMethodOfBuiltinClass', 'TryCallMethodOfBuiltinClass',
            'CallMethodOfBuiltinClassAtSite', 'CallFunctionOfBuiltinAtSite',
            'CallMethodOfBuiltinClassWithSharedPattern', 'CallMethodOfBuiltinClassAtSiteWithSharedPattern',
            'CallMethodOfBuiltinClassByValue', 'CallMethodOfProvenBuiltinClass',
            'CallMethodOfProvenBuiltinClassByValue', 'CallMethodThatMayBeUnread',
            'CallMethodThatMayBeUnreadInTailPosition', 'CallMethodOfAnyReceiverThatMayBeUnread',
            'ReadMethodAtSiteUnlessReceiverFindsIt')
        for number, name in enumerate(names,80):
            with self.subTest(family=name):
                key=((number+1)<<55)|(1<<48)|(1<<42)
                row=self.records().stub_key(key)
                self.assertEqual((row['family'],row['form_name'],row['count']), (name,'ArrayIncludes',1))
                self.assertFalse(row['never_returns'])
                raw=self.records(False).stub_key(key)
                self.assertIsNone(raw['family']);self.assertIsNone(raw['form_name'])


if __name__=='__main__':unittest.main()
