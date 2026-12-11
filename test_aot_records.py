"""Read-only AOT records and corrupt-reference behavior; fixtures are not executed."""
import struct
import unittest

import bun_handler as h


def image_fixture(*, compact=True, wide_starts=False, text='setting', sites=(), identifiers=(), other_identifiers=(), slot_handlers=(), compiler_identity=bytes(16), closure_count=2, constant_words=(), listed_words=(), placed_constants=0, global_bindings=()):
    sections = {name: b'' for name in h._CompiledProgramRecords.SECTION_NAMES}
    program = bytearray(1600)
    struct.pack_into('<II', program, 0, 0x44505943, 0)
    struct.pack_into('<I', program, 16, len(global_bindings))
    struct.pack_into('<I', program, 20, len(sites))
    struct.pack_into('<IIIIIII', program, 28, 2, 2, 6, 0, 0, 0, 2)
    struct.pack_into('<III', program, 56, 10, 10 + closure_count, 10)
    locations = {}

    def table(name, offset, data):
        index, width = h._CompiledProgramRecords.TABLES[name]
        assert len(data) % width == 0
        struct.pack_into('<II', program, 68 + index * 8, offset, len(data) // width)
        program[offset:offset + len(data)] = data
        locations[name] = offset

    struct.pack_into('<HBBHHBBBBI', program, 896, 0, 0, 0, 1, 0, 7, 0, 0, 0, 0)
    struct.pack_into('<IIIIHHIiI', program, 928, 0, 5, 1, 32, 1, 0, 1, 0, 0)
    struct.pack_into('<IHHI', program, 960, 1 | (1 << 24), 0, 224, 24)
    # EnvironmentData shares the table of shape pointers, but has a different
    # format. Its bytes deliberately resemble plausible object field counts.
    struct.pack_into('<IIIIIII', program, 976, 3, 4, 2, 1, 32, 0, 0)
    table('types', 1004, struct.pack('<I', 0))
    table('layouts', 1008, struct.pack('<III', 0, 928, 976))
    table('allocationRows', 1020, b'\x01\0\0\0\0\0')
    table('allocationForms', 1026, struct.pack('<I3sBH', 32768, b'\0\0\0', 0, 4))
    table('functionRecordNumbers', 1040 if closure_count == 2 else 1450, bytes(10 + closure_count))
    table('sourceFunctions', 1052, struct.pack('<IIII', 0, 0x80000002, 1, 4))
    table('data', 1072, struct.pack('<QQ', 6, 7))
    table('globalBindings', 1500, struct.pack(f'<{len(global_bindings)}I', *global_bindings))
    sections['ProgramTables'] = program
    if compact:
        sections['Functions'] = struct.pack('<IIIHHIII', 0, 1, 2, 0, 0, 0xfffffffe, 0, 0) + b'\x0a\0\0\0'
    else:
        sections['Functions'] = struct.pack('<IIIIIIII', 0xffffffff, 1, 2, 0, 0, 0xfffffffe, 0, 0) + b'\x0a\0\0\0'
    if wide_starts:
        sections['FunctionStarts'] = struct.pack('<IIIII', 0, 0, 0x80000001, 8, 16)
    else:
        sections['FunctionStarts'] = struct.pack('<HHII', 8, 16, 0xffffffff, 0)
    sections['SideTables'] = b'\0'
    sections['ClosureWords'] = b''.join(struct.pack('<Q',
        (1 << 62) | (14 << 58) | (n << 32) | (8 + 8 * (n % 2))) for n in range(closure_count))
    raw = text.encode('utf-16-le')
    sections['Text'] = raw
    sections['NamesOfSites'] = struct.pack(f'<{len(sites)}H', *sites)
    sections['Identifiers'] = (bytes(identifiers) + bytes(-len(identifiers) % 4)
                               + b''.join(struct.pack('<II', *row) for row in other_identifiers))
    sections['SlotHandlers'] = struct.pack(f'<{len(slot_handlers)}I', *slot_handlers)
    sections['StringHeaders'] = bytes(max(2, len(identifiers)) * 24)
    sections['StringConstants'] = struct.pack(f'<{len(constant_words)}I', *constant_words)
    sections['LongStrings'] = struct.pack(f'<{len(listed_words)}I', *listed_words)
    out = bytearray(576)
    out[:8] = h.BUN_COMPILED_PROGRAM_MAGIC
    out[16:32] = compiler_identity
    struct.pack_into('<I', out, 72, 5)
    struct.pack_into('<I', out, 328, 2)
    struct.pack_into('<I', out, 336, 24)
    struct.pack_into('<7I', out, 0x224, 2, closure_count, len(identifiers),
                     max(2, len(identifiers)), 0, 0, placed_constants)
    offsets = {}
    for index, name in enumerate(h._CompiledProgramRecords.SECTION_NAMES):
        out.extend(bytes(-len(out) % 16))
        offsets[name] = len(out)
        data = sections[name]
        struct.pack_into('<II', out, 112 + index * 8, len(out), len(data))
        out.extend(data)
    out.extend(bytes(-len(out) % 16384))
    code_offset = len(out)
    out.extend(bytes(range(64)))
    out.extend(bytes(-len(out) % 16384))
    struct.pack_into('<QQQQ', out, 32, len(out), code_offset, 64, 0x100000)
    struct.pack_into('<IIQII', out, offsets['StringHeaders'] + 24,
        1, len(raw) // 2, 0x100000 + offsets['Text'], 0x80, 0)
    return bytes(out), dict(sections=offsets, tables=locations, program=offsets['ProgramTables'])


def change(data, offset, fmt, *values):
    out = bytearray(data)
    struct.pack_into(fmt, out, offset, *values)
    return bytes(out)


class AotRecordTests(unittest.TestCase):
    def setUp(self):
        self.data, self.where = image_fixture()

    def records(self, data=None):
        return h._CompiledProgramRecords(self.data if data is None else data)

    def test_indices_remain_distinct(self):
        r = self.records()
        allocation = r.allocation(0)
        self.assertEqual((allocation['shape'], allocation['form']), (1, 0))
        layout = r.record_layout(allocation['shape'])
        self.assertEqual((layout['shape'], layout['index']), (1, 5))
        field = layout['fields'][0]
        self.assertEqual((field['name'], field['offset']), ('setting', 24))
        closure_number = r.runtime_type(field['type_number'])['tests'][0]['operand']
        closure = r.closure(closure_number)
        self.assertEqual((closure['number'], closure['function_id'], closure['source_function']), (0, 10, 1))
        self.assertEqual(r.function_at_code_offset(closure['code_offset'])['function_id'], 10)
        with self.assertRaises(h.BunFormatError):
            r.closure(10)

    def test_field_birth_flags_and_property_attributes_are_separate(self):
        at = self.where['program'] + 960
        for birth in (0, 1, 0xa5, 0xff):
            for attributes in (0, 2, 4, 8, 16, 30):
                with self.subTest(birth=birth, attributes=attributes):
                    # Other low flags and the retained type bit are outside
                    # FieldData::attributes(), even when every one is set.
                    flags = (attributes << 10) | 0x87ff
                    data = change(self.data, at, '<IH', 1 | (birth << 24), flags)
                    field = self.records(data).record_layout(1)['fields'][0]
                    self.assertEqual(field['birth_flags'], birth)
                    self.assertEqual(field['attributes'], attributes)
                    self.assertEqual(field['flags'], flags)

    def test_compact_and_full_function_lists_and_wide_starts(self):
        for compact in (True, False):
            for wide in (True, False):
                with self.subTest(compact=compact, wide=wide):
                    data, _ = image_fixture(compact=compact, wide_starts=wide)
                    r = self.records(data)
                    self.assertEqual([(x['function_id'], x['source_function'], x['start'], x['end'])
                                      for x in r.functions()], [(10, 1, 8, 16), (11, 4, 16, 24)])
                    self.assertIsNone(r.function_at_code_offset(0))
                    self.assertIsNone(r.function_at_code_offset(24))
                    self.assertEqual(r.function_at_code_offset(23)['function_id'], 11)

    def test_text_decoding_uses_the_header_encoding(self):
        data, _ = image_fixture(text='žarište')
        self.assertEqual(self.records(data).record_layout(1)['fields'][0]['name'], 'žarište')

    def test_string_cells_follow_constant_words_instead_of_header_numbers(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY,
                                constant_words=(0x16000001, 0, 0x16000000))
        records = self.records(data)
        self.assertEqual(records.string_constant(0), 'setting')
        self.assertIsNone(records.string_constant(1))
        self.assertEqual(records.string_constant(2), '')
        for number in (True, -1, 3):
            with self.subTest(number=number), self.assertRaises(h.BunFormatError):
                records.string_constant(number)

    def test_listed_and_placed_string_ranges_keep_their_own_encoding(self):
        data, _ = image_fixture(text='žarište', compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY,
                                constant_words=(0x19000000, 0x19000001), listed_words=(3, 0, 4, 3))
        self.assertEqual(self.records(data).string_constant(0), 'žar')
        self.assertEqual(self.records(data).string_constant(1), 'riš')
        data, where = image_fixture(text='1234', compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY,
                                    constant_words=((2 << 7) | 3, 0xb8000000, 0xabcdef), placed_constants=1)
        data = bytearray(data)
        at = where['sections']['Text']
        data[at:at + 8] = b'abcdefgh'
        self.assertEqual(self.records(data).string_constant(0), 'cde')
        self.assertEqual(self.records(data).string_constant(1), 'cde')
        with self.assertRaises(h.BunFormatError):
            self.records(data).string_constant(2)  # Hash, not a constant.

    def test_string_constant_headers_and_ranges_are_bounded(self):
        cases = (dict(constant_words=(0x16000002,)),
                 dict(constant_words=(0x18000000,), listed_words=(0, 0)),
                 dict(constant_words=(0x18000001,), listed_words=(1,)),
                 dict(constant_words=(0x19000000,), listed_words=((100 << 8) | 3,)),
                 dict(constant_words=(0, 123), placed_constants=1),
                 dict(constant_words=(3, 0xb8000001, 123), placed_constants=1),
                 dict(constant_words=(3, 4, 5), placed_constants=2))
        for arguments in cases:
            with self.subTest(arguments=arguments), self.assertRaises(h.BunFormatError):
                data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY, **arguments)
                self.records(data).string_constant(1 if arguments.get('constant_words') == (3, 0xb8000001, 123) else 0)
        data, where = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY,
                                    constant_words=(0x16000001,))
        broken = change(data, where['sections']['StringHeaders'] + 24 + 8, '<Q', 0)
        with self.assertRaises(h.BunFormatError):
            self.records(broken).string_constant(0)
        section = h._CompiledProgramRecords.SECTION_NAMES.index('StringConstants')
        with self.assertRaises(h.BunFormatError):
            self.records(change(data, 112 + section * 8 + 4, '<I', 3)).string_constant(0)

    def test_string_constant_unsupported_abi_and_coded_text_stay_explicit(self):
        data, _ = image_fixture(constant_words=(0x16000001,))
        with self.assertRaises(NotImplementedError):
            self.records(data).string_constant(0)
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY,
                                constant_words=(0x98000000,))
        with self.assertRaisesRegex(NotImplementedError, 'coded string'):
            self.records(data).string_constant(0)
        with self.assertRaisesRegex(NotImplementedError, 'image form'):
            self.records(change(data, 93, '<B', 1)).string_constant(0)

    def test_mutable_input_is_copied(self):
        mutable = bytearray(self.data)
        r = self.records(memoryview(mutable).toreadonly())
        mutable[:] = bytes(len(mutable))
        self.assertEqual(r.record_layout(1)['fields'][0]['name'], 'setting')
        self.assertTrue(r.code.readonly)
        self.assertTrue(r.table('layouts').readonly)

    def test_unknown_format_and_truncated_header(self):
        with self.assertRaisesRegex(NotImplementedError, 'format 6'):
            self.records(change(self.data, 72, '<I', 6))
        for end in (0, 7, 72, 379):
            with self.subTest(end=end), self.assertRaises(h.BunFormatError):
                self.records(self.data[:end])

    def test_bad_image_ranges(self):
        for at, fmt, value in ((32, '<Q', len(self.data) - 1),
                               (40, '<Q', len(self.data) + 1),
                               (48, '<Q', len(self.data) + 1),
                               (112, '<I', 112), (116, '<I', len(self.data))):
            with self.subTest(at=at), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at, fmt, value))

    def test_overlapping_sections(self):
        second = 112 + 8
        data = change(self.data, second, '<I', self.where['sections']['Functions'])
        with self.assertRaisesRegex(h.BunFormatError, 'overlap'):
            self.records(data)

    def test_code_header_boundary_nonempty_and_page_alignment(self):
        offset = struct.unpack_from('<Q', self.data, 40)[0]
        for at, value in ((40, 0), (40, 128), (40, 368), (40, offset + 16),
                          (48, 0), (48, 1 << 32), (64, 1), (64, 16384)):
            with self.subTest(at=at, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at, '<Q', value))
        # An empty section still has to follow its predecessor and remain
        # before the code boundary, just as in the engine's section walker.
        for value in (0, offset + 16):
            with self.subTest(empty_offset=value), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, 112 + 3 * 8, '<I', value))
        unaligned = change(self.data[:-1], 32, '<Q', len(self.data) - 1)
        with self.assertRaises(h.BunFormatError):
            self.records(unaligned)

    def test_program_tables_may_share_identical_payloads(self):
        data = bytearray(self.data)
        payload = self.where['tables']['data']
        for name in ('returnedCaptures', 'keyedLookups'):
            index, _ = h._CompiledProgramRecords.TABLES[name]
            struct.pack_into('<II', data, self.where['program'] + 68 + index * 8, payload, 2)
        r = self.records(data)
        self.assertEqual(bytes(r.table('returnedCaptures')), bytes(r.table('keyedLookups')))
        self.assertEqual(bytes(r.table('data')), bytes(r.table('keyedLookups')))

    def test_site_names_and_extended_identifier_encoding(self):
        data, _ = image_fixture(sites=(1, 0, 0xffff, 0x2345, 1))
        r = self.records(data)
        self.assertEqual(r.site_name(0), 'setting')
        self.assertIsNone(r.site_name(1))
        self.assertEqual(r.site_identifier(2), 0x12345)
        for sites in ((0xffff,), (0xffff, 1), (0xffff, 1, 0)):
            data, _ = image_fixture(sites=sites)
            with self.subTest(sites=sites), self.assertRaises(h.BunFormatError):
                self.records(data).site_identifier(0)

    def test_instance_selectors_use_recorded_region_sizes(self):
        data, where = image_fixture(sites=(1, 0, 1), compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        data = change(data, where['program'] + 8, '<5I', 1, 4096, 1, 3, 1)
        r = self.records(data)
        layout = r.instance_layout()
        self.assertEqual(layout['global_bindings'], 409600)
        self.assertEqual(layout['number_of_global_bindings'], 1)
        self.assertEqual(layout['global_binding_size'], 24)
        self.assertEqual(layout['method_table'], 425984)
        self.assertEqual(layout['site_caches'], 442368)
        self.assertEqual(layout['site_answer_indices'], 458752)
        self.assertEqual(layout['statics'], -1114112)
        self.assertEqual(layout['number_tag'], 0x60)
        self.assertEqual(layout['not_undefined_or_null_mask'], -0x28)
        self.assertEqual(r.site_number_from_instance_offset(458756), 2)
        for value in (True, 458751, 458753, 458758):
            with self.subTest(value=value), self.assertRaises(h.BunFormatError):
                r.site_number_from_instance_offset(value)
        broken = change(data, where['program'] + 20, '<I', 4)
        with self.assertRaises(h.BunFormatError):
            self.records(broken).instance_layout()

    def test_global_binding_count_is_distinct_from_the_padded_region_extent(self):
        data, where = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        for count in (0, 1, 682, 683, 684):
            changed = change(data, where['program'] + 16, '<I', count)
            layout = self.records(changed).instance_layout()
            with self.subTest(count=count):
                self.assertEqual(layout['number_of_global_bindings'], count)
                self.assertEqual(layout['global_binding_size'], 24)
                self.assertLessEqual(layout['global_bindings'] + count * 24, layout['method_table'])
                self.assertLess(layout['method_table'] - (layout['global_bindings'] + count * 24), 16384)

    def test_static_card_regions_include_the_reserved_static_extent(self):
        data, where = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        for size, reserved in ((0, 65536), (1, 65536), (65536, 65536),
                               (65537, 131072), (0x1af260, 0x1b0000)):
            with self.subTest(size=size):
                changed = change(data, where['program'] + 8, '<I', size)
                layout = self.records(changed).instance_layout()
                self.assertEqual(layout['size_of_statics'], size)
                self.assertEqual(layout['statics'], -(1024 * 1024 + reserved))
                self.assertEqual(layout['card_shift'], 8)
                self.assertEqual(layout['size_of_cards'], reserved >> 8)
                self.assertEqual(layout['cards'] + layout['size_of_cards'], layout['statics'])
                if size:
                    last = layout['cards'] + ((size - 1) >> layout['card_shift'])
                    self.assertLess(last, layout['statics'])

    def test_runtime_operations_require_matching_schema_identity(self):
        r = self.records()
        with self.assertRaisesRegex(NotImplementedError, 'schema identity'):
            r.runtime_operation_offset('CopyObject')
        with self.assertRaisesRegex(NotImplementedError, 'ABI identity'):
            r.instance_layout()
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        self.assertEqual(r.instance_layout()['slim_closure_headers'], (0x40, 0x48))
        self.assertEqual(r.runtime_operation_offset('CopyObject'), 0x188)
        self.assertEqual(r.runtime_operation_offset('StringToLowerCase'), 0x11b8)
        for name, offset in (('SetLiteralPrototype', 0xa0), ('ObjectCreate', 0xec8),
                             ('BarrierSlow', 0x1b8), ('ThrowStackOverflowError', 0x790),
                             ('PollBeforeEntering', 0x818), ('PollAtPrologue', 0x820),
                             ('GetByValAndCache', 0xad8), ('GetByValGeneric', 0xbb0),
                             ('LookupExceptionHandler', 0x1388), ('BytesAllocatedAtPrologueCheck', 0x1390),
                             ('SingletonClosure', 0x888),
                             ('PrepareBoundFunctionAllocation', 0xf38), ('GetById', 0x9c0),
                             ('GetByIdAndCache', 0xa08), ('FillSiteAnswers', 0xa20),
                             ('GetGeneric', 0xba8),
                             ('GetGlobalBinding', 0xaa0), ('GetGlobalObjectBinding', 0xaa8),
                             ('MulNumberAndValueAsNumber', 0x5d8), ('NumberOfAnyValue', 0xdb8),
                             ('StringOfAnyValue', 0xdc0), ('StringImplsAreEqual', 0x10f0), ('HashStringImpl', 0x1120),
                             ('StringsAreEqual', 0x1188), ('RegExpTest', 0x1200),
                             ('RegExpTestBoxed', 0x1218), ('NewRegExpLiteral', 0x1250),
                             ('SharedRegExpLiteral', 0x1258), ('CopyOfSharedRegExpLiteral', 0x1260),
                             ('Flatten', 0x328), ('StringFindCharacter8', 0x1080),
                             ('StringFind8', 0x10c0), ('StringReplaceRegExpString', 0x12b0),
                             ('StringReplaceRegExpWithFunction', 0x12c0),
                             ('NewArray', 0x1d0), ('NewArrayOfHoles', 0x1e8),
                             ('NewArrayAtReviewedSite', 0x1f0), ('AppendMembers', 0x230),
                             ('ReserveArrayCapacity', 0x248), ('GrowFilledArray', 0x250),
                             ('NewSet', 0xc48), ('SetAdd', 0xc78),
                             ('StringSplitString', 0x12c8), ('StringSplitWithOwnStorage', 0x12d0)):
            self.assertEqual(r.runtime_operation_offset(name), offset)
            with self.assertRaises(NotImplementedError):
                self.records().runtime_operation_offset(name)
        with self.assertRaises(NotImplementedError):
            r.runtime_operation_offset('UndecodedOperation')

    def test_retained_key_order_extents_and_extra_key_markers(self):
        data = change(self.data, self.where['program'] + 928 + 20, '<I', 2)
        data = change(data, self.where['program'] + 928 + 28, '<I', 1200)
        data = change(data, self.where['program'] + 1200, '<II', 1210, 0)
        data = change(data, self.where['program'] + 1210, '<4H', 3, 0, 1, 65534)
        records = self.records(data)
        self.assertEqual(records.key_order(1, 0), (0, 1, 65534))
        self.assertIsNone(records.key_order(1, 1))
        self.assertIsNone(records.key_order(0, 0))
        for number in (-1, True, 2):
            with self.subTest(number=number), self.assertRaises(h.BunFormatError):
                records.key_order(1, number)
        for at, fmt, value in ((928 + 28, '<I', 0), (928 + 28, '<I', 1201),
                               (928 + 28, '<I', 1600), (1200, '<I', 128),
                               (1200, '<I', 1211), (1210, '<H', 65535), (1212, '<H', 65535)):
            with self.subTest(at=at, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(data, self.where['program'] + at, fmt, value)).key_order(1, 0)

    def test_identifier_kinds_are_separate_from_text_name_classes(self):
        data, _ = image_fixture(identifiers=range(256), compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        records = self.records(data)
        kinds = ('text', 'engine_private_name', 'private_name', 'well_known_symbol',
                 'created_symbol', 'module_private_name', 'registered_symbol')
        for byte in range(256):
            if byte & 7 == 7:
                with self.assertRaises(h.BunFormatError):
                    records.identifier_kind(byte)
            else:
                self.assertEqual(records.identifier_kind(byte), kinds[byte & 7])
        for number in (-1, True, 256):
            with self.subTest(number=number), self.assertRaises(h.BunFormatError):
                records.identifier_kind(number)
        with self.assertRaises(NotImplementedError):
            self.records().identifier_kind(0)

    def test_global_binding_names_and_four_flags_are_separate(self):
        words = tuple((flags << 28) | 1 for flags in range(16))
        data, _ = image_fixture(text='parseFloat', identifiers=(0, 0), global_bindings=words,
                                compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        records = self.records(data)
        for flags, word in enumerate(words):
            with self.subTest(flags=flags):
                row = records.global_binding(flags)
                self.assertEqual(row, dict(number=flags, encoded=word, name_number=1,
                    name='parseFloat', identifier_kind='text',
                    sees_script_bindings=bool(flags & 8), stored_by_name=bool(flags & 4),
                    for_typeof=bool(flags & 2), stored_through_binding=bool(flags & 1)))
        for number in (True, 1.0, -1, 16):
            with self.subTest(number=number), self.assertRaises(h.BunFormatError):
                records.global_binding(number)

    def test_global_binding_labels_preserve_identifier_kind(self):
        for kind in range(7):
            data, _ = image_fixture(text='Number', identifiers=(0, kind), global_bindings=(1,),
                                    compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
            records = self.records(data)
            row = records.global_binding(0)
            self.assertEqual(row['identifier_kind'], records.identifier_kind(1))
            self.assertEqual(row['name'], 'Number')

    def test_global_binding_name_count_references_and_table_extent_are_checked(self):
        data, where = image_fixture(identifiers=(0, 0), other_identifiers=((1, 2),),
            global_bindings=(1,), compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        program = where['program']
        index = h._CompiledProgramRecords.TABLES['globalBindings'][0]
        mutations = ((program + 16, '<I', 0), (program + 16, '<I', 2),
                     (program + where['tables']['globalBindings'], '<I', 2),
                     (program + where['tables']['globalBindings'], '<I', 0x0fffffff),
                     (program + 68 + index * 8, '<I', 68),
                     (program + 68 + index * 8, '<II', 1598, 1),
                     (program + 68 + index * 8 + 4, '<I', 0xffffffff))
        for offset, fmt, *values in mutations:
            with self.subTest(offset=offset, values=values), self.assertRaises(h.BunFormatError):
                self.records(change(data, offset, fmt, *values)).global_binding(0)
        with self.assertRaises(NotImplementedError):
            self.records().global_binding(0)
        with self.assertRaises(NotImplementedError):
            self.records(change(data, 93, '<B', 1)).global_binding(0)
        bad_kind = change(data, where['sections']['Identifiers'] + 1, '<B', 7)
        with self.assertRaises(h.BunFormatError):
            self.records(bad_kind).global_binding(0)

    def test_identifier_count_excludes_padding_and_other_identifier_records(self):
        data, _ = image_fixture(identifiers=(0, 1), other_identifiers=((1, 2),),
                                compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        records = self.records(data)
        self.assertEqual(len(records.section('Identifiers')), 12)
        self.assertEqual(records.identifier_count(), 2)
        self.assertEqual(records.identifier_kind(1), 'engine_private_name')
        for number in range(2, 12):
            with self.subTest(number=number), self.assertRaises(h.BunFormatError):
                records.identifier_kind(number)
        layout = records.instance_layout()
        self.assertEqual((layout['program_identifiers'], layout['size_of_program_identifiers'],
                          layout['identifier_header_size']), (0x1a80, 0x1a88, 24))

    def test_identifier_count_rejects_wrong_ranges_or_overlapping_header_tail(self):
        data, where = image_fixture(identifiers=(0, 0),
                                   compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        mutations = ((0x224, 1), (0x228, 1), (0x22c, 3), (0x22c, 0xffffffff),
                     (0x230, 1), (0x230, 3),
                     (112 + h._CompiledProgramRecords.SECTION_NAMES.index('Identifiers') * 8 + 4, 3))
        for offset, value in mutations:
            with self.subTest(offset=offset, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(data, offset, '<I', value)).identifier_count()
        # The generic prefix remains readable, but the ABI tail cannot alias
        # a named image section when exposing its additional number ranges.
        aliased = self.records(change(data, 112, '<I', 0x230))
        with self.assertRaises(h.BunFormatError):
            aliased.identifier_count()
        with self.assertRaises(NotImplementedError):
            self.records().identifier_count()
        with self.assertRaisesRegex(NotImplementedError, 'image form'):
            self.records(change(data, 93, '<B', 1)).identifier_count()

    def test_recorded_options_and_admitted_code_flags(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        for admitted, names in ((0, ()), (1, ('inspector',)), (2, ('replaced_builtins',)),
                                (3, ('inspector', 'replaced_builtins'))):
            value = change(data, 80, '<Q8B', 31, 1, 0, 1, 1, admitted, 0, 1, 0)
            result = self.records(value).recorded_options()
            self.assertEqual(result, dict(target_features=31, validates=True, omits_function_source=False,
                architecture='x86_64', reference_width='narrow', admitted_code=names,
                image_form='absolute', verifies_fast_path_answers=True))
        with self.assertRaisesRegex(NotImplementedError, 'ABI identity'):
            self.records().recorded_options()
        for offset, value in ((88, 2), (89, 2), (90, 2), (91, 2), (92, 4), (93, 2), (94, 2), (95, 1)):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                self.records(change(data, offset, '<B', value)).recorded_options()

    def test_slot_handler_table_identity_absence_and_instance_offsets(self):
        slots = [0xffffffff] * (22 * 28)
        slots[4 * 28 + 8] = 16
        slots[0] = 0
        data, _ = image_fixture(slot_handlers=slots, compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        self.assertEqual(r.slot_handler('ReadByVal', 'Field'), 16)
        self.assertEqual(r.slot_handler('ReadById', 'Empty'), 0)
        self.assertIsNone(r.slot_handler('ReadByVal', 'Getter'))
        self.assertEqual(r.slot_handler_instance_offset('ReadByVal'), 0x5f8)
        self.assertEqual(r.slot_handler_instance_offset('ReadByVal', 'Field'), 0x638)
        for table, kind in (('ReadByValue', 'Field'), ('ReadByVal', 'Removal')):
            with self.assertRaises(NotImplementedError):
                r.slot_handler(table, kind)
        with self.assertRaises(NotImplementedError):
            self.records().slot_handler('ReadByVal', 'Field')
        with self.assertRaises(NotImplementedError):
            self.records().slot_handler_instance_offset('ReadByVal')

    def test_slot_handler_extents_and_all_targets_are_checked(self):
        identity = h._CompiledProgramRecords._X64_SCHEMA_IDENTITY
        for length in (0, 22 * 28 - 1, 22 * 28 + 1):
            data, _ = image_fixture(slot_handlers=[0xffffffff] * length, compiler_identity=identity)
            with self.subTest(length=length), self.assertRaises(h.BunFormatError):
                self.records(data).slot_handler('ReadByVal', 'Field')
        for index in (4 * 28 + 8, 22 * 28 - 1):
            slots = [0xffffffff] * (22 * 28)
            slots[index] = 64
            data, _ = image_fixture(slot_handlers=slots, compiler_identity=identity)
            with self.subTest(index=index), self.assertRaises(h.BunFormatError):
                self.records(data).slot_handler('ReadByVal', 'Field')

    def test_answer_handlers_use_site_forms_and_field_name_bias(self):
        slots = [0xffffffff] * (22 * 28)
        slots[14 * 28] = 0
        slots[14 * 28 + 3] = 16
        slots[16 * 28 + 3] = 24
        slots[18 * 28] = 32
        slots[20 * 28 + 2] = 48
        data, _ = image_fixture(slot_handlers=slots, compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        self.assertEqual(r.answer_handler('Read', 'OwnValueInStorage'), 0)
        self.assertEqual(r.answer_handler('Read', 'OwnFieldInCell'), 16)
        self.assertEqual(r.answer_handler('ReadOfFurtherAnswer', 'OwnFieldInCell'), 24)
        self.assertEqual(r.answer_handler('ReadUnderNameOfField', 'OwnFieldInCell'), 32)
        self.assertEqual(r.answer_handler('ReadOfFurtherAnswerUnderNameOfField', 'ValueInStorageOfHolder'), 48)
        self.assertIsNone(r.answer_handler('Read', 'OwnGetterInCell'))
        self.assertEqual(r.answer_handler_instance_offset('Read'), 0xeb8)
        self.assertEqual(r.answer_handler_instance_offset('ReadOfFurtherAnswer'), 0x1078)
        for number, table in enumerate(r._ANSWER_HANDLER_TABLES):
            base = 0x278 + (14 + number) * 28 * 8
            self.assertEqual(r.answer_handler_instance_offset(table), base)
            for index, form in enumerate(r._ANSWER_HANDLER_FORMS):
                biased = index ^ (3 if number >= 4 else 0)
                self.assertEqual(r.answer_handler_instance_offset(table, form), base + biased * 8)

    def test_answer_handler_names_identity_and_all_table_extents_are_checked(self):
        slots = [0xffffffff] * (22 * 28)
        data, _ = image_fixture(slot_handlers=slots, compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        for table, form in (('ReadByVal', 'Field'), ('Read', 'Field'), ('Read', None), ('Read', 3)):
            with self.subTest(table=table, form=form), self.assertRaises(NotImplementedError):
                r.answer_handler(table, form)
        with self.assertRaises(NotImplementedError):
            self.records().answer_handler('Read', 'OwnFieldInCell')
        with self.assertRaises(NotImplementedError):
            self.records().answer_handler_instance_offset('Read')
        for length in (0, 22 * 28 - 1, 22 * 28 + 1):
            data, _ = image_fixture(slot_handlers=[0xffffffff] * length,
                                   compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
            with self.subTest(length=length), self.assertRaises(h.BunFormatError):
                self.records(data).answer_handler('Read', 'OwnFieldInCell')
        for index in (0, 14 * 28 + 3, 21 * 28 + 15):
            slots = [0xffffffff] * (22 * 28); slots[index] = 64
            data, _ = image_fixture(slot_handlers=slots, compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
            with self.subTest(index=index), self.assertRaises(h.BunFormatError):
                self.records(data).answer_handler('Read', 'OwnFieldInCell')

    def test_answer_handler_unused_positions_must_be_absent(self):
        for table, bit in ((14, 16), (21, 27)):
            slots = [0xffffffff] * (22 * 28); slots[table * 28 + bit] = 16
            data, _ = image_fixture(slot_handlers=slots, compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
            r = self.records(data)
            with self.subTest(table=table, bit=bit):
                with self.assertRaisesRegex(h.BunFormatError, 'padding'):
                    r.answer_handler('Read', 'OwnFieldInCell')
                with self.assertRaisesRegex(h.BunFormatError, 'padding'):
                    r.slot_handler('ReadByVal', 'Field')

    def test_closure_request_flags_and_capture_limits(self):
        with self.assertRaises(NotImplementedError):
            self.records().closure_request(0x80000000)
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        self.assertEqual(r.closure_request(0x100000080000001),
                         dict(closure_number=1, captures=1, slim=True, executable=0, allocation=0))
        self.assertEqual(r.closure_request((2 << 56) | (17 << 24) | (4 << 32))['allocation'], 4)
        self.assertEqual(r.closure_request((8 << 56) | (1 << 24) | (1 << 31))['captures'], 8)
        bad = ((9 << 56) | (1 << 31), (3 << 56), 1 << 22, 1 << 61,
               (1 << 31) | (1 << 32), (1 << 31) | (2 << 24), 2)
        for request in bad:
            with self.subTest(request=request), self.assertRaises(h.BunFormatError):
                r.closure_request(request)

    def test_stub_key_fields_and_nonreturning_identity(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        key = (149 << 55) | (1 << 48) | (1 << 42)
        call = r.stub_key(key)
        self.assertEqual((call['family'], call['form'], call['count']), ('CallValueCellWithoutThis', 1, 1))
        self.assertFalse(call['never_returns'])
        unwind = r.stub_key(6 << 55)
        self.assertEqual(unwind['family'], 'HandleException')
        self.assertTrue(unwind['never_returns'])
        raw = self.records().stub_key(6 << 55)
        self.assertEqual(raw['family_number'], 5)
        self.assertIsNone(raw['family'])
        self.assertIsNone(raw['never_returns'])
        immediate = r.stub_key((1 << 55) | (1 << 32) | 0x11b8)
        self.assertEqual(immediate['immediate'], 0x11b8)
        for key in (0, (378 << 55), (1 << 55) | (4 << 39), (1 << 55) | (17 << 33)):
            with self.subTest(key=key), self.assertRaises(h.BunFormatError):
                r.stub_key(key)

    def test_retained_builtin_method_and_constructor_families(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        for number, name, form, count in (
                (82, 'CallMethodOfBuiltinClassAtSite', 38, 2),
                (145, 'CallValue', 0, 2), (146, 'CallValueWithoutThis', 0, 0),
                (147, 'CallValueCell', 0, 2),
                (167, 'CallHostFunction', 0, 2), (168, 'CallHostFunctionWithoutBoxedCall', 0, 2),
                (238, 'CallMethodById', 0, 2),
                (155, 'ConstructValue', 0, 0),
                (175, 'CallInternalFunction', 1, 2)):
            with self.subTest(family=name):
                key = ((number + 1) << 55) | (form << 48) | (count << 42)
                decoded = r.stub_key(key)
                self.assertEqual((decoded['family'], decoded['form'], decoded['count']),
                                 (name, form, count))
                self.assertFalse(decoded['never_returns'])
                self.assertIsNone(self.records().stub_key(key)['family'])

    def test_boxed_forms_are_named_only_under_the_checked_compiler_identity(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        r = self.records(data)
        for form, name in ((0, 'ArrayConcat'), (38, 'FunctionBind'), (49, 'ObjectFreeze'),
                           (87, 'StringTrim'), (95, 'WeakSetHas')):
            with self.subTest(form=form):
                self.assertEqual(r.boxed_call_form(form), name)
                key = (80 << 55) | (form << 48)
                row = r.stub_key(key)
                self.assertEqual((row['family'], row['form_name']), ('CallBoxedBuiltin', name))
                raw = self.records().stub_key(key)
                self.assertIsNone(raw['family'])
                self.assertIsNone(raw['form_name'])
        for form in (-1, 96, True, 1.0):
            with self.subTest(form=form), self.assertRaises(h.BunFormatError):
                r.boxed_call_form(form)
        with self.assertRaises(h.BunFormatError):
            r.stub_key((80 << 55) | (96 << 48))
        with self.assertRaises(NotImplementedError):
            self.records().boxed_call_form(87)

    def test_native_function_layout_keeps_pointer_and_cached_index_fields_distinct(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        layout = self.records(data).native_function_layout()
        self.assertEqual(layout, dict(js_function_type=0x25, type_offset=5, scope_offset=16,
                         executable_offset=24, rare_data_tag=1, rare_data_executable_offset=48,
                         native_executable_type=8, native_function_offset=40, boxed_call_index_offset=57,
                         boxed_call_entry_size=64, boxed_call_entry_count=128,
                         boxed_call_native_function_offset=0, boxed_call_targets_offset=8,
                         boxed_call_target_count=5))
        with self.assertRaises(NotImplementedError):
            self.records().native_function_layout()

    def test_native_string_fields_and_atom_symbol_flags_require_known_abi(self):
        data, _ = image_fixture(compiler_identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY)
        layout = self.records(data).native_string_layout()
        self.assertEqual(layout, dict(size=24, refcount_offset=0, length_offset=4, data_offset=8,
                         flags_offset=16, refcount_flag_is_static=1, flag_is_8bit=4,
                         flag_is_atom=16, flag_is_symbol=32, flag_is_in_image=128,
                         max_length=0x7fffffff))
        self.assertFalse(layout['flag_is_atom'] & layout['flag_is_symbol'])
        with self.assertRaises(NotImplementedError):
            self.records().native_string_layout()

    def test_bad_program_table_bounds(self):
        directory = self.where['program'] + 68 + 5 * 8
        for at, value in ((directory, 0), (directory + 4, 0xffffffff)):
            with self.subTest(at=at), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at, '<I', value))

    def test_environment_shapes_do_not_decode_as_object_layouts(self):
        with self.assertRaisesRegex(NotImplementedError, 'environment'):
            self.records().record_layout(2)

    def test_environment_format_keeps_lexical_closure_and_coroutine_kinds_distinct(self):
        base = self.where['program']
        for kind, name in ((3, 'environment'), (4, 'closure'), (5, 'coroutine_frame')):
            data = change(self.data, base + 976, '<I', kind)
            layout = self.records(data).environment_layout(2)
            self.assertEqual((layout['kind'], layout['shape'], layout['index'], layout['size']),
                             (name, 2, 4, 32))
            self.assertEqual(layout['name'], 'setting')
        closure = change(change(self.data, base + 976, '<I', 4), base + 992, '<I', 0)
        self.assertEqual(self.records(closure).environment_layout(2)['size'], 0)
        with self.assertRaises(NotImplementedError):
            self.records().environment_layout(1)

    def test_environment_variable_names_slots_and_reference_extent(self):
        base = self.where['program']
        data = bytearray(self.data)
        struct.pack_into('<I', data, base + self.where['tables']['layouts'] + 8, 1200)
        struct.pack_into('<6Ii', data, base + 1200, 3, 4, 2, 1, 32, 2, 56)
        struct.pack_into('<4I', data, base + 1228, 0xffffffff, 8, 0x80000001, 24)
        struct.pack_into('<4I', data, base + 1256, 1, 0, 0, 24)
        layout = self.records(data).environment_layout(2)
        self.assertEqual([(v['name'], v['is_module'], v['offset']) for v in layout['variables']],
                         [(None, False, 8), ('setting', True, 24)])
        for offset, fmt, value in ((1200, '<I', 0), (1200, '<I', 3 | (1 << 8)),
                                  (1204, '<I', 6), (1208, '<I', 1), (1216, '<I', 7),
                                  (1220, '<I', 0xffffffff), (1224, '<i', -2000),
                                  (1232, '<I', 32), (1232, '<I', 19 << 24),
                                  (1236, '<I', 100000), (1256, '<I', 0xffffffff)):
            with self.subTest(offset=offset, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(data, base + offset, fmt, value)).environment_layout(2)

    def test_unnamed_builtin_result_fields_are_distinct_slots(self):
        data = bytearray(self.data)
        base = self.where['program']
        struct.pack_into('<I', data, base + self.where['tables']['layouts'] + 4, 1200)
        struct.pack_into('<IIIIHHIiI', data, base + 1200, 6, 5, 1, 48, 2, 0, 1, 0, 0)
        struct.pack_into('<IHHIIHHI', data, base + 1232, 0, 0, 224, 24, 0, 0, 224, 32)
        fields = self.records(data).record_layout(1)['fields']
        self.assertEqual([(x['name'], x['offset']) for x in fields], [(None, 24), (None, 32)])

    def test_source_function_bitmap_and_unterminated_bitmap(self):
        at = self.where['program'] + self.where['tables']['sourceFunctions']
        data = change(self.data, at, '<IIII', 1, 64, 16, 0)
        self.assertEqual(self.records(data).source_function(10), 1)
        self.assertEqual(self.records(data).source_function(11), 5)
        data = change(self.data, at, '<IIII', 1, 64, 0, 0)
        with self.assertRaisesRegex(h.BunFormatError, 'bitmap'):
            self.records(data).source_function(11)

    def test_bad_layout_identity_and_field(self):
        base = self.where['program']
        mutations = ((928, '<I', 3), (928 + 8, '<I', 2),
                     (928 + 4, '<I', 7), (928 + 12, '<I', 8),
                     (960, '<I', 100000), (960 + 8, '<I', 32),
                     (960 + 8, '<I', 19 << 24))
        for at, fmt, value in mutations:
            with self.subTest(at=at, value=value), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, base + at, fmt, value)).record_layout(1)

    def test_bad_allocation_shape_and_form(self):
        at = self.where['program'] + self.where['tables']['allocationRows']
        for offset in (0, 3):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at + offset, '<B', 99)).allocation(0)

    def test_bad_string_pointer_length_and_encoding(self):
        at = self.where['sections']['StringHeaders'] + 24
        for offset, fmt, value in ((8, '<Q', 0x100000), (4, '<I', 0xffffffff), (20, '<I', 1)):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at + offset, fmt, value)).string_header(1)
        data = change(self.data, self.where['sections']['Text'], '<H', 0xd800)
        with self.assertRaisesRegex(h.BunFormatError, 'UTF-16'):
            self.records(data).string_header(1)

    def test_bad_closure_word(self):
        at = self.where['sections']['ClosureWords']
        word = struct.unpack_from('<Q', self.data, at)[0]
        for changed in (word ^ (1 << 62), word | (2 << 32), (word & ~0xffffffff) | 100):
            with self.subTest(word=changed), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at, '<Q', changed)).closure(0)

    def test_bad_runtime_type_and_closure_operand(self):
        at = self.where['program'] + 896
        for offset, fmt, value in ((2, '<B', 8), (8, '<B', 255), (12, '<I', 3), (4, '<H', 0xffff)):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, at + offset, fmt, value)).runtime_type(224)

    def test_bad_function_directory_and_code_start(self):
        at = self.where['sections']['Functions']
        starts = self.where['sections']['FunctionStarts']
        for offset, fmt, value in ((at + 8, '<I', 3), (at + 16, '<I', 0xffffffff),
                                   (starts + 2, '<H', 7), (starts + 2, '<H', 100)):
            with self.subTest(offset=offset), self.assertRaises(h.BunFormatError):
                self.records(change(self.data, offset, fmt, value)).functions()

    def test_index_validation_rejects_negative_and_boolean_indices(self):
        r = self.records()
        for lookup in (r.allocation, r.record_layout, r.closure, r.string_header,
                       r.source_function, r.function_at_code_offset):
            for value in (-1, True, 0xffffffff):
                with self.subTest(lookup=lookup, value=value), self.assertRaises(h.BunFormatError):
                    lookup(value)


if __name__ == '__main__':
    unittest.main()
