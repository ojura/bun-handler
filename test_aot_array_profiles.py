"""The profile region comes from its typed retained layout/cleared range."""
import struct
import unittest
import bun_handler as h
from test_aot_records import image_fixture


def records(*, distance=32, ranges=((96,32),(128,16)), size=256,
            known=True, layout_count=1, clear_count=None):
    identity=h._CompiledProgramRecords._X64_SCHEMA_IDENTITY if known else bytes(16)
    data,where=image_fixture(compiler_identity=identity)
    blob=bytearray(data);base=where['program']
    struct.pack_into('<I',blob,base+8,size)
    struct.pack_into('<II',blob,base+68+45*8,1200,layout_count)
    struct.pack_into('<I',blob,base+1200,distance)
    struct.pack_into('<II',blob,base+68+49*8,1216,len(ranges) if clear_count is None else clear_count)
    for i,row in enumerate(ranges):struct.pack_into('<II',blob,base+1216+i*8,*row)
    return h._CompiledProgramRecords(blob)


class ArrayProfileTests(unittest.TestCase):
    def test_exact_adjacent_profiles_last_array_words_and_instance_offsets(self):
        r=records();base=r.instance_layout()['statics']
        self.assertEqual(r.array_profile_layout(),dict(offset=64,instance_offset=base+64,
            count=4,entry_size=8,size=32,last_arrays_offset=96,
            last_arrays_instance_offset=base+96,distance_to_last_array=32))
        # A caller cannot change a later result by mutating a returned mapping.
        r.array_profile_layout()['count']=999
        self.assertEqual(r.array_profile_layout()['count'],4)
        for first,count in ((0,1),(8,2),(64,4),(128,8)):
            distance=count*8;last=first+distance
            p=records(distance=distance,ranges=((last,distance),),size=last+distance).array_profile_layout()
            self.assertEqual((p['offset'],p['count']),(first,count))

    def test_no_profiles_keeps_other_cleared_ranges_independent(self):
        for ranges in ((),((0,8),),((32,16),(64,24))):
            self.assertIsNone(records(distance=0,ranges=ranges).array_profile_layout())

    def test_missing_duplicate_or_misaligned_profile_records_refuse(self):
        for kwargs in (dict(layout_count=0),dict(layout_count=2),dict(distance=1),
                       dict(distance=31),dict(distance=33),dict(distance=0xfffffff8),
                       dict(ranges=()),dict(distance=64,ranges=((32,64),)),
                       dict(ranges=((96,24),)),dict(ranges=((96,40),))):
            with self.subTest(kwargs=kwargs),self.assertRaises(h.BunFormatError):
                records(**kwargs).array_profile_layout()

    def test_every_cleared_span_is_aligned_ordered_nonempty_and_in_bounds(self):
        for ranges in (((97,32),),((96,31),),((96,0),),((96,32),(120,8)),
                       ((96,32),(64,8)),((96,32),(128,0)),((96,32),(249,8)),
                       ((96,32),(256,8)),((0xfffffff8,16),),((96,32),(128,0xfffffff8))):
            for distance in (0,32):
                with self.subTest(ranges=ranges,distance=distance),self.assertRaises(h.BunFormatError):
                    records(distance=distance,ranges=ranges).array_profile_layout()
        self.assertIsNotNone(records(ranges=((96,32),(128,16)),size=144).array_profile_layout())
        with self.assertRaises(h.BunFormatError):records(size=127).array_profile_layout()

    def test_table_extent_and_unknown_identity_are_refused(self):
        with self.assertRaises(h.BunFormatError):records(clear_count=1<<30)
        with self.assertRaises(NotImplementedError):records(known=False).array_profile_layout()


if __name__=='__main__':unittest.main()
