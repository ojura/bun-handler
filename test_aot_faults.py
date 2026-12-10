"""FaultSites prefix/checkpoint bounds and selected loop/throw records."""
import struct
import unittest

import bun_handler as h
from test_aot_records import image_fixture, change
from test_aot_prologues import encoded, varint


def codes():
    data = bytearray(36)
    locations = []
    for kind in range(8):
        locations.append(len(data))
        struct.pack_into('<I', data, kind * 4, len(data) << 6 | 57)
        data += bytes(256) + struct.pack('<HH', 0, 0)
        data += bytes([0] * 7 + [255, 1] + [0] * 6) + bytes(range(256))
    struct.pack_into('<I', data, 32, len(data) << 6 | 63)
    return data, locations


def table(blocks=None, *, count=3, first_words=(123,), default=456, previous=None):
    # Step = distance<<2 | LoopPoll<<1 | frameless. The symbol byte
    # fixture uses canonical eight/nine-bit codes, independently of lookup.
    blocks = [[*varint(8 << 2), 0, *varint(8 << 2 | 2), *varint(8 << 2 | 3)]] if blocks is None else blocks
    prefix, locations = codes()
    previous = [0] * len(blocks) if previous is None else previous
    data = bytearray(struct.pack('<4I', count, len(first_words), default, len(prefix)))
    position = 0
    for start, block in zip(previous, blocks):
        data += struct.pack('<II', start, position)
        position += len(encoded(block))
    first = len(data)
    data += struct.pack('<' + str(len(first_words)) + 'I', *first_words)
    code = len(data); data += prefix
    steps = len(data)
    for block in blocks:data += encoded(block)
    used = len(data); data += bytes(-len(data) % 4)
    return bytes(data), dict(first=first,code=code,steps=steps,used=used,codes=locations)


def fixture(faults=None, *, code_size=1024, identity=None):
    identity = h._CompiledProgramRecords._X64_SCHEMA_IDENTITY if identity is None else identity
    raw,_ = image_fixture(compiler_identity=identity)
    faults = table()[0] if faults is None else faults
    out = bytearray(raw[:576]); sections = {}
    for index,name in enumerate(h._CompiledProgramRecords.SECTION_NAMES):
        old,size = struct.unpack_from('<II',raw,112+8*index)
        data = faults if name == 'FaultSites' else raw[old:old+size]
        out += bytes(-len(out)%16); sections[name]=len(out)
        struct.pack_into('<II',out,112+8*index,len(out),len(data)); out += data
    out += bytes(-len(out)%16384); code = len(out)
    out += bytes(code_size); out += bytes(-len(out)%16384)
    struct.pack_into('<QQQ',out,32,len(out),code,code_size)
    struct.pack_into('<I',out,336,code_size)
    struct.pack_into('<Q',out,sections['StringHeaders']+32,0x100000+sections['Text'])
    return bytes(out),sections


def records(faults=None, **kwargs):
    return h._CompiledProgramRecords(fixture(faults,**kwargs)[0])


class FaultTests(unittest.TestCase):
    def test_exact_sites_and_frame_kind_with_absent_offsets(self):
        r=records()
        self.assertEqual(r.fault_site(8),dict(code_offset=8,kind='NullCheck',has_frame=True,throw_site=(123,456,0)))
        self.assertEqual(r.fault_site(16),dict(code_offset=16,kind='LoopPoll',has_frame=True,throw_site=(0,0,0)))
        self.assertEqual(r.fault_site(24),dict(code_offset=24,kind='LoopPoll',has_frame=False,throw_site=(0,0,0)))
        for offset in (0,1,7,9,15,17,23,25,1023):self.assertIsNone(r.fault_site(offset))
        self.assertEqual(r.runtime_operation_offset('PollSlow'),0x810)
        self.assertEqual(r.instance_layout()['loop_poll_page'],-0x100000)
        self.assertEqual(r.instance_layout()['loop_poll_size'],7)
        self.assertEqual(r.instance_layout()['loop_poll_frameless_offset'],4)
        self.assertEqual(r.instance_layout()['loop_poll_owed_error_offset'],8)

    def test_throw_default_short_wide_repeat_and_two_words(self):
        # Each explicit later-word form is followed by a real LoopPoll.
        forms=([0], [64,0x34,0x12], [65,0x78,0x56], [62,*varint(0xdeadbeef)],
               [63,*varint(11),*varint(22)])
        expected=((456,0),(0x1234,0),(0x15678,0),(0xdeadbeef,0),(11,22))
        for form,wanted in zip(forms,expected):
            block=[32,1,*form,34]
            r=records(table([block],count=2)[0])
            with self.subTest(form=form):
                self.assertEqual(r.fault_site(8)['throw_site'],(123,*wanted))
                self.assertEqual(r.fault_site(16)['kind'],'LoopPoll')
        block=[32,1,64,0x34,0x12,32,1,1,34]
        r=records(table([block],count=3)[0])
        self.assertEqual(r.fault_site(16)['throw_site'],(123,0x1234,0))

    def test_checkpoint_boundary_and_per_block_repeat_state(self):
        block=[6]*64
        faults,_=table([block,[6]],count=65,first_words=(),previous=[0,64])
        r=records(faults)
        for offset in (1,63,64,65):
            self.assertEqual(r.fault_site(offset)['code_offset'],offset)
        for at,value in ((24,63),(24,65),(28,0),(28,63),(28,65)):
            bad=change(faults,at,'<I',value)
            with self.subTest(at=at,value=value),self.assertRaises(h.BunFormatError):records(bad).fault_site(1)
        bad,_=table([block,[4,1,1]],count=65,previous=[0,64])
        with self.assertRaises(h.BunFormatError):records(bad).fault_site(65)

    def test_header_counts_and_owned_directory_extents(self):
        faults,w=table()
        for at,value in ((0,0),(0,1024),(4,4),(12,35),(12,1<<31),
                         (16,1),(20,1),(w['code'],63),
                         (w['code']+4,(36<<6)|57),(w['code']+32,(4096<<6)|63),
                         (w['code']+32,((w['steps']-w['code'])<<6)|62),
                         (w['code'],(36<<6)|56)):
            with self.subTest(at=at,value=value),self.assertRaises(h.BunFormatError):
                records(change(faults,at,'<I',value)).fault_site(8)
        for size in (1,15,len(faults)-1,w['steps']):
            with self.subTest(size=size),self.assertRaises(h.BunFormatError):records(faults[:size]).fault_site(8)
        duplicate,_=table(first_words=(123,123))
        with self.assertRaises(h.BunFormatError):records(duplicate).fault_site(8)

    def test_prefix_tables_padding_and_block_data_are_checked(self):
        faults,w=table()
        for kind in range(8):
            start=w['code']+w['codes'][kind]
            for at,fmt,value in ((start,'<H',0x108),(start+256,'<H',1),
                                 (start+258,'<H',1),(start+260,'<B',1),
                                 (start+275,'<B',1)):
                with self.subTest(kind=kind,at=at),self.assertRaises(h.BunFormatError):
                    records(change(faults,at,fmt,value)).fault_site(8)
        faults,w=table([[34]],count=1)
        self.assertLess(w['used'],len(faults))
        with self.assertRaises(h.BunFormatError):records(change(faults,w['used'],'<B',1)).fault_site(8)
        faults,w=table([[*varint(63<<2|3)]],count=1,first_words=())
        # Encoded byte 255 has a nine-bit code and seven end padding bits.
        with self.assertRaises(h.BunFormatError):records(change(faults,w['used']-1,'<B',0)).fault_site(63)

    def test_packed_varints_indices_and_later_word_bounds(self):
        invalid=([0],[1],[2],[3],[128,0],[128]*10,[*varint(1<<34)],
                 [*varint(1024<<2|2)],[32,2],[32,1,1],
                 [32,1,62,*varint(1<<32)], [32,1,63,1,*varint(1<<32)],
                 [32,128,0],[32,1,62,128,0])
        for block in invalid:
            with self.subTest(block=block),self.assertRaises(h.BunFormatError):
                records(table([block],count=1)[0]).fault_site(8)

    def test_empty_outside_function_and_unknown_abi_are_explicit(self):
        self.assertIsNone(records(b'').fault_site(8))
        raw,_=fixture();raw=change(raw,336,'<I',16)
        self.assertIsNone(h._CompiledProgramRecords(raw).fault_site(16))
        raw=change(raw,336,'<I',1025)
        with self.assertRaises(h.BunFormatError):h._CompiledProgramRecords(raw).fault_site(8)
        for value in (True,0.0,-1,1024,1<<64):
            with self.subTest(value=value),self.assertRaises(h.BunFormatError):records().fault_site(value)
        with self.assertRaises(NotImplementedError):records(identity=bytes(16)).fault_site(8)
        with self.assertRaises(NotImplementedError):records(identity=bytes(16)).runtime_operation_offset('PollSlow')
        # Returned dictionaries cannot rewrite a cached decoded block.
        r=records();first=r.fault_site(16);first['has_frame']=False
        self.assertTrue(r.fault_site(16)['has_frame'])


if __name__=='__main__':unittest.main()
