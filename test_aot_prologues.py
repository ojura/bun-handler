"""Retained prologue call/resume records and bounded prefix-stream decoding."""
import struct
import unittest

import bun_handler as h
from test_aot_records import image_fixture, change


def prefix_codes():
    """Canonical 255 eight-bit bytes plus one nine-bit byte and end marker."""
    result = bytearray(39 * 4)
    locations = []
    for kind in range(38):
        bits = min(9, h._AotSideTableReader.SHORT_BITS.get(kind, 7))
        locations.append(len(result))
        struct.pack_into('<I', result, kind * 4, len(result) << 6 | (64 - bits))
        counts = [0] * 15
        counts[7], counts[8] = 255, 1
        short = [0] * (1 << bits)
        word = consumed = 0
        first = number = 0
        for length, count in enumerate(counts, 1):
            word <<= 1
            for value in range(consumed, consumed + count):
                if length <= bits:
                    at = word << (bits - length)
                    short[at:at + (1 << (bits - length))] = [length << 8 | value] * (1 << (bits - length))
                word += 1
            consumed += count
            if length == bits:
                first, number = word << 1, consumed
        result += struct.pack('<' + str(len(short)) + 'H', *short)
        result += struct.pack('<HH', first, number) + bytes(counts) + bytes(range(256))
    struct.pack_into('<I', result, 38 * 4, len(result) << 6 | 63)
    return result, locations


def encoded(values):
    bits = ''.join(format(value, '08b') if value < 255 else '111111110'
                   for value in values)
    bits += '1' * (-len(bits) % 8)
    return int(bits, 2).to_bytes(len(bits) // 8, 'big') if bits else b''


def varint(value):
    result = []
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    return result + [value]


def symbols(*, pairs=((1, 2),), flags=8, frames=(), frame_number=0,
            frame_map=(0, 0), constructed=(), head=None):
    result = [flags] + varint(len(frames)) + list(frames)
    if frames:
        result += varint(frame_number)
    if flags & 4:
        result += varint(frame_map[0]) + varint(frame_map[1])
    if flags & 128:
        result += varint(len(constructed)) + list(constructed)
    result += varint((6 if pairs else 4) if head is None else head)
    if pairs:
        result += varint(len(pairs))
        for call, resume in pairs:
            result += varint(call) + varint(resume)
    result += [0]
    return result


def fixture(stream=None, second=(0,), *, identity=None):
    identity = h._CompiledProgramRecords._X64_SCHEMA_IDENTITY if identity is None else identity
    raw, where = image_fixture(compiler_identity=identity)
    old_code = struct.unpack_from('<Q', raw, 40)[0]
    codes, locations = prefix_codes()
    first = len(codes)
    codes += encoded(symbols() if stream is None else stream)
    later = len(codes)
    codes += encoded(second) + bytes([255]) * 8
    output = bytearray(raw[:576])
    sections = {}
    for index, name in enumerate(h._CompiledProgramRecords.SECTION_NAMES):
        old, size = struct.unpack_from('<II', raw, 112 + index * 8)
        data = codes if name == 'SideTables' else raw[old:old + size]
        output += bytes(-len(output) % 16)
        sections[name] = len(output)
        struct.pack_into('<II', output, 112 + index * 8, len(output), len(data))
        output += data
    output += bytes(-len(output) % 16384)
    code = len(output)
    output += raw[old_code:old_code + 64]
    output += bytes(-len(output) % 16384)
    struct.pack_into('<QQQ', output, 32, len(output), code, 64)
    struct.pack_into('<HH', output, sections['Functions'] + 12, first, later)
    struct.pack_into('<HH', output, sections['FunctionStarts'], 8, 40)
    struct.pack_into('<Q', output, sections['StringHeaders'] + 32,
                     0x100000 + sections['Text'])
    struct.pack_into('<I', output, 336, 64)
    return bytes(output), dict(side=sections['SideTables'], first=first,
        later=later, codes=locations, functions=sections['Functions'])


def records(stream=None, **kwargs):
    return h._CompiledProgramRecords(fixture(stream, **kwargs)[0])


class PrologueTests(unittest.TestCase):
    def test_relative_and_compiled_code_offsets(self):
        r = records()
        self.assertEqual(r.prologue_checks(0), (dict(function_index=0,
            call_offset=1, resume_offset=2, call_code_offset=9, resume_code_offset=10),))
        self.assertEqual(r.prologue_checks(1), ())
        self.assertEqual(records(symbols(pairs=((1, 2), (19, 0)))).prologue_checks(0)[1],
            dict(function_index=0, call_offset=19, resume_offset=0,
                 call_code_offset=27, resume_code_offset=8))
        self.assertEqual(records(symbols(pairs=())).prologue_checks(0), ())

    def test_frame_maps_constructed_bytes_and_continuation_codes_are_skipped(self):
        r = records(symbols(flags=140, frames=(128, 1, 2), frame_number=257,
            constructed=(255, 128, 1, 9), pairs=((19, 2),)))
        self.assertEqual(r.prologue_checks(0)[0]['call_offset'], 19)
        with self.assertRaises(h.BunFormatError):
            records(symbols(flags=12, frame_map=(0, 1))).prologue_checks(0)
        for frames in ((128,), (255,) * 10, (128,) * 9 + (2,),
                       (128, 0), (1, 128, 0), (128, 128, 0)):
            with self.subTest(frames=frames), self.assertRaises(h.BunFormatError):
                records(symbols(frames=frames)).prologue_checks(0)

    def test_function_pair_extent_order_and_count(self):
        for pairs in (((28, 0),), ((1, 32),), ((1, 2), (1, 3)),
                      ((1, 2), (5, 3)), ((19, 2), (1, 3)),
                      ((1 << 32, 0),), ((1, 1 << 32),)):
            with self.subTest(pairs=pairs), self.assertRaises(h.BunFormatError):
                records(symbols(pairs=pairs)).prologue_checks(0)
        for count in (0, 7, 1 << 40):
            with self.subTest(count=count), self.assertRaises(h.BunFormatError):
                records([8, 0, 6] + varint(count)).prologue_checks(0)

    def test_stream_cannot_read_next_function_or_padding(self):
        for stream in ([8], [8, 0, 6, 1, 1], [8, 0, 6, 1, 128]):
            with self.subTest(stream=stream), self.assertRaises(h.BunFormatError):
                records(stream, second=(0, 2, 3, 4)).prologue_checks(0)
        data, where = fixture()
        for value in (0, where['first'] - 1, where['later'] + 100):
            with self.subTest(offset=value), self.assertRaises(h.BunFormatError):
                h._CompiledProgramRecords(change(data, where['functions'] + 12, '<H', value)).prologue_checks(0)

    def test_unknown_flags_varints_and_scalar_aliases(self):
        for stream in ([72, 0], [8, 128, 0], [8] + [128] * 9 + [2],
                       [8] + [128] * 10, [8, 0, 6, 1, 128, 0, 1]):
            with self.subTest(stream=stream), self.assertRaises(h.BunFormatError):
                records(stream).prologue_checks(0)
        r = records()
        for index in (True, 0.0, -1, 2, 1 << 64):
            with self.subTest(index=index), self.assertRaises(h.BunFormatError):
                r.prologue_checks(index)
        with self.assertRaises(NotImplementedError):
            records(identity=bytes(16)).prologue_checks(0)

    def test_prefix_directory_and_alphabet_ownership(self):
        data, w = fixture()
        at = w['side']
        for offset, fmt, value in ((0, '<I', 63), (4, '<I', (156 << 6) | 57),
                (38 * 4, '<I', (w['first'] << 6) | 62),
                (0, '<I', (156 << 6) | 1), (0, '<I', (156 << 6) | 56)):
            with self.subTest(offset=offset, value=value), self.assertRaises(h.BunFormatError):
                h._CompiledProgramRecords(change(data, at + offset, fmt, value)).prologue_checks(0)
        start = at + w['codes'][0]
        for offset, fmt, value in ((0, '<H', 0x108), (256, '<H', 1),
                (258, '<H', 1), (260, '<B', 2), (275, '<B', 1)):
            with self.subTest(code_offset=offset), self.assertRaises(h.BunFormatError):
                h._CompiledProgramRecords(change(data, start + offset, fmt, value)).prologue_checks(0)
        # PrologueCall uses a nine-bit short table; selected byte must agree
        # with its canonical symbol list and length.
        start = at + w['codes'][17]
        with self.assertRaises(h.BunFormatError):
            h._CompiledProgramRecords(change(data, start + 4, '<H', 0x902)).prologue_checks(0)

    def test_shared_function_stream_is_allowed(self):
        data, w = fixture()
        data = change(data, w['functions'] + 14, '<H', w['first'])
        r = h._CompiledProgramRecords(data)
        self.assertEqual(r.prologue_checks(0)[0]['call_code_offset'], 9)
        self.assertEqual(r.prologue_checks(1)[0]['call_code_offset'], 41)


if __name__ == '__main__':
    unittest.main()
