"""Tests for TE2PE on small images made here: test_te2pe.py PROGRAM"""

import os
import struct
import subprocess
import sys
import tempfile
import unittest

PROGRAM = ''

I386 = 0x014C
ARM = 0x01C0
THUMB = 0x01C2
ARMNT = 0x01C4
IA64 = 0x0200
EBC = 0x0EBC
RISCV32 = 0x5032
RISCV64 = 0x5064
LOONGARCH32 = 0x6232
LOONGARCH64 = 0x6264
AMD64 = 0x8664
AARCH64 = 0xAA64

TE_HEADER = struct.Struct('<HHBBHIIQIIII')
SECTION = struct.Struct('<8sIIIIIIHHI')

CODE = 0x60000020
DATA = 0xC0000040
CONST = 0x40000040
BSS = 0xC0000080
RELOC = 0x42000040

STRIPPED = 0x1B8
# The bytes a TE image is shorter than the PE image it was made from
CUT = STRIPPED - TE_HEADER.size

HIGHLOW = 3
DIR64 = 10


class Section:
    def __init__(self, name, address, data, flags, memory=None, offset=None):
        self.name = name
        self.address = address
        self.data = bytes(data)
        self.flags = flags
        self.memory = len(self.data) if memory is None else memory
        self.offset = address if offset is None else offset


def make_te(sections, machine=I386, stripped=STRIPPED, base=0, relocations=(0, 0), debug=(0, 0), entry=0x240,
            code=0x240, count=None, signature=0x5A56, tail=b''):
    """Lays out a TE image. Offsets and addresses are the ones of the PE image, as in a real one"""
    cut = stripped - TE_HEADER.size
    image = bytearray(TE_HEADER.pack(signature, machine, len(sections) if count is None else count, 11,
                                     stripped, entry, code, base, *relocations, *debug))
    for section in sections:
        image += SECTION.pack(section.name, section.memory, section.address, len(section.data),
                              section.offset if section.data else 0, 0, 0, 0, 0, section.flags)
    for section in sections:
        if section.data:
            at = section.offset - cut
            image += bytes(max(0, at + len(section.data) - len(image)))
            image[at:at + len(section.data)] = section.data
    return bytes(image) + tail


def make_block(page, places):
    """Makes a block of relocations from pairs of a kind and a place in the page"""
    entries = [kind << 12 | place for kind, place in places]
    if len(entries) % 2:
        entries.append(0)
    return struct.pack('<II%dH' % len(entries), page, 8 + 2 * len(entries), *entries)


def make_linked(start, targets, machine=I386, base=0, offset=0, **options):
    """Makes an image whose PE base would be start, with an address that leads to each target"""
    wide = machine not in (I386, ARM, THUMB, ARMNT, RISCV32, LOONGARCH32)
    size = 8 if wide else 4
    data = b''.join(((start + target) % (1 << 8 * size)).to_bytes(size, 'little') for target in targets)
    data += bytes(0x40 - len(data))
    block = make_block(0, [(DIR64 if wide else HIGHLOW, 0x280 + size * i) for i in range(len(targets))])
    sections = [
        Section(b'.text', 0x240, b'\x90' * 0x40, CODE, offset=0x240 + offset),
        Section(b'.data', 0x280, data, DATA, offset=0x280 + offset),
        Section(b'.reloc', 0x2C0, block + bytes(0x40 - len(block)), RELOC, offset=0x2C0 + offset),
    ]
    options.setdefault('relocations', (0x2C0, len(block)))
    return make_te(sections, machine=machine, base=base, **options)


def make_plain(**options):
    return make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE)], **options)


class Pe:
    """Reads the fields of a PE image that the program fills in"""

    def __init__(self, data):
        self.data = data
        assert data[:2] == b'MZ'
        self.at = struct.unpack_from('<I', data, 0x3C)[0]
        assert data[self.at:self.at + 4] == b'PE\0\0'
        (self.machine, self.count, _, self.symbols, _, self.optional_size,
         self.flags) = struct.unpack_from('<HHIIIHH', data, self.at + 4)
        o = self.at + 24
        self.magic = struct.unpack_from('<H', data, o)[0]
        self.wide = self.magic == 0x20B
        (self.code_size, self.data_size, self.bss_size, self.entry,
         self.code_base) = struct.unpack_from('<IIIII', data, o + 4)
        if self.wide:
            self.base = struct.unpack_from('<Q', data, o + 24)[0]
        else:
            self.data_base, self.base = struct.unpack_from('<II', data, o + 24)
        self.section_alignment, self.file_alignment = struct.unpack_from('<II', data, o + 32)
        self.image_size, self.headers_size, self.checksum = struct.unpack_from('<III', data, o + 56)
        self.subsystem = struct.unpack_from('<H', data, o + 68)[0]
        directories = o + (112 if self.wide else 96)
        self.directory_count = struct.unpack_from('<I', data, directories - 4)[0]
        self.directories = [struct.unpack_from('<II', data, directories + 8 * i) for i in range(16)]
        self.sections_at = o + self.optional_size


class Te2PeTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.addCleanup(self.folder.cleanup)
        self.source = os.path.join(self.folder.name, 'in.te')
        self.target = os.path.join(self.folder.name, 'out.pe')

    def run_tool(self, *arguments):
        result = subprocess.run([PROGRAM, *arguments], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        self.stdout = result.stdout.decode()
        self.stderr = result.stderr.decode()
        return result.returncode

    def convert(self, image, *options):
        """Converts an image that has to be accepted"""
        with open(self.source, 'wb') as file:
            file.write(image)
        self.assertEqual(self.run_tool(*options, self.source, self.target), 0, self.stderr)
        with open(self.target, 'rb') as file:
            data = file.read()
        # Everything behind the headers is copied as it is
        stripped = struct.unpack_from('<H', image, 6)[0]
        self.assertEqual(data[stripped:], image[TE_HEADER.size:])
        self.assertEqual(len(data), stripped + len(image) - TE_HEADER.size)
        return Pe(data)

    def refuse(self, image, text, code=3):
        """Converts an image that has to be refused, and leaves a file that was there alone"""
        with open(self.source, 'wb') as file:
            file.write(image)
        for before in (None, b'an older file'):
            if before is not None:
                with open(self.target, 'wb') as file:
                    file.write(before)
            elif os.path.exists(self.target):
                os.remove(self.target)
            self.assertEqual(self.run_tool(self.source, self.target), code, self.stderr)
            self.assertIn(text, self.stderr)
            if before is None:
                self.assertFalse(os.path.exists(self.target))
            else:
                with open(self.target, 'rb') as file:
                    self.assertEqual(file.read(), before)


class InputTests(Te2PeTest):
    def test_refuses_a_file_without_a_whole_header(self):
        self.refuse(b'', 'too small', code=2)
        self.refuse(make_plain()[:TE_HEADER.size - 1], 'too small', code=2)

    def test_refuses_other_files(self):
        self.refuse(make_plain(signature=0x5A4D), 'not a TE image')

    def test_tells_a_whole_section_from_its_body(self):
        image = make_plain()
        section = (len(image) + 4).to_bytes(3, 'little') + b'\x12' + image
        self.refuse(section, 'without its section header')

    def test_refuses_a_stripped_size_without_room_for_the_headers(self):
        for stripped in (0, TE_HEADER.size, 0x100, 0x40 + 0xF8 - 1):
            image = bytearray(make_plain())
            struct.pack_into('<H', image, 6, stripped)
            self.refuse(image, 'stripped size')
        image = bytearray(make_plain(machine=AMD64))
        struct.pack_into('<H', image, 6, 0x40 + 0x108 - 1)
        self.refuse(image, 'stripped size')

    def test_takes_the_smallest_stripped_size(self):
        for machine, size in ((I386, 0x40 + 0xF8), (AMD64, 0x40 + 0x108)):
            self.assertEqual(self.convert(make_plain(machine=machine, stripped=size)).at, 0x40)

    def test_refuses_a_section_table_beyond_the_file(self):
        self.refuse(make_plain(count=0), 'no sections')
        self.refuse(make_plain(count=96), 'section table')

    def test_takes_as_many_sections_as_the_header_can_state(self):
        sections = [Section(b'.text', 0x3000 + 0x20 * i, b'\x90' * 0x20, CODE) for i in range(255)]
        self.assertEqual(self.convert(make_te(sections)).count, 255)

    def test_refuses_section_data_beyond_the_file(self):
        self.refuse(make_plain()[:-1], 'beyond the end of the file')
        image = make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE)])
        damaged = bytearray(image)
        struct.pack_into('<I', damaged, TE_HEADER.size + 20, 0xFFFFFFF0)
        self.refuse(damaged, 'beyond the end of the file')

    def test_refuses_section_data_inside_the_headers(self):
        damaged = bytearray(make_plain())
        struct.pack_into('<I', damaged, TE_HEADER.size + 20, STRIPPED + SECTION.size - 1)
        self.refuse(damaged, 'inside the headers')

    def test_refuses_an_image_size_over_32_bits(self):
        self.refuse(make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE),
                             Section(b'.data', 0xFFFFFFE0, b'', BSS, memory=0x20)]), 'fit in 32 bits')
        self.refuse(make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE),
                             Section(b'.data', 0xFFFFF000, b'', BSS, memory=0xFFFFFFFF)]), 'fit in 32 bits')

    def test_refuses_an_unknown_machine(self):
        self.refuse(make_plain(machine=0x1234), 'machine type 1234h')

    def test_takes_every_machine_with_a_known_header_format(self):
        for machine in (I386, ARM, THUMB, ARMNT, RISCV32, LOONGARCH32):
            pe = self.convert(make_plain(machine=machine))
            self.assertEqual((pe.machine, pe.magic, pe.optional_size), (machine, 0x10B, 0xE0))
        for machine in (AMD64, IA64, AARCH64, RISCV64, LOONGARCH64, EBC):
            pe = self.convert(make_plain(machine=machine))
            self.assertEqual((pe.machine, pe.magic, pe.optional_size), (machine, 0x20B, 0xF0))

    def test_takes_code_with_a_file_offset_other_than_its_address(self):
        pe = self.convert(make_te([Section(b'.text', 0x1000, b'\x90' * 0x40, CODE, offset=0x240)], code=0x1000))
        self.assertEqual(pe.code_base, 0x1000)

    def test_writes_over_its_input(self):
        image = make_plain()
        with open(self.source, 'wb') as file:
            file.write(image)
        self.assertEqual(self.run_tool(self.source, self.source), 0)
        with open(self.source, 'rb') as file:
            self.assertEqual(Pe(file.read()).machine, I386)

    def test_files_that_can_not_be_opened(self):
        missing = os.path.join(self.folder.name, 'missing', 'file')
        self.assertEqual(self.run_tool(missing, self.target), 4)
        with open(self.source, 'wb') as file:
            file.write(make_plain())
        self.assertEqual(self.run_tool(self.source, missing), 6)


class HeaderTests(Te2PeTest):
    def make_typical(self, **options):
        return make_te([
            Section(b'.text', 0x280, b'\x90' * 0x60, CODE),
            Section(b'.rdata', 0x2E0, b'\x01' * 0x20, CONST),
            Section(b'.data', 0x300, b'\x02' * 0x40, DATA, memory=0x1234),
            Section(b'.reloc', 0x1540, make_block(0, []) + bytes(0x18), RELOC, offset=0x340),
        ], relocations=(0x1540, 8), debug=(0x2E0, 0x1C), code=0x280, **options)

    def test_copies_what_the_te_header_has(self):
        pe = self.convert(self.make_typical(entry=0x290))
        self.assertEqual((pe.machine, pe.count, pe.subsystem, pe.entry, pe.code_base), (I386, 4, 11, 0x290, 0x280))
        self.assertEqual(pe.directory_count, 16)
        self.assertEqual(pe.directories[5], (0x1540, 8))
        self.assertEqual(pe.directories[6], (0x2E0, 0x1C))
        self.assertEqual([d for i, d in enumerate(pe.directories) if i not in (5, 6)], [(0, 0)] * 14)
        self.assertEqual(pe.sections_at, STRIPPED)

    def test_sizes_count_sections_by_their_flags(self):
        pe = self.convert(self.make_typical())
        self.assertEqual(pe.code_size, 0x60)
        self.assertEqual(pe.data_size, 0x20 + 0x40 + 0x20)
        self.assertEqual(pe.bss_size, 0)
        self.assertEqual(pe.data_base, 0x2E0)
        pe = self.convert(make_te([Section(b'STARTUP_', 0x240, b'\x90' * 0x20, CODE),
                                   Section(b'_TEXT_PR', 0x260, b'\x90' * 0x40, CODE)]))
        self.assertEqual((pe.code_size, pe.data_size, pe.data_base), (0x60, 0, 0))

    def test_image_size_is_the_end_in_memory(self):
        self.assertEqual(self.convert(self.make_typical()).image_size, 0x1560)
        pe = self.convert(make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE),
                                   Section(b'.data', 0x280, b'\x01' * 0x40, DATA, memory=0x1234)]))
        self.assertEqual(pe.image_size, 0x14C0)

    def test_bytes_behind_the_last_section_do_not_count(self):
        pe = self.convert(make_plain(tail=b'\xFF' * 0x100))
        self.assertEqual(pe.image_size, 0x280)

    def test_headers_end_at_the_first_section_data(self):
        self.assertEqual(self.convert(self.make_typical()).headers_size, 0x280)
        # The first section of the table doesn't have to be the first one in the file, or to have data at all
        pe = self.convert(make_te([Section(b'.bss', 0x300, b'', BSS, memory=0x40),
                                   Section(b'.data', 0x280, b'\x01' * 0x40, DATA),
                                   Section(b'.text', 0x240, b'\x90' * 0x40, CODE)]))
        self.assertEqual(pe.headers_size, 0x240)
        pe = self.convert(make_te([Section(b'.bss', 0x300, b'', BSS, memory=0x40)]))
        self.assertEqual(pe.headers_size, 0x200)

    def test_alignment_is_what_all_sections_share(self):
        def alignments(*addresses):
            pe = self.convert(make_te([Section(b'.text', address, b'\x90' * 0x10, CODE) for address in addresses]))
            return pe.section_alignment, pe.file_alignment
        self.assertEqual(alignments(0x240, 0x280), (0x40, 0x40))
        self.assertEqual(alignments(0x240, 0x260), (0x20, 0x20))
        self.assertEqual(alignments(0x400), (0x400, 0x400))
        self.assertEqual(alignments(0x2000, 0x4000), (0x1000, 0x1000))
        pe = self.convert(make_te([Section(b'.text', 0x1000, b'\x90' * 0x10, CODE, offset=0x240),
                                   Section(b'.data', 0x2000, b'\x90' * 0x10, DATA, offset=0x260)]))
        self.assertEqual((pe.section_alignment, pe.file_alignment), (0x1000, 0x20))

    def test_flags_follow_the_width_and_the_relocations(self):
        self.assertEqual(self.convert(self.make_typical()).flags, 0x2102)
        self.assertEqual(self.convert(self.make_typical(machine=AMD64)).flags, 0x2022)
        self.assertEqual(self.convert(make_plain()).flags, 0x2103)
        self.assertEqual(self.convert(make_plain(machine=AMD64)).flags, 0x2023)
        # An image that needs none keeps the address of its empty directory
        self.assertEqual(self.convert(make_plain(relocations=(0x240, 0))).flags, 0x2102)


class BaseTests(Te2PeTest):
    START = 0xFFE40000

    def test_header_that_states_the_pe_base(self):
        image = make_linked(self.START, [0x240, 0x250, 0x2FF], base=self.START)
        self.assertEqual(self.convert(image).base, self.START)
        self.assertIn('states the base of the PE image', self.stdout)
        self.assertEqual(self.stderr, '')

    def test_header_that_states_the_place_of_the_te_image(self):
        image = make_linked(self.START, [0x240, 0x250, 0x2FF], base=self.START + CUT)
        self.assertEqual(self.convert(image).base, self.START)
        self.assertIn('states the address of the TE image', self.stdout)
        self.assertEqual(self.stderr, '')

    def test_images_for_64_bit_processors(self):
        for start in (0xFFE40000, 0x7F_FFE40000):
            for machine in (AMD64, AARCH64):
                for stated in (start, start + CUT):
                    image = make_linked(start, [0x240, 0x2FF], machine=machine, base=stated)
                    self.assertEqual(self.convert(image).base, start)
                    self.assertEqual(self.stderr, '')

    def test_sections_that_move_when_loaded(self):
        for stated in (self.START, self.START + CUT):
            image = make_linked(self.START, [0x240, 0x2FF], base=stated, offset=0x20)
            self.assertEqual(self.convert(image).base, self.START)
            self.assertEqual(self.stderr, '')

    def test_addresses_that_fit_both_ways_decide_nothing(self):
        sections = [Section(b'.text', 0x240, bytes(0x800), CODE)]
        middle = self.START + 0x800
        data = bytearray(sections[0].data)
        struct.pack_into('<I', data, 0, middle)
        block = make_block(0, [(HIGHLOW, 0x240)])
        image = make_te([Section(b'.text', 0x240, data, CODE), Section(b'.reloc', 0xA40, block, RELOC)],
                        base=self.START, relocations=(0xA40, len(block)))
        self.assertEqual(self.convert(image).base, self.START)
        self.assertIn('warning', self.stderr)
        self.assertIn('--fixup', self.stderr)
        self.assertEqual(self.convert(image, '-f').base, self.START - CUT)
        self.assertEqual(self.stderr, '')

    def test_pointers_to_the_end_of_the_image(self):
        # The end of an array can be the end of the last section, so such an address says nothing against a base
        data = b''.join(struct.pack('<I', self.START + target) for target in (0x700, 0x800, 0xA80)) + bytes(0x7B4)
        block = make_block(0, [(HIGHLOW, 0x2C0 + 4 * i) for i in range(3)])
        image = make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE),
                         Section(b'.reloc', 0x280, block + bytes(0x40 - len(block)), RELOC),
                         Section(b'.data', 0x2C0, data, DATA)],
                        base=self.START + CUT, relocations=(0x280, len(block)))
        self.assertEqual(self.convert(image).base, self.START + CUT)
        self.assertIn('with and without a fixup', self.stderr)

    def test_addresses_that_fit_neither_way(self):
        for base in (0, 0x10000000):
            image = make_linked(self.START, [0x240, 0x250, 0x2FF], base=base)
            self.assertEqual(self.convert(image).base, base)
            self.assertIn('no address in the image leads into it', self.stderr)
            self.assertNotIn('--fixup', self.stderr)

    def test_image_linked_for_address_0(self):
        self.assertEqual(self.convert(make_linked(0, [0x240, 0x250, 0x2FF], base=0)).base, 0)
        self.assertEqual(self.stderr, '')

    def test_relocations_that_are_not_whole_addresses(self):
        for kind in (5, 7):
            block = make_block(0, [(kind, 0x240)])
            image = make_te([Section(b'.text', 0x240, b'\x90' * 0x40, CODE), Section(b'.reloc', 0x280, block, RELOC)],
                            machine=ARMNT, base=self.START, relocations=(0x280, len(block)))
            self.assertEqual(self.convert(image).base, self.START)
            self.assertIn('no addresses that can be checked', self.stderr)

    def test_image_without_relocations_keeps_its_base(self):
        self.assertEqual(self.convert(make_plain(base=self.START)).base, self.START)
        self.assertIn('warning', self.stderr)

    def test_image_that_is_not_linked_for_an_address(self):
        self.assertEqual(self.convert(make_plain(base=0)).base, 0)
        self.assertEqual(self.stderr, '')

    def test_damaged_relocations_decide_nothing(self):
        targets = [0x240, 0x250, 0x2FF]
        sound = make_linked(self.START, targets, base=self.START + CUT)
        block = 0x2C0 - CUT
        for offset, value in ((block + 4, 0xFFFFFFFF), (block + 4, 4), (block + 4, 9), (block, 0x7FFFF000)):
            image = bytearray(sound)
            struct.pack_into('<I', image, offset, value)
            self.assertEqual(self.convert(image).base, self.START + CUT)
            self.assertIn('damaged', self.stderr)
        for directory in ((0x2C0, 0xFFFFFFFF), (0xFFFFFFF0, 0x20), (0x10, 0x20), (0, 0x20)):
            image = make_linked(self.START, targets, base=self.START + CUT, relocations=directory)
            self.assertEqual(self.convert(image).base, self.START + CUT)
            self.assertIn('damaged', self.stderr)

        for option in ('-f', '-n'):
            self.convert(image, option)
            self.assertIn('damaged', self.stderr)

    def test_zeros_behind_the_relocations(self):
        for size in (0x12, 0x14, 0x16, 0x18, 0x40):
            image = make_linked(self.START, [0x240, 0x250, 0x2FF], base=self.START + CUT, relocations=(0x2C0, size))
            self.assertEqual(self.convert(image).base, self.START)
            self.assertEqual(self.stderr, '')

    def test_options_choose_the_base(self):
        place = make_linked(self.START, [0x240, 0x2FF], base=self.START + CUT)
        base = make_linked(self.START, [0x240, 0x2FF], base=self.START)
        for option in ('-f', '--fixup', '-fixup'):
            self.assertEqual(self.convert(place, option).base, self.START)
            self.assertEqual(self.stderr, '')
            self.assertEqual(self.convert(base, option).base, self.START - CUT)
            self.assertIn('warning', self.stderr)
        for option in ('-n', '--no-fixup'):
            self.assertEqual(self.convert(base, option).base, self.START)
            self.assertEqual(self.stderr, '')
            self.assertEqual(self.convert(place, option).base, self.START + CUT)
            self.assertIn('warning', self.stderr)

    def test_usage(self):
        for arguments in ([], ['-f'], ['a'], ['-x', 'a', 'b'], ['-f', 'a'], ['a', 'b', 'c'], ['-f', '-n', 'a', 'b']):
            self.assertEqual(self.run_tool(*arguments), 2)
            self.assertIn('--no-fixup', self.stdout)


if __name__ == '__main__':
    PROGRAM = os.path.abspath(sys.argv.pop(1))
    unittest.main()
