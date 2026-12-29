/*
Copyright 2025 Nikolaj Schlej

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#include <inttypes.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#pragma pack(push, 1)

// Basic types
#define UINT8  uint8_t
#define UINT16 uint16_t
#define UINT32 uint32_t
#define UINT64 uint64_t

// Machine types of UEFI images
#define IMAGE_FILE_MACHINE_I386        0x014c
#define IMAGE_FILE_MACHINE_ARM         0x01c0
#define IMAGE_FILE_MACHINE_THUMB       0x01c2
#define IMAGE_FILE_MACHINE_ARMV7       0x01c4
#define IMAGE_FILE_MACHINE_IA64        0x0200
#define IMAGE_FILE_MACHINE_EBC         0x0EBC
#define IMAGE_FILE_MACHINE_RISCV32     0x5032
#define IMAGE_FILE_MACHINE_RISCV64     0x5064
#define IMAGE_FILE_MACHINE_LOONGARCH32 0x6232
#define IMAGE_FILE_MACHINE_LOONGARCH64 0x6264
#define IMAGE_FILE_MACHINE_AMD64       0x8664
#define IMAGE_FILE_MACHINE_ARM64       0xAA64

#define EFI_IMAGE_DOS_SIGNATURE     0x5A4D     // MZ
#define EFI_IMAGE_PE_SIGNATURE      0x00004550 // PE
#define EFI_IMAGE_TE_SIGNATURE      0x5A56     // VZ

#define EFI_IMAGE_PE_OPTIONAL_HDR32_MAGIC 0x10b
#define EFI_IMAGE_PE_OPTIONAL_HDR64_MAGIC 0x20b

// DOS header
typedef struct _EFI_IMAGE_DOS_HEADER {
    UINT16  e_magic;    // Magic number
    UINT16  e_cblp;     // Bytes on last page of file
    UINT16  e_cp;       // Pages in file
    UINT16  e_crlc;     // Relocations
    UINT16  e_cparhdr;  // Size of header in paragraphs
    UINT16  e_minalloc; // Minimum extra paragraphs needed
    UINT16  e_maxalloc; // Maximum extra paragraphs needed
    UINT16  e_ss;       // Initial (relative) SS value
    UINT16  e_sp;       // Initial SP value
    UINT16  e_csum;     // Checksum
    UINT16  e_ip;       // Initial IP value
    UINT16  e_cs;       // Initial (relative) CS value
    UINT16  e_lfarlc;   // File address of relocation table
    UINT16  e_ovno;     // Overlay number
    UINT16  e_res[4];   // Reserved words
    UINT16  e_oemid;    // OEM identifier (for e_oeminfo)
    UINT16  e_oeminfo;  // OEM information; e_oemid specific
    UINT16  e_res2[10]; // Reserved words
    UINT32  e_lfanew;   // File address of new header
} EFI_IMAGE_DOS_HEADER;

// COFF file header (object and image)
typedef struct _EFI_IMAGE_FILE_HEADER {
    UINT16  Machine;
    UINT16  NumberOfSections;
    UINT32  TimeDateStamp;
    UINT32  PointerToSymbolTable;
    UINT32  NumberOfSymbols;
    UINT16  SizeOfOptionalHeader;
    UINT16  Characteristics;
} EFI_IMAGE_FILE_HEADER;

// Characteristics
#define EFI_IMAGE_FILE_RELOCS_STRIPPED      0x0001  // Relocation info stripped from file
#define EFI_IMAGE_FILE_EXECUTABLE_IMAGE     0x0002  // File is executable  (i.e. no unresolved external references)
#define EFI_IMAGE_FILE_LINE_NUMS_STRIPPED   0x0004  // Line numbers stripped from file
#define EFI_IMAGE_FILE_LOCAL_SYMS_STRIPPED  0x0008  // Local symbols stripped from file
#define EFI_IMAGE_FILE_LARGE_ADDRESS_AWARE  0x0020  // Can handle addresses over 2 GB
#define EFI_IMAGE_FILE_BYTES_REVERSED_LO    0x0080  // Bytes of machine word are reversed
#define EFI_IMAGE_FILE_32BIT_MACHINE        0x0100  // 32 bit word machine
#define EFI_IMAGE_FILE_DEBUG_STRIPPED       0x0200  // Debugging info stripped from file in .DBG file
#define EFI_IMAGE_FILE_SYSTEM               0x1000  // System File
#define EFI_IMAGE_FILE_DLL                  0x2000  // File is a DLL
#define EFI_IMAGE_FILE_BYTES_REVERSED_HI    0x8000  // Bytes of machine word are reversed

// Header Data Directories.
typedef struct _EFI_IMAGE_DATA_DIRECTORY {
    UINT32  VirtualAddress;
    UINT32  Size;
} EFI_IMAGE_DATA_DIRECTORY;

// Directory Entries
#define EFI_IMAGE_DIRECTORY_ENTRY_EXPORT      0
#define EFI_IMAGE_DIRECTORY_ENTRY_IMPORT      1
#define EFI_IMAGE_DIRECTORY_ENTRY_RESOURCE    2
#define EFI_IMAGE_DIRECTORY_ENTRY_EXCEPTION   3
#define EFI_IMAGE_DIRECTORY_ENTRY_SECURITY    4
#define EFI_IMAGE_DIRECTORY_ENTRY_BASERELOC   5
#define EFI_IMAGE_DIRECTORY_ENTRY_DEBUG       6
#define EFI_IMAGE_DIRECTORY_ENTRY_COPYRIGHT   7
#define EFI_IMAGE_DIRECTORY_ENTRY_GLOBALPTR   8
#define EFI_IMAGE_DIRECTORY_ENTRY_TLS         9
#define EFI_IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG 10

#define EFI_IMAGE_NUMBER_OF_DIRECTORY_ENTRIES 16

// PE32 Optional Header
#define EFI_IMAGE_PE_OPTIONAL_HDR32_MAGIC 0x10b

// Optional Header Standard Fields for PE32
typedef struct _EFI_IMAGE_OPTIONAL_HEADER32{
    // Standard fields
    UINT16                    Magic;
    UINT8                     MajorLinkerVersion;
    UINT8                     MinorLinkerVersion;
    UINT32                    SizeOfCode;
    UINT32                    SizeOfInitializedData;
    UINT32                    SizeOfUninitializedData;
    UINT32                    AddressOfEntryPoint;
    UINT32                    BaseOfCode;
    UINT32                    BaseOfData;  // PE32 contains this additional field, which is absent in PE32+

    // Optional Header Windows-Specific Fields
    UINT32                    ImageBase;
    UINT32                    SectionAlignment;
    UINT32                    FileAlignment;
    UINT16                    MajorOperatingSystemVersion;
    UINT16                    MinorOperatingSystemVersion;
    UINT16                    MajorImageVersion;
    UINT16                    MinorImageVersion;
    UINT16                    MajorSubsystemVersion;
    UINT16                    MinorSubsystemVersion;
    UINT32                    Win32VersionValue;
    UINT32                    SizeOfImage;
    UINT32                    SizeOfHeaders;
    UINT32                    CheckSum;
    UINT16                    Subsystem;
    UINT16                    DllCharacteristics;
    UINT32                    SizeOfStackReserve;
    UINT32                    SizeOfStackCommit;
    UINT32                    SizeOfHeapReserve;
    UINT32                    SizeOfHeapCommit;
    UINT32                    LoaderFlags;
    UINT32                    NumberOfRvaAndSizes;
    EFI_IMAGE_DATA_DIRECTORY  DataDirectory[EFI_IMAGE_NUMBER_OF_DIRECTORY_ENTRIES];
} EFI_IMAGE_OPTIONAL_HEADER32;

// Optional Header Standard Fields for PE32+
typedef struct _EFI_IMAGE_OPTIONAL_HEADER64 {
    //
    // Standard fields.
    //
    UINT16                    Magic;
    UINT8                     MajorLinkerVersion;
    UINT8                     MinorLinkerVersion;
    UINT32                    SizeOfCode;
    UINT32                    SizeOfInitializedData;
    UINT32                    SizeOfUninitializedData;
    UINT32                    AddressOfEntryPoint;
    UINT32                    BaseOfCode;
    
    //
    // Optional Header Windows-Specific Fields.
    //
    UINT64                    ImageBase;
    UINT32                    SectionAlignment;
    UINT32                    FileAlignment;
    UINT16                    MajorOperatingSystemVersion;
    UINT16                    MinorOperatingSystemVersion;
    UINT16                    MajorImageVersion;
    UINT16                    MinorImageVersion;
    UINT16                    MajorSubsystemVersion;
    UINT16                    MinorSubsystemVersion;
    UINT32                    Win32VersionValue;
    UINT32                    SizeOfImage;
    UINT32                    SizeOfHeaders;
    UINT32                    CheckSum;
    UINT16                    Subsystem;
    UINT16                    DllCharacteristics;
    UINT64                    SizeOfStackReserve;
    UINT64                    SizeOfStackCommit;
    UINT64                    SizeOfHeapReserve;
    UINT64                    SizeOfHeapCommit;
    UINT32                    LoaderFlags;
    UINT32                    NumberOfRvaAndSizes;
    EFI_IMAGE_DATA_DIRECTORY  DataDirectory[EFI_IMAGE_NUMBER_OF_DIRECTORY_ENTRIES];
} EFI_IMAGE_OPTIONAL_HEADER64;

// PE32 image header
typedef struct _EFI_IMAGE_PE_HEADER {
    UINT32 Signature;
    EFI_IMAGE_FILE_HEADER FileHeader;
    EFI_IMAGE_OPTIONAL_HEADER32 OptionalHeader;
} EFI_IMAGE_PE_HEADER;

// PE32 image header
typedef struct _EFI_IMAGE_PEPLUS_HEADER {
    UINT32 Signature;
    EFI_IMAGE_FILE_HEADER FileHeader;
    EFI_IMAGE_OPTIONAL_HEADER64 OptionalHeader;
} EFI_IMAGE_PEPLUS_HEADER;

// Section Table. This table immediately follows the optional header.
typedef struct _EFI_IMAGE_SECTION_HEADER {
    UINT8 Name[8];
    union {
        UINT32  PhysicalAddress;
        UINT32  VirtualSize;
    } Misc;
    UINT32  VirtualAddress;
    UINT32  SizeOfRawData;
    UINT32  PointerToRawData;
    UINT32  PointerToRelocations;
    UINT32  PointerToLinenumbers;
    UINT16  NumberOfRelocations;
    UINT16  NumberOfLinenumbers;
    UINT32  Characteristics;
} EFI_IMAGE_SECTION_HEADER;

// Section characteristics
#define EFI_IMAGE_SCN_CNT_CODE             0x00000020
#define EFI_IMAGE_SCN_CNT_INITIALIZED_DATA 0x00000040

// Header format for TE images, defined in the PI Specification 1.0.
typedef struct {
    UINT16                    Signature;            // The signature for TE format = "VZ"
    UINT16                    Machine;              // From original file header
    UINT8                     NumberOfSections;     // From original file header
    UINT8                     Subsystem;            // From original optional header
    UINT16                    StrippedSize;         // Number of bytes we removed from header
    UINT32                    AddressOfEntryPoint;  // Offset to entry point -- from original optional header
    UINT32                    BaseOfCode;           // From original image -- required for ITP debug
    UINT64                    ImageBase;            // From original file header (ORLY?)
    EFI_IMAGE_DATA_DIRECTORY  DataDirectory[2];     // Only base relocation and debug directories
} EFI_IMAGE_TE_HEADER;

// Data directory indexes in TE image header
#define EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC  0
#define EFI_IMAGE_TE_DIRECTORY_ENTRY_DEBUG      1

// Types of base relocations. The others are for parts of an address, or for instructions that hold one
#define EFI_IMAGE_REL_BASED_ABSOLUTE 0
#define EFI_IMAGE_REL_BASED_HIGHLOW  3
#define EFI_IMAGE_REL_BASED_HIGHADJ  4
#define EFI_IMAGE_REL_BASED_DIR64    10

// Block of base relocations for one page of memory, with an array of UINT16 entries behind it
typedef struct _EFI_IMAGE_BASE_RELOCATION {
    UINT32 VirtualAddress;
    UINT32 SizeOfBlock;
} EFI_IMAGE_BASE_RELOCATION;

// Type of a firmware file section that holds a TE image
#define EFI_SECTION_TE 0x12

// CI takes the version for the names of the packages from here
#define PROGRAM_VERSION "0.2.0"

// Return values
#define ERR_SUCCESS 0
#define ERR_OUT_OF_MEMORY 1
#define ERR_INVALID_PARAMETER 2
#define ERR_INVALID_IMAGE 3
#define ERR_FILE_OPEN 4
#define ERR_FILE_READ 5
#define ERR_FILE_CREATE 6
#define ERR_FILE_WRITE 7

#pragma pack(pop)

// The largest section alignment to state, one page of memory
#define MAX_ALIGNMENT 0x1000

// A TE image and what is known about it. All offsets in its headers are the ones of the PE image it was made from,
// and that image is Cut bytes longer
typedef struct _IMAGE {
    const UINT8*        Data;
    size_t              Size;
    EFI_IMAGE_TE_HEADER Header;
    UINT32              Cut;
    UINT32              MemoryStart; // Address of the first section
    UINT32              MemoryEnd;   // End of the last section
    UINT32              DataStart;   // Offset of the first section data, or 0 if there is none
    int                 Is64Bit;
} IMAGE;

// What the user wants to be done with the image base
typedef enum _FIXUP {
    FixupAuto,
    FixupSkip,
    FixupApply
} FIXUP;

// What the image base in a TE header turned out to be
typedef enum _BASE_KIND {
    BaseOfPe,       // The one of the PE image
    BaseOfTe,       // The address of the first byte of the TE image, Cut bytes further up
    BaseZero,       // The image isn't linked for an address yet
    BaseUndecided,  // The addresses in the image fit both ways
    BaseElsewhere,  // The addresses in the image fit neither way
    BaseUnchecked,  // There are no addresses to tell by
    BaseUnreadable  // The relocations are damaged
} BASE_KIND;

// How many addresses there are in an image, and how many of them lead out of it for each kind of base
typedef struct _ADDRESS_COUNTS {
    UINT32 All;
    UINT32 OutsideForPe;
    UINT32 OutsideForTe;
} ADDRESS_COUNTS;

// Images hold little-endian integers. These turn one that was copied from an image into one of this machine, and back
static UINT16 le16(UINT16 value)
{
    UINT8 bytes[sizeof(value)];
    memcpy(bytes, &value, sizeof(value));
    return (UINT16)(bytes[0] | bytes[1] << 8);
}

static UINT32 le32(UINT32 value)
{
    UINT8 bytes[sizeof(value)];
    memcpy(bytes, &value, sizeof(value));
    return bytes[0] | (UINT32)bytes[1] << 8 | (UINT32)bytes[2] << 16 | (UINT32)bytes[3] << 24;
}

static UINT64 le64(UINT64 value)
{
    UINT32 halves[2];
    memcpy(halves, &value, sizeof(value));
    return le32(halves[0]) | (UINT64)le32(halves[1]) << 32;
}

static EFI_IMAGE_DATA_DIRECTORY le_directory(EFI_IMAGE_DATA_DIRECTORY directory)
{
    directory.VirtualAddress = le32(directory.VirtualAddress);
    directory.Size = le32(directory.Size);
    return directory;
}

static UINT32 smaller(UINT32 a, UINT32 b)
{
    return a < b ? a : b;
}

static UINT32 larger(UINT32 a, UINT32 b)
{
    return a > b ? a : b;
}

static UINT64 round_up(UINT64 value, UINT32 alignment)
{
    return (value + alignment - 1) / alignment * alignment;
}

static EFI_IMAGE_TE_HEADER read_header(const UINT8* data)
{
    EFI_IMAGE_TE_HEADER header;
    memcpy(&header, data, sizeof(header));
    header.Signature = le16(header.Signature);
    header.Machine = le16(header.Machine);
    header.StrippedSize = le16(header.StrippedSize);
    header.AddressOfEntryPoint = le32(header.AddressOfEntryPoint);
    header.BaseOfCode = le32(header.BaseOfCode);
    header.ImageBase = le64(header.ImageBase);
    header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC] =
        le_directory(header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC]);
    header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_DEBUG] =
        le_directory(header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_DEBUG]);
    return header;
}

// Only the fields that are needed here get the byte order of this machine
static EFI_IMAGE_SECTION_HEADER read_section(const IMAGE* image, UINT32 index)
{
    EFI_IMAGE_SECTION_HEADER section;
    memcpy(&section, image->Data + sizeof(EFI_IMAGE_TE_HEADER) + index * sizeof(section), sizeof(section));
    section.Misc.VirtualSize = le32(section.Misc.VirtualSize);
    section.VirtualAddress = le32(section.VirtualAddress);
    section.SizeOfRawData = le32(section.SizeOfRawData);
    section.PointerToRawData = le32(section.PointerToRawData);
    section.Characteristics = le32(section.Characteristics);
    return section;
}

// Finds out whether a machine has PE32+ images. Returns 0 for an unknown one
static int find_width(UINT16 machine, int* is64Bit)
{
    switch (machine) {
        case IMAGE_FILE_MACHINE_I386:
        case IMAGE_FILE_MACHINE_ARM:
        case IMAGE_FILE_MACHINE_THUMB:
        case IMAGE_FILE_MACHINE_ARMV7:
        case IMAGE_FILE_MACHINE_RISCV32:
        case IMAGE_FILE_MACHINE_LOONGARCH32:
            *is64Bit = 0;
            return 1;
        case IMAGE_FILE_MACHINE_IA64:
        case IMAGE_FILE_MACHINE_EBC:
        case IMAGE_FILE_MACHINE_RISCV64:
        case IMAGE_FILE_MACHINE_LOONGARCH64:
        case IMAGE_FILE_MACHINE_AMD64:
        case IMAGE_FILE_MACHINE_ARM64:
            *is64Bit = 1;
            return 1;
    }
    return 0;
}

// Tells a whole firmware file section, which has a header of 4 or 8 bytes, from the TE image in it
static int is_te_section(const UINT8* data, size_t size)
{
    const size_t offset = data[0] == 0xFF && data[1] == 0xFF && data[2] == 0xFF ? 8 : 4;
    return size > offset + 1 && data[3] == EFI_SECTION_TE && data[offset] == 'V' && data[offset + 1] == 'Z';
}

// Checks the header and the section table, so that nothing has to look out for the end of the file after this. The
// relocations are checked when they are read
static UINT8 read_image(const UINT8* data, size_t size, IMAGE* image)
{
    const EFI_IMAGE_TE_HEADER* header = &image->Header;
    UINT32 headersEnd;
    UINT32 i;

    memset(image, 0, sizeof(*image));
    image->Data = data;
    image->Size = size;
    if (size < sizeof(*header)) {
        fprintf(stderr, "error: the file is too small for a TE image\n");
        return ERR_INVALID_PARAMETER;
    }
    image->Header = read_header(data);

    if (header->Signature != EFI_IMAGE_TE_SIGNATURE) {
        if (is_te_section(data, size))
            fprintf(stderr, "error: this is a whole firmware file section, "
                            "extract the TE image without its section header\n");
        else
            fprintf(stderr, "error: this is not a TE image, it doesn't start with \"VZ\"\n");
        return ERR_INVALID_IMAGE;
    }
    if (!find_width(header->Machine, &image->Is64Bit)) {
        fprintf(stderr, "error: machine type %04Xh is unknown\n", header->Machine);
        return ERR_INVALID_IMAGE;
    }

    // The new headers have to fit in where the old ones were
    if (header->StrippedSize < sizeof(EFI_IMAGE_DOS_HEADER)
            + (image->Is64Bit ? sizeof(EFI_IMAGE_PEPLUS_HEADER) : sizeof(EFI_IMAGE_PE_HEADER))) {
        fprintf(stderr, "error: the stripped size of %Xh leaves no room for PE headers with 16 data directories\n",
                header->StrippedSize);
        return ERR_INVALID_IMAGE;
    }
    image->Cut = header->StrippedSize - (UINT32)sizeof(*header);

    if (header->NumberOfSections == 0) {
        fprintf(stderr, "error: the image has no sections\n");
        return ERR_INVALID_IMAGE;
    }
    if (header->NumberOfSections * sizeof(EFI_IMAGE_SECTION_HEADER) > size - sizeof(*header)) {
        fprintf(stderr, "error: the section table for %u sections ends beyond the end of the file\n",
                header->NumberOfSections);
        return ERR_INVALID_IMAGE;
    }

    headersEnd = header->StrippedSize + header->NumberOfSections * (UINT32)sizeof(EFI_IMAGE_SECTION_HEADER);
    image->MemoryStart = 0xFFFFFFFF;
    for (i = 0; i < header->NumberOfSections; i++) {
        const EFI_IMAGE_SECTION_HEADER section = read_section(image, i);
        const UINT64 memoryEnd =
            (UINT64)section.VirtualAddress + larger(section.Misc.VirtualSize, section.SizeOfRawData);
        // The size of the image, rounded up, is a field of 32 bits
        if (round_up(memoryEnd, MAX_ALIGNMENT) > 0xFFFFFFFF) {
            fprintf(stderr, "error: section %u ends too far up, the size of the image has to fit in 32 bits\n", i + 1);
            return ERR_INVALID_IMAGE;
        }
        image->MemoryStart = smaller(image->MemoryStart, section.VirtualAddress);
        image->MemoryEnd = larger(image->MemoryEnd, (UINT32)memoryEnd);
        if (section.SizeOfRawData == 0)
            continue;
        if (section.PointerToRawData < headersEnd) {
            fprintf(stderr, "error: the data of section %u starts inside the headers\n", i + 1);
            return ERR_INVALID_IMAGE;
        }
        if ((UINT64)section.PointerToRawData + section.SizeOfRawData > (UINT64)size + image->Cut) {
            fprintf(stderr, "error: the data of section %u ends beyond the end of the file\n", i + 1);
            return ERR_INVALID_IMAGE;
        }
        if (image->DataStart == 0 || section.PointerToRawData < image->DataStart)
            image->DataStart = section.PointerToRawData;
    }
    return ERR_SUCCESS;
}

// The fields of a PE header that a TE header doesn't have
typedef struct _PE_FIELDS {
    UINT16 Characteristics;
    UINT32 SizeOfCode;
    UINT32 SizeOfInitializedData;
    UINT32 BaseOfData;
    UINT32 SectionAlignment;
    UINT32 FileAlignment;
    UINT32 SizeOfImage;
    UINT32 SizeOfHeaders;
} PE_FIELDS;

// The largest power of two that all values, combined by OR, are multiples of
static UINT32 shared_alignment(UINT32 values)
{
    return values & (~values + 1);
}

static PE_FIELDS compute_fields(const IMAGE* image)
{
    const EFI_IMAGE_TE_HEADER* header = &image->Header;
    const EFI_IMAGE_DATA_DIRECTORY relocations = header->DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC];
    PE_FIELDS fields;
    UINT32 addresses = MAX_ALIGNMENT;
    UINT32 offsets = 0;
    UINT32 i;

    memset(&fields, 0, sizeof(fields));
    for (i = 0; i < header->NumberOfSections; i++) {
        const EFI_IMAGE_SECTION_HEADER section = read_section(image, i);
        if (section.Characteristics & EFI_IMAGE_SCN_CNT_CODE)
            fields.SizeOfCode += section.SizeOfRawData;
        else if (fields.BaseOfData == 0)
            fields.BaseOfData = section.VirtualAddress;
        if (section.Characteristics & EFI_IMAGE_SCN_CNT_INITIALIZED_DATA)
            fields.SizeOfInitializedData += section.SizeOfRawData;
        addresses |= section.VirtualAddress;
        if (section.SizeOfRawData != 0)
            offsets |= section.PointerToRawData;
    }

    // The real alignment is lost, but it divides the address of every section
    fields.SectionAlignment = shared_alignment(addresses);
    fields.FileAlignment = shared_alignment(offsets | fields.SectionAlignment);
    fields.SizeOfImage = (UINT32)round_up(image->MemoryEnd, fields.SectionAlignment);
    fields.SizeOfHeaders = image->DataStart;
    if (fields.SizeOfHeaders == 0)
        fields.SizeOfHeaders = (UINT32)round_up(
            header->StrippedSize + header->NumberOfSections * sizeof(EFI_IMAGE_SECTION_HEADER), fields.FileAlignment);

    fields.Characteristics = EFI_IMAGE_FILE_EXECUTABLE_IMAGE | EFI_IMAGE_FILE_DLL
        | (image->Is64Bit ? EFI_IMAGE_FILE_LARGE_ADDRESS_AWARE : EFI_IMAGE_FILE_32BIT_MACHINE);
    // An image that needs no relocations still has the address of their directory
    if (relocations.VirtualAddress == 0 && relocations.Size == 0)
        fields.Characteristics |= EFI_IMAGE_FILE_RELOCS_STRIPPED;
    return fields;
}

// Both kinds of PE headers have these fields under the same names
#define FILL_PE_HEADER(pe, image, fields)                                                                             \
    do {                                                                                                              \
        (pe).Signature = le32(EFI_IMAGE_PE_SIGNATURE);                                                                \
        (pe).FileHeader.Machine = le16((image)->Header.Machine);                                                      \
        (pe).FileHeader.NumberOfSections = le16((image)->Header.NumberOfSections);                                    \
        (pe).FileHeader.SizeOfOptionalHeader = le16(sizeof((pe).OptionalHeader));                                     \
        (pe).FileHeader.Characteristics = le16((fields).Characteristics);                                             \
        (pe).OptionalHeader.SizeOfCode = le32((fields).SizeOfCode);                                                   \
        (pe).OptionalHeader.SizeOfInitializedData = le32((fields).SizeOfInitializedData);                             \
        (pe).OptionalHeader.AddressOfEntryPoint = le32((image)->Header.AddressOfEntryPoint);                          \
        (pe).OptionalHeader.BaseOfCode = le32((image)->Header.BaseOfCode);                                            \
        (pe).OptionalHeader.SectionAlignment = le32((fields).SectionAlignment);                                       \
        (pe).OptionalHeader.FileAlignment = le32((fields).FileAlignment);                                             \
        (pe).OptionalHeader.SizeOfImage = le32((fields).SizeOfImage);                                                 \
        (pe).OptionalHeader.SizeOfHeaders = le32((fields).SizeOfHeaders);                                             \
        (pe).OptionalHeader.Subsystem = le16((image)->Header.Subsystem);                                              \
        (pe).OptionalHeader.NumberOfRvaAndSizes = le32(EFI_IMAGE_NUMBER_OF_DIRECTORY_ENTRIES);                        \
        (pe).OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_BASERELOC] =                                      \
            le_directory((image)->Header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC]);                      \
        (pe).OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_DEBUG] =                                          \
            le_directory((image)->Header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_DEBUG]);                          \
    } while (0)

// Writes the headers so that they end where the section table starts
static void write_headers(const IMAGE* image, UINT64 base, UINT8* pe)
{
    const PE_FIELDS fields = compute_fields(image);
    EFI_IMAGE_DOS_HEADER dosHeader;
    UINT32 offset;

    if (image->Is64Bit) {
        EFI_IMAGE_PEPLUS_HEADER header;
        memset(&header, 0, sizeof(header));
        FILL_PE_HEADER(header, image, fields);
        header.OptionalHeader.Magic = le16(EFI_IMAGE_PE_OPTIONAL_HDR64_MAGIC);
        header.OptionalHeader.ImageBase = le64(base);
        offset = image->Header.StrippedSize - (UINT32)sizeof(header);
        memcpy(pe + offset, &header, sizeof(header));
    }
    else {
        EFI_IMAGE_PE_HEADER header;
        memset(&header, 0, sizeof(header));
        FILL_PE_HEADER(header, image, fields);
        header.OptionalHeader.Magic = le16(EFI_IMAGE_PE_OPTIONAL_HDR32_MAGIC);
        header.OptionalHeader.BaseOfData = le32(fields.BaseOfData);
        header.OptionalHeader.ImageBase = le32((UINT32)base);
        offset = image->Header.StrippedSize - (UINT32)sizeof(header);
        memcpy(pe + offset, &header, sizeof(header));
    }
    memset(&dosHeader, 0, sizeof(dosHeader));
    dosHeader.e_magic = le16(EFI_IMAGE_DOS_SIGNATURE);
    dosHeader.e_lfanew = le32(offset);
    memcpy(pe, &dosHeader, sizeof(dosHeader));
}

// Finds where the bytes at an address relative to the PE image base lie in the TE image. Returns 0 if they don't
static int find_offset(const IMAGE* image, UINT64 address, UINT32 size, size_t* offset)
{
    UINT32 i;
    for (i = 0; i < image->Header.NumberOfSections; i++) {
        const EFI_IMAGE_SECTION_HEADER section = read_section(image, i);
        if (address >= section.VirtualAddress
            && address + size <= (UINT64)section.VirtualAddress + section.SizeOfRawData) {
            *offset = section.PointerToRawData - image->Cut + (size_t)(address - section.VirtualAddress);
            return 1;
        }
    }
    return 0;
}

// Whether an address leads out of the image when the PE image has that base. The end of an array can be the end of the
// image, so an address may lead there
static int leads_outside(const IMAGE* image, UINT64 address, int is64Bit, UINT64 base)
{
    UINT64 target = address - base;
    if (!is64Bit)
        target = (UINT32)target;
    return target < image->MemoryStart || target > image->MemoryEnd;
}

// Returns 0 if the image has no such address
static int count_address(const IMAGE* image, UINT64 place, int is64Bit, ADDRESS_COUNTS* counts)
{
    const UINT64 base = image->Header.ImageBase;
    UINT64 address = 0;
    size_t offset;
    if (!find_offset(image, place, is64Bit ? 8 : 4, &offset))
        return 0;
    if (is64Bit) {
        memcpy(&address, image->Data + offset, sizeof(address));
        address = le64(address);
    }
    else {
        UINT32 address32;
        memcpy(&address32, image->Data + offset, sizeof(address32));
        address = le32(address32);
    }
    counts->All++;
    counts->OutsideForPe += (UINT32)leads_outside(image, address, is64Bit, base);
    counts->OutsideForTe += (UINT32)leads_outside(image, address, is64Bit, base - image->Cut);
    return 1;
}

static int is_zero(const UINT8* data, UINT32 size)
{
    UINT32 i;
    for (i = 0; i < size; i++) {
        if (data[i] != 0)
            return 0;
    }
    return 1;
}

// Goes through all whole addresses that the relocations name. Returns 0 if the relocations are damaged
static int count_addresses(const IMAGE* image, ADDRESS_COUNTS* counts)
{
    const EFI_IMAGE_DATA_DIRECTORY directory = image->Header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC];
    const UINT8* data;
    size_t offset;
    UINT32 position = 0;

    memset(counts, 0, sizeof(*counts));
    if (directory.Size == 0)
        return 1;
    if (!find_offset(image, directory.VirtualAddress, directory.Size, &offset))
        return 0;
    data = image->Data + offset;
    while (position < directory.Size) {
        const UINT32 left = directory.Size - position;
        EFI_IMAGE_BASE_RELOCATION block;
        UINT32 i;
        // Some linkers fill the rest with zeros, which can be less than a block
        if (is_zero(data + position, smaller(left, sizeof(block))))
            break;
        if (left < sizeof(block))
            return 0;
        memcpy(&block, data + position, sizeof(block));
        block.VirtualAddress = le32(block.VirtualAddress);
        block.SizeOfBlock = le32(block.SizeOfBlock);
        if (block.SizeOfBlock < sizeof(block) || block.SizeOfBlock > left || block.SizeOfBlock % sizeof(UINT16) != 0)
            return 0;
        for (i = sizeof(block); i < block.SizeOfBlock; i += sizeof(UINT16)) {
            UINT16 entry;
            UINT32 type;
            memcpy(&entry, data + position + i, sizeof(entry));
            entry = le16(entry);
            type = entry >> 12;
            if (type == EFI_IMAGE_REL_BASED_HIGHADJ)
                i += sizeof(UINT16); // The next entry is a part of this one
            if (type != EFI_IMAGE_REL_BASED_HIGHLOW && type != EFI_IMAGE_REL_BASED_DIR64)
                continue;
            if (!count_address(image, (UINT64)block.VirtualAddress + (entry & 0x0FFF),
                               type == EFI_IMAGE_REL_BASED_DIR64, counts))
                return 0;
        }
        position += block.SizeOfBlock;
    }
    return 1;
}

// A TE header states either the base of the PE image it was made from, or the address of its own first byte. Nothing
// in the header tells which, but the addresses in the image do, as they lead into it with the right base only
static BASE_KIND find_base_kind(const IMAGE* image, ADDRESS_COUNTS* counts)
{
    if (!count_addresses(image, counts))
        return BaseUnreadable;
    if (counts->OutsideForPe < counts->OutsideForTe)
        return BaseOfPe;
    if (counts->OutsideForTe < counts->OutsideForPe)
        return BaseOfTe;
    if (counts->All != 0 && counts->OutsideForPe == counts->All)
        return BaseElsewhere;
    if (image->Header.ImageBase == 0)
        return BaseZero;
    return counts->All == 0 ? BaseUnchecked : BaseUndecided;
}

// Prints why the image base was chosen, or that it couldn't be
static void report_base(BASE_KIND kind, const ADDRESS_COUNTS* counts, FIXUP fixup)
{
    static const char hint[] = "Its image base is left as it is.\n"
                               "         If addresses in the PE image look wrong, try --fixup\n";
    const UINT32 all = counts->All;

    if (kind == BaseUnreadable)
        fprintf(stderr, "warning: the relocations of the image are damaged%s%s",
                fixup == FixupAuto ? ". " : "\n", fixup == FixupAuto ? hint : "");
    if (fixup != FixupAuto) {
        printf("The TE image base %s, as asked\n", fixup == FixupApply ? "is fixed up" : "is left as it is");
        if ((fixup == FixupApply && kind == BaseOfPe) || (fixup == FixupSkip && kind == BaseOfTe))
            fprintf(stderr, "warning: the addresses in the image say otherwise, it should be converted without %s\n",
                    fixup == FixupApply ? "--fixup" : "--no-fixup");
        return;
    }
    switch (kind) {
        case BaseOfPe:
            printf("The TE header states the base of the PE image: %" PRIu32 " of %" PRIu32 " addresses lead into it, "
                   "%" PRIu32 " would after a fixup\n", all - counts->OutsideForPe, all, all - counts->OutsideForTe);
            break;
        case BaseOfTe:
            printf("The TE header states the address of the TE image, fixed up: %" PRIu32 " of %" PRIu32
                   " addresses lead into the image, %" PRIu32 " did before\n",
                   all - counts->OutsideForTe, all, all - counts->OutsideForPe);
            break;
        case BaseZero:
            printf("The image isn't linked for an address, its image base is left at 0\n");
            break;
        case BaseUndecided:
            fprintf(stderr, "warning: the addresses in the image fit equally well with and without a fixup. %s", hint);
            break;
        case BaseElsewhere:
            fprintf(stderr, "warning: no address in the image leads into it, with its image base fixed up or not. "
                            "It is left as it is\n");
            break;
        case BaseUnchecked:
            fprintf(stderr, "warning: the image has no addresses that can be checked against its image base. %s", hint);
            break;
        case BaseUnreadable: // Has its warning already
            break;
    }
}

// Convert function
static UINT8 convert(const UINT8* te, size_t teSize, FIXUP fixup, UINT8** peOut, size_t* peOutSize)
{
    IMAGE image;
    ADDRESS_COUNTS counts;
    BASE_KIND kind;
    UINT64 base;
    UINT8* pe;
    const UINT8 status = read_image(te, teSize, &image);
    if (status != ERR_SUCCESS)
        return status;

    kind = find_base_kind(&image, &counts);
    base = image.Header.ImageBase;
    if (fixup == FixupApply || (fixup == FixupAuto && kind == BaseOfTe))
        base -= image.Cut;

    pe = (UINT8*)calloc(1, teSize + image.Cut);
    if (!pe) {
        fprintf(stderr, "error: can't allocate memory for the PE image\n");
        return ERR_OUT_OF_MEMORY;
    }
    write_headers(&image, base, pe);
    memcpy(pe + image.Header.StrippedSize, te + sizeof(EFI_IMAGE_TE_HEADER), teSize - sizeof(EFI_IMAGE_TE_HEADER));

    *peOut = pe;
    *peOutSize = teSize + image.Cut;
    report_base(kind, &counts, fixup);
    printf("PE image base: %" PRIX64 "h\n", image.Is64Bit ? base : (UINT32)base);
    return ERR_SUCCESS;
}

static UINT8 read_file(const char* path, UINT8** data, size_t* size)
{
    long length = -1;
    FILE* file = fopen(path, "rb");
    if (!file) {
        fprintf(stderr, "error: can't open the input file\n");
        return ERR_FILE_OPEN;
    }
    if (fseek(file, 0, SEEK_END) == 0)
        length = ftell(file);
    if (length < 0 || fseek(file, 0, SEEK_SET) != 0) {
        fprintf(stderr, "error: can't read the input file\n");
        fclose(file);
        return ERR_FILE_READ;
    }

    *size = (size_t)length;
    *data = (UINT8*)malloc(*size + 1); // An empty file needs a buffer, too
    if (!*data) {
        fprintf(stderr, "error: can't allocate memory for the input file\n");
        fclose(file);
        return ERR_OUT_OF_MEMORY;
    }
    if (fread(*data, 1, *size, file) != *size) {
        fprintf(stderr, "error: can't read the input file\n");
        fclose(file);
        free(*data);
        return ERR_FILE_READ;
    }
    fclose(file);
    return ERR_SUCCESS;
}

static UINT8 write_file(const char* path, const UINT8* data, size_t size)
{
    int written;
    FILE* file = fopen(path, "wb");
    if (!file) {
        fprintf(stderr, "error: can't create the output file\n");
        return ERR_FILE_CREATE;
    }
    written = fwrite(data, 1, size, file) == size;
    if (fclose(file) != 0 || !written) {
        fprintf(stderr, "error: can't write the output file\n");
        return ERR_FILE_WRITE;
    }
    return ERR_SUCCESS;
}

// Reads the option in front of the file names. Returns 0 if there is no such option
static int read_option(const char* text, FIXUP* fixup)
{
    // The help of older versions had --fixup, but the program took -fixup
    if (strcmp(text, "-f") == 0 || strcmp(text, "--fixup") == 0 || strcmp(text, "-fixup") == 0)
        *fixup = FixupApply;
    else if (strcmp(text, "-n") == 0 || strcmp(text, "--no-fixup") == 0)
        *fixup = FixupSkip;
    else
        return 0;
    return 1;
}

// Main
int main(int argc, char* argv[])
{
    UINT8* te = NULL;
    UINT8* pe = NULL;
    size_t teSize = 0;
    size_t peSize = 0;
    FIXUP  fixup = FixupAuto;
    UINT8  status;

    // An option without both file names is a mistake, not a file name
    if (argc < 3 || argc > 4 || read_option(argv[1], &fixup) != (argc == 4)) {
        // Print usage and exit
        printf("TE2PE v" PROGRAM_VERSION " - converts a Terse Executable image into a PE32 or PE32+ image\n\n"
               "Usage: TE2PE [-f | -n] te_file.bin pe_file.bin\n\n"
               "The image base in a TE header is either the one of the PE image, or the address\n"
               "of the TE image itself, which needs a fixup. The addresses in the image tell\n"
               "which one it is, and there is a warning if they don't.\n\n"
               "Options: -f, --fixup       Always fix up the image base\n"
               "         -n, --no-fixup    Never fix up the image base\n");
        return ERR_INVALID_PARAMETER;
    }

    status = read_file(argv[argc - 2], &te, &teSize);
    if (status != ERR_SUCCESS)
        return status;
    status = convert(te, teSize, fixup, &pe, &peSize);
    if (status == ERR_SUCCESS)
        status = write_file(argv[argc - 1], pe, peSize);
    free(te);
    free(pe);
    return status;
}
