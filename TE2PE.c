/*
Copyright 2025 Nikolaj Schlej

Redistribution and use in source and binary forms, with or without modification, are permitted provided that the following conditions are met:

1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following disclaimer.

2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the following disclaimer in the documentation and/or other materials provided with the distribution.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS “AS IS” AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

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

// Type of a firmware file section that holds a TE image
#define EFI_SECTION_TE 0x12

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
    FixupSkip,
    FixupApply
} FIXUP;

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

static EFI_IMAGE_SECTION_HEADER read_section(const IMAGE* image, UINT32 index)
{
    EFI_IMAGE_SECTION_HEADER section;
    memcpy(&section, image->Data + sizeof(EFI_IMAGE_TE_HEADER) + index * sizeof(section), sizeof(section));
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

// Checks the header and the section table, so that nothing has to look out for the end of the file after this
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
    memcpy(&image->Header, data, sizeof(*header));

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
#define FILL_PE_HEADER(pe, image, fields)                                                                         \
    do {                                                                                                          \
        (pe).Signature = EFI_IMAGE_PE_SIGNATURE;                                                                  \
        (pe).FileHeader.Machine = (image)->Header.Machine;                                                        \
        (pe).FileHeader.NumberOfSections = (image)->Header.NumberOfSections;                                      \
        (pe).FileHeader.SizeOfOptionalHeader = sizeof((pe).OptionalHeader);                                       \
        (pe).FileHeader.Characteristics = (fields).Characteristics;                                               \
        (pe).OptionalHeader.SizeOfCode = (fields).SizeOfCode;                                                     \
        (pe).OptionalHeader.SizeOfInitializedData = (fields).SizeOfInitializedData;                               \
        (pe).OptionalHeader.AddressOfEntryPoint = (image)->Header.AddressOfEntryPoint;                            \
        (pe).OptionalHeader.BaseOfCode = (image)->Header.BaseOfCode;                                              \
        (pe).OptionalHeader.SectionAlignment = (fields).SectionAlignment;                                         \
        (pe).OptionalHeader.FileAlignment = (fields).FileAlignment;                                               \
        (pe).OptionalHeader.SizeOfImage = (fields).SizeOfImage;                                                   \
        (pe).OptionalHeader.SizeOfHeaders = (fields).SizeOfHeaders;                                               \
        (pe).OptionalHeader.Subsystem = (image)->Header.Subsystem;                                                \
        (pe).OptionalHeader.NumberOfRvaAndSizes = EFI_IMAGE_NUMBER_OF_DIRECTORY_ENTRIES;                          \
        (pe).OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_BASERELOC] =                                  \
            (image)->Header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_BASERELOC];                                \
        (pe).OptionalHeader.DataDirectory[EFI_IMAGE_DIRECTORY_ENTRY_DEBUG] =                                      \
            (image)->Header.DataDirectory[EFI_IMAGE_TE_DIRECTORY_ENTRY_DEBUG];                                    \
    } while (0)

// Writes the headers so that they end where the section table starts
static void write_headers(const IMAGE* image, UINT64 base, UINT8* pe)
{
    const PE_FIELDS fields = compute_fields(image);
    EFI_IMAGE_DOS_HEADER dosHeader;

    memset(&dosHeader, 0, sizeof(dosHeader));
    dosHeader.e_magic = EFI_IMAGE_DOS_SIGNATURE;
    if (image->Is64Bit) {
        EFI_IMAGE_PEPLUS_HEADER header;
        memset(&header, 0, sizeof(header));
        FILL_PE_HEADER(header, image, fields);
        header.OptionalHeader.Magic = EFI_IMAGE_PE_OPTIONAL_HDR64_MAGIC;
        header.OptionalHeader.ImageBase = base;
        dosHeader.e_lfanew = image->Header.StrippedSize - (UINT32)sizeof(header);
        memcpy(pe + dosHeader.e_lfanew, &header, sizeof(header));
    }
    else {
        EFI_IMAGE_PE_HEADER header;
        memset(&header, 0, sizeof(header));
        FILL_PE_HEADER(header, image, fields);
        header.OptionalHeader.Magic = EFI_IMAGE_PE_OPTIONAL_HDR32_MAGIC;
        header.OptionalHeader.BaseOfData = fields.BaseOfData;
        header.OptionalHeader.ImageBase = (UINT32)base;
        dosHeader.e_lfanew = image->Header.StrippedSize - (UINT32)sizeof(header);
        memcpy(pe + dosHeader.e_lfanew, &header, sizeof(header));
    }
    memcpy(pe, &dosHeader, sizeof(dosHeader));
}

// Convert function
static UINT8 convert(const UINT8* te, size_t teSize, FIXUP fixup, UINT8** peOut, size_t* peOutSize)
{
    IMAGE image;
    UINT64 base;
    UINT8* pe;
    const UINT8 status = read_image(te, teSize, &image);
    if (status != ERR_SUCCESS)
        return status;

    base = image.Header.ImageBase;
    if (fixup == FixupApply)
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

// Main
int main(int argc, char* argv[])
{
    UINT8* te = NULL;
    UINT8* pe = NULL;
    size_t teSize = 0;
    size_t peSize = 0;
    FIXUP  fixup = FixupSkip;
    UINT8  status;

    if (argc == 4 && (strcmp(argv[1], "-f") == 0 || strcmp(argv[1], "--fixup") == 0 || strcmp(argv[1], "-fixup") == 0))
        fixup = FixupApply;
    if (argc != (fixup == FixupApply ? 4 : 3)) {
        // Print usage and exit
        printf("TE2PE v0.1.4 - converts Terse Executable image file into PE32 image file\n\n"
               "Usage: TE2PE [-f] te_file.bin pe_file.bin\n"
               "Options: -f, --fixup    Apply TE image base fix-up for PE image entry point\n"
               "                        The fixup is required for certain TE images\n"
               "                        extracted from AMI AptioV-based UEFI binaries\n"
               "                        Try this option if the resulting PE image\n"
               "                        appears to have incorrect entry point offset\n");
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
