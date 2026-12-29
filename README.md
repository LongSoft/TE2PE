# TE2PE
Converts Terse Executable (TE) images into normal PE32 or PE32+ images.

UEFI-compatible firmware uses TE images for its early modules, to save the space of the PE headers. Few tools can read them, so this program puts the PE headers back. Everything else in the image is copied as it is.

## Usage
```
TE2PE [-f | -n] te_file.bin pe_file.bin
```
The input is the TE image alone, starting with `VZ`. In UEFITool, use "Extract body" on the TE image section.

| Option | Meaning |
|---|---|
| `-f`, `--fixup` | Always fix up the image base |
| `-n`, `--no-fixup` | Never fix up the image base |

## Image base
The header of a TE image states one of two addresses:
- the base of the PE image it was made from, as the PI specification says,
- the address of the first byte of the TE image itself, which has to be fixed up to get the base of the PE image.

The header doesn't tell which one it is, but the addresses in the image do, as they lead into the image with the right base only. TE2PE looks at all whole addresses the relocations name, takes the base that fits better, and prints the reason.

Some images don't tell: those with addresses that fit equally well both ways, those without relocations or with damaged ones, and those that hold addresses only inside of instructions. TE2PE keeps their base as it is and prints a warning. If strings and functions don't line up in a disassembler then, convert the image again with `--fixup`. An image base of 0 is no reason for a warning, as such an image isn't linked for an address yet, unless the addresses in it say otherwise.

## PE headers
A TE image lacks most fields of the PE headers. TE2PE computes what it can from the section table:
- The section alignment is the largest one all sections have in common, up to 1000h. The original one can be smaller.
- An image without relocations is marked as such, as it can only run at its image base.
- Time stamp, checksum, linker and system versions, stack and heap sizes are lost and left at 0.

## Exit codes
| Code | Meaning |
|---|---|
| 0 | Converted, maybe with a warning |
| 1 | Out of memory |
| 2 | Wrong arguments, or a file too small for a TE image |
| 3 | Not a TE image, or one with a damaged header or section table |
| 4, 5 | Can't open or read the input file |
| 6, 7 | Can't create or write the output file |

## Building
```
cmake -S . -B build
cmake --build build --config Release
cd build
ctest -C Release --output-on-failure
```
The tests need Python 3, the program itself needs only a C compiler.
