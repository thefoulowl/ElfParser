# ElfParser

A small ELF parser written in C. No libelf.

Prints the ELF header, program headers, section headers, symbols, relocations and
the dynamic section. Same facts as readelf.

Build:

    gcc -O2 -Wall -Wextra -o elf-parser elf-parser.c

Usage:

    ./elf-parser [-h] [-l] [-S] [-s] [-r] [-d] <file>

    -h  ELF header
    -l  program headers
    -S  section headers
    -s  symbols
    -r  relocations
    -d  dynamic section

No flags prints everything. ELF64 little-endian only. Work in progress.
