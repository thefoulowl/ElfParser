#include <elf.h>
#include <stdio.h>
#include <fcntl.h>
#include <unistd.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

FILE* load_elf(const char *path) {
  FILE *file = fopen(path, "rb");
  if(file == NULL) {
    fprintf(stderr, "[-] Could not open file: %s.\n", path);
  }
  return file;
}

int ifelf(const Elf64_Ehdr *header) {
  int validate = memcmp(header->e_ident, ELFMAG, SELFMAG);
  if(header->e_ident[EI_CLASS] != ELFCLASS64) {
    fprintf(stderr, "[-] only ELF64 is supported.\n");
    return EXIT_FAILURE;
  }
  if(validate == 0) {
    return EXIT_SUCCESS;
  }
  else {
    return EXIT_FAILURE;
  }
}

void DumpElfHeader(const Elf64_Ehdr *h) {
  printf("ELF Header: \n  Magic:   ");
  for(int n = 0; n < EI_NIDENT; n++) {
    printf("%02x ", h->e_ident[n]);
  }

  const char *class = (h->e_ident[EI_CLASS]) == ELFCLASS64 ? "ELF64" : "ELF32";
  const char *data = (h->e_ident[EI_DATA]) == ELFDATA2LSB ? "2's complement, little endian" : "2's complement, big endian";
  uint8_t version = h->e_ident[EI_VERSION];
  const char *os_abi = h->e_ident[EI_OSABI] == ELFOSABI_SYSV ? "UNIX - SYSTEM V" : "Unknown";
  uint8_t abi_version = h->e_ident[EI_ABIVERSION];
  uint16_t type = h->e_type; const char *t_name = "unknown";
  uint16_t machine = h->e_machine; const char *m_name = "unknown";
  long unsigned int v2 = h->e_version;
  Elf64_Addr entry = h->e_entry;
  Elf64_Off ph_off = h->e_phoff;
  Elf64_Off sh_off = h->e_shoff;
  Elf64_Word eflag = h->e_flags;
  Elf64_Half ehsize = h->e_ehsize;
  Elf64_Half phentsize = h->e_phentsize;
  Elf64_Half phnum = h->e_phnum;
  Elf64_Half shentsize = h->e_shentsize;
  Elf64_Half shnum = h->e_shnum;
  Elf64_Half shstrndx = h->e_shstrndx;

  switch(type) {
    case ET_NONE: t_name = "An unknown type"; break;
    case ET_REL: t_name = "A relocatable file"; break;
    case ET_EXEC: t_name = "An executable file"; break;
    case ET_DYN: t_name = "A shared object"; break;
    case ET_CORE: t_name = "A core file"; break;
  }

  switch(machine) {
    case EM_NONE: m_name = "An unknown machine"; break;
    case EM_M32: m_name = "AT&T WE 32100"; break;
    case EM_SPARC: m_name = "Sun Microsystems SPARC"; break;
    case EM_386: m_name = "Intel 80386"; break;
    case EM_68K: m_name = "Motorola 68000"; break;
    case EM_88K: m_name = "Motorola 88000"; break;
    case EM_860: m_name = "Intel 80860"; break;
    case EM_MIPS: m_name = "MIPS RS3000 (big-endian only)"; break;
    case EM_PARISC: m_name = "HP/PA"; break;
    case EM_SPARC32PLUS: m_name = "SPARC with enhanced instruction set"; break;
    case EM_PPC: m_name = "PowerPC"; break;
    case EM_PPC64: m_name = "PowerPC 64-bit"; break;
    case EM_S390: m_name = "IBM S/390"; break;
    case EM_ARM:m_name = "Advanced RISC Machines"; break;
    case EM_SH: m_name = "Renesas SuperH"; break;
    case EM_SPARCV9:m_name = "SPARC v9 64-bit"; break;
    case EM_IA_64: m_name = "Intel Itanium"; break;
    case EM_X86_64: m_name = "Advanced Micro Devices X86-64"; break;
    case EM_VAX: m_name = "DEC Vax"; break;
  }

  printf("\n%-37s%s\n", "  Class:", class);
  printf("%-37s%s\n", "  Data:", data);
  printf("%-37s%d (current)\n", "  Version:", version);
  printf("%-37s%s\n", "  OS/ABI:", os_abi);
  printf("%-37s%d\n", "  ABI Version:", abi_version);
  printf("%-37s%s\n", "  Type:", t_name);
  printf("%-37s%s\n", "  Machine:", m_name);
  printf("%-37s%#lx\n", "  Version:", v2);
  printf("%-37s0x%lx\n", "  Entry point address:", entry);
  printf("%-37s%lu (bytes into file)\n", "  Start of program headers:", (unsigned long)ph_off);
  printf("%-37s%lu (bytes into file)\n", "  Start of section headers:", (unsigned long)sh_off);
  printf("%-37s0x%x\n", "  Flags:", eflag);
  printf("%-37s%d (bytes)\n", "  Size of this header:", ehsize);
  printf("%-37s%d (bytes)\n", "  Size of program headers:", phentsize);
  printf("%-37s%d\n", "  Number of program headers:", phnum);
  printf("%-37s%d (bytes)\n", "  Size of section headers:", shentsize);
  printf("%-37s%d\n", "  Number of section headers:", shnum);
  printf("%-37s%d\n", "  Section header string table index:", shstrndx);
}

void DumpProgramHeaders(FILE *f, const Elf64_Ehdr *h) {
  if(h->e_phnum == 0) {
    fprintf(stderr, "[*] No program headers found in the file provided.\n");
    return;
  }
  printf("Program Headers:\n");
  printf("  %-14s %-8s %-18s %-18s %-8s %-8s %-3s %s\n", "Type", "Offset", "VirtAddr", "PhysAddr", "FileSiz", "MemSiz", "Flg", "Align");

  const char *name = "unknown";

  fseek(f, h->e_phoff, SEEK_SET);

  for(int i = 0; i < h->e_phnum; i++) {
    Elf64_Phdr ph;
    if(fread(&ph, 1, sizeof ph, f) != sizeof ph) break;

    Elf64_Word ptype = ph.p_type;
    Elf64_Word flags = ph.p_flags;
    Elf64_Off poff = ph.p_offset;
    Elf64_Addr vaddr = ph.p_vaddr;
    Elf64_Addr paddr = ph.p_paddr;
    Elf64_Xword p_filesz = ph.p_filesz;
    Elf64_Xword p_memsz = ph.p_memsz;
    Elf64_Xword align = ph.p_align;

    switch(ptype) {
      case PT_NULL: name = "NULL"; break;
      case PT_LOAD: name = "LOAD"; break;
      case PT_DYNAMIC: name = "DYNAMIC"; break;
      case PT_INTERP: name = "INTERP"; break;
      case PT_NOTE: name = "NOTE"; break;
      case PT_SHLIB: name = "SHLIB"; break;
      case PT_PHDR: name = "PHDR"; break;
      case PT_TLS: name = "TLS"; break;
      case PT_LOOS: name = "LOOS"; break;
      case PT_HIOS: name = "HIOS"; break;
      case PT_LOPROC: name = "LOPROC"; break;
      case PT_HIPROC: name = "HIPROC"; break;
      case PT_GNU_EH_FRAME: name = "GNU_EH_FRAME"; break;
      case PT_GNU_STACK: name = "GNU_STACK"; break;
      case PT_GNU_RELRO: name = "GNU_RELRO"; break;
      case PT_GNU_PROPERTY: name = "GNU_PROPERTY"; break;
    }

    char flag[4] = "   ";
    if(flags & PF_R) flag[0] = 'R';
    if(flags & PF_W) flag[1] = 'W';
    if(flags & PF_X) flag[2] = 'E';

    printf("  %-14s 0x%06lx 0x%016lx 0x%016lx 0x%06lx 0x%06lx %-3s 0x%0lx\n", name, poff, vaddr, paddr, p_filesz, p_memsz, flag, align);
  }
}

void DumpSectionHeaders(FILE *f, Elf64_Ehdr *h) {

  Elf64_Shdr *shdrs = malloc((size_t)h->e_shnum * sizeof(Elf64_Shdr));
  fseek(f, h->e_shoff, SEEK_SET);
  for(int i = 0; i < h->e_shnum; i++) if(fread(&shdrs[i], 1, sizeof(Elf64_Shdr), f) != sizeof(Elf64_Shdr)) break;

  Elf64_Shdr *strsec = &shdrs[h->e_shstrndx];
  char *strtab = malloc(strsec->sh_size);
  fseek(f, strsec->sh_offset, SEEK_SET);
  if(fread(strtab, 1, strsec->sh_size, f) != strsec->sh_size) return;

  printf("Section Headers:\n");
  printf("  [Nr] %-18s %-16s %-16s %-6s %-6s %-2s %-4s %2s %3s %2s\n", "Name", "Type", "Address", "Off", "Size", "ES", "Flg", "Lk", "Inf", "Al");

  for(int i = 0; i < h->e_shnum; i++) {
    Elf64_Shdr *s = &shdrs[i];
    const char *name = &strtab[s->sh_name];
    const char *type = "?";

    switch (s->sh_type) {
      case SHT_NULL: type = "NULL"; break;
      case SHT_PROGBITS: type = "PROGBITS"; break;
      case SHT_SYMTAB: type = "SYMTAB"; break;
      case SHT_STRTAB: type = "STRTAB"; break;
      case SHT_RELA: type = "RELA"; break;
      case SHT_HASH: type = "HASH"; break;
      case SHT_DYNAMIC: type = "DYNAMIC"; break;
      case SHT_NOTE: type = "NOTE"; break;
      case SHT_NOBITS: type = "NOBITS"; break;
      case SHT_REL: type = "REL"; break;
      case SHT_DYNSYM: type = "DYNSYM"; break;
      case SHT_INIT_ARRAY: type = "INIT_ARRAY"; break;
      case SHT_FINI_ARRAY: type = "FINI_ARRAY"; break;
      case SHT_PREINIT_ARRAY: type = "PREINIT_ARRAY"; break;
      case SHT_GROUP: type = "GROUP"; break;
      case SHT_GNU_HASH: type = "GNU_HASH"; break;
      case SHT_GNU_versym: type = "VERSYM"; break;
      case SHT_GNU_verneed: type = "VERNEED"; break;
      case SHT_GNU_verdef: type = "VERDEF"; break;
    }

    char shf[16] = "";
    if(s->sh_flags & SHF_WRITE) strcat(shf, "W");
    if(s->sh_flags & SHF_ALLOC) strcat(shf, "A");
    if(s->sh_flags & SHF_EXECINSTR) strcat(shf, "X");
    if(s->sh_flags & SHF_MERGE) strcat(shf, "M");
    if(s->sh_flags & SHF_STRINGS) strcat(shf, "S");
    if(s->sh_flags & SHF_INFO_LINK) strcat(shf, "I");
    if(s->sh_flags & SHF_LINK_ORDER) strcat(shf, "L");
    if(s->sh_flags & SHF_GROUP) strcat(shf, "G");
    if(s->sh_flags & SHF_TLS) strcat(shf, "T");

    printf("  [%2d] %-18s %-16s %016lx %06lx %06lx %02lx %-4s %2d %3d %2ld\n", i, name, type,
           (unsigned long)s->sh_addr, (unsigned long)s->sh_offset, (unsigned long)s->sh_size,
           (unsigned long)s->sh_entsize, shf, (int)s->sh_link, (int)s->sh_info, (long)s->sh_addralign);
  }
  free(strtab);
  free(shdrs);
}

const char *SymType(unsigned char info) {
  switch (ELF64_ST_TYPE(info)) {
    case STT_NOTYPE:  return "NOTYPE";
    case STT_OBJECT:  return "OBJECT";
    case STT_FUNC:    return "FUNC";
    case STT_SECTION: return "SECTION";
    case STT_FILE:    return "FILE";
    case STT_COMMON:  return "COMMON";
    case STT_TLS:     return "TLS";
    default:          return "UNKNOWN";
  }
}

const char *SymBind(unsigned char info) {
  switch (ELF64_ST_BIND(info)) {
    case STB_LOCAL:  return "LOCAL";
    case STB_GLOBAL: return "GLOBAL";
    case STB_WEAK:   return "WEAK";
    default:         return "UNKNOWN";
  }
}

const char *RelType(Elf64_Xword r) {
  switch (ELF64_R_TYPE(r)) {
    case R_X86_64_NONE:      return "R_X86_64_NONE";
    case R_X86_64_64:        return "R_X86_64_64";
    case R_X86_64_PC32:      return "R_X86_64_PC32";
    case R_X86_64_GOT32:     return "R_X86_64_GOT32";
    case R_X86_64_PLT32:     return "R_X86_64_PLT32";
    case R_X86_64_COPY:      return "R_X86_64_COPY";
    case R_X86_64_GLOB_DAT:  return "R_X86_64_GLOB_DAT";
    case R_X86_64_JUMP_SLOT: return "R_X86_64_JUMP_SLOT";
    case R_X86_64_RELATIVE:  return "R_X86_64_RELATIVE";
    case R_X86_64_GOTPCREL:  return "R_X86_64_GOTPCREL";
    case R_X86_64_32:        return "R_X86_64_32";
    case R_X86_64_32S:       return "R_X86_64_32S";
    case R_X86_64_IRELATIVE: return "R_X86_64_IRELATIVE";
    default:                 return "R_X86_64_?";
  }
}

const char *DynTag(Elf64_Sxword tag) {
  switch (tag) {
    case DT_NULL:     return "NULL";
    case DT_NEEDED:   return "NEEDED";
    case DT_PLTRELSZ: return "PLTRELSZ";
    case DT_PLTGOT:   return "PLTGOT";
    case DT_HASH:     return "HASH";
    case DT_STRTAB:   return "STRTAB";
    case DT_SYMTAB:   return "SYMTAB";
    case DT_RELA:     return "RELA";
    case DT_RELASZ:   return "RELASZ";
    case DT_RELAENT:  return "RELAENT";
    case DT_STRSZ:    return "STRSZ";
    case DT_SYMENT:   return "SYMENT";
    case DT_INIT:     return "INIT";
    case DT_FINI:     return "FINI";
    case DT_SONAME:   return "SONAME";
    case DT_RPATH:    return "RPATH";
    case DT_PLTREL:   return "PLTREL";
    case DT_JMPREL:   return "JMPREL";
    case DT_GNU_HASH: return "GNU_HASH";
    case DT_RUNPATH:  return "RUNPATH";
    case DT_FLAGS:    return "FLAGS";
    case DT_DEBUG:    return "DEBUG";
    case DT_RELACOUNT: return "RELACOUNT";
    case DT_VERNEEDNUM: return "VERNEEDNUM";
    case DT_VERNEED:  return "VERNEED";
    case DT_VERSYM:   return "VERSYM";
    case DT_FLAGS_1:  return "FLAGS_1";
    case DT_INIT_ARRAY: return "INIT_ARRAY";
    case DT_FINI_ARRAY: return "FINI_ARRAY";
    case DT_INIT_ARRAYSZ: return "INIT_ARRAYSZ";
    case DT_FINI_ARRAYSZ: return "FINI_ARRAYSZ";
    case DT_PREINIT_ARRAY: return "PREINIT_ARRAY";
    case DT_PREINIT_ARRAYSZ: return "PREINIT_ARRAYSZ";
    default:          return "?";
  }
}

Elf64_Shdr *LoadShdrs(FILE *f, const Elf64_Ehdr *h) {
  Elf64_Shdr *shdrs = malloc((size_t)h->e_shnum * sizeof(Elf64_Shdr));
  fseek(f, h->e_shoff, SEEK_SET);
  for(int i = 0; i < h->e_shnum; i++) if(fread(&shdrs[i], 1, sizeof(Elf64_Shdr), f) != sizeof(Elf64_Shdr)) break;
  return shdrs;
}

void DumpSymbols(FILE *f, const Elf64_Ehdr *h) {
  Elf64_Shdr *shdrs = LoadShdrs(f, h);

  for(int i = 0; i < h->e_shnum; i++) {
    Elf64_Shdr *s = &shdrs[i];
    if(s->sh_type != SHT_SYMTAB && s->sh_type != SHT_DYNSYM) continue;

    Elf64_Shdr *strsec = &shdrs[s->sh_link];
    char *strtab = malloc(strsec->sh_size);
    fseek(f, strsec->sh_offset, SEEK_SET);
    if(fread(strtab, 1, strsec->sh_size, f) != strsec->sh_size) break;

    int n = (int)(s->sh_size / s->sh_entsize);
    Elf64_Sym *syms = malloc(s->sh_size);
    fseek(f, s->sh_offset, SEEK_SET);
    if(fread(syms, 1, s->sh_size, f) != s->sh_size) break;

    printf("\nSymbol table '%s' contains %d entries:\n", s->sh_type == SHT_SYMTAB ? ".symtab" : ".dynsym", n);
    printf("  %4s: %-16s %-9s %-7s %-6s %-7s %-4s %s\n", "Num", "Value", "Size", "Type", "Bind", "Vis", "Ndx", "Name");

    for(int j = 0; j < n; j++) {
      Elf64_Sym *y = &syms[j];
      const char *ndx = "UND";
      char buf[16];
      if(y->st_shndx != SHN_UNDEF) {
        if(y->st_shndx == SHN_ABS) ndx = "ABS";
        else if(y->st_shndx == SHN_COMMON) ndx = "COM";
        else { snprintf(buf, sizeof buf, "%d", y->st_shndx); ndx = buf; }
      }
      const char *vis = (y->st_other & 3) == 0 ? "DEFAULT" : (y->st_other & 3) == 1 ? "INTERNAL" : (y->st_other & 3) == 2 ? "HIDDEN" : "PROTECTED";
      printf("  %4d: %016lx %9lu %-7s %-6s %-7s %-4s %s\n", j,
             (unsigned long)y->st_value, (unsigned long)y->st_size,
             SymType(y->st_info), SymBind(y->st_info), vis, ndx, &strtab[y->st_name]);
    }
    free(syms);
    free(strtab);
  }
  free(shdrs);
}

void DumpRelocs(FILE *f, const Elf64_Ehdr *h) {
  Elf64_Shdr *shdrs = LoadShdrs(f, h);

  Elf64_Shdr *strsec = &shdrs[h->e_shstrndx];
  char *shstr = malloc(strsec->sh_size);
  fseek(f, strsec->sh_offset, SEEK_SET);
  if(fread(shstr, 1, strsec->sh_size, f) != strsec->sh_size) return;

  for(int i = 0; i < h->e_shnum; i++) {
    Elf64_Shdr *s = &shdrs[i];
    if(s->sh_type != SHT_RELA) continue;

    int n = (int)(s->sh_size / s->sh_entsize);
    Elf64_Rela *rel = malloc(s->sh_size);
    fseek(f, s->sh_offset, SEEK_SET);
    if(fread(rel, 1, s->sh_size, f) != s->sh_size) break;

    Elf64_Shdr *symsec = &shdrs[s->sh_link];
    Elf64_Shdr *symstrsec = &shdrs[symsec->sh_link];
    char *symstr = malloc(symstrsec->sh_size);
    fseek(f, symstrsec->sh_offset, SEEK_SET);
    if(fread(symstr, 1, symstrsec->sh_size, f) != symstrsec->sh_size) break;
    Elf64_Sym *syms = malloc(symsec->sh_size);
    fseek(f, symsec->sh_offset, SEEK_SET);
    if(fread(syms, 1, symsec->sh_size, f) != symsec->sh_size) break;
    int nsyms = (int)(symsec->sh_size / symsec->sh_entsize);

    printf("\nRelocation section '%s' contains %d entries:\n", &shstr[s->sh_name], n);
    printf("  %-16s %-16s %-24s %-16s %-30s %s\n", "Offset", "Info", "Type", "Sym. Value", "Sym. Name", "+ Addend");

    for(int j = 0; j < n; j++) {
      unsigned long idx = (unsigned long)ELF64_R_SYM(rel[j].r_info);
      const char *sname = "";
      unsigned long sval = 0;
      if(idx < (unsigned long)nsyms) {
        sname = &symstr[syms[idx].st_name];
        sval = (unsigned long)syms[idx].st_value;
      }
      printf("  %016lx %016lx %-24s %016lx %-30s %#lx\n", (unsigned long)rel[j].r_offset, (unsigned long)rel[j].r_info,
             RelType(rel[j].r_info), sval, sname, (unsigned long)rel[j].r_addend);
    }
    free(syms);
    free(symstr);
    free(rel);
  }
  free(shstr);
  free(shdrs);
}

void DumpDynamic(FILE *f, const Elf64_Ehdr *h) {
  Elf64_Shdr *shdrs = LoadShdrs(f, h);

  for(int i = 0; i < h->e_shnum; i++) {
    Elf64_Shdr *s = &shdrs[i];
    if(s->sh_type != SHT_DYNAMIC) continue;

    Elf64_Shdr *strsec = &shdrs[s->sh_link];
    char *strtab = malloc(strsec->sh_size);
    fseek(f, strsec->sh_offset, SEEK_SET);
    if(fread(strtab, 1, strsec->sh_size, f) != strsec->sh_size) break;

    int n = (int)(s->sh_size / s->sh_entsize);
    Elf64_Dyn *dyn = malloc(s->sh_size);
    fseek(f, s->sh_offset, SEEK_SET);
    if(fread(dyn, 1, s->sh_size, f) != s->sh_size) break;

    printf("\nDynamic section at offset 0x%lx contains %d entries:\n", (unsigned long)s->sh_offset, n);
    printf(" %-18s %-14s %s\n", "Tag", "Type", "Name/Value");

    for(int j = 0; j < n; j++) {
      if(dyn[j].d_tag == DT_NULL) break;
      const char *tag = DynTag(dyn[j].d_tag);
      char tbuf[32];
      snprintf(tbuf, sizeof tbuf, "(%s)", tag);

      if(dyn[j].d_tag == DT_NEEDED || dyn[j].d_tag == DT_SONAME ||
          dyn[j].d_tag == DT_RPATH  || dyn[j].d_tag == DT_RUNPATH) {
        const char *what = dyn[j].d_tag == DT_NEEDED ? "Shared library:" :
                           dyn[j].d_tag == DT_SONAME ? "Library soname:" :
                           dyn[j].d_tag == DT_RPATH ? "Library rpath:" : "Library runpath:";
        printf(" 0x%016lx %-16s %s [%s]\n", (unsigned long)dyn[j].d_tag, tbuf, what, &strtab[dyn[j].d_un.d_val]);
      } else {
        printf(" 0x%016lx %-16s 0x%lx\n", (unsigned long)dyn[j].d_tag, tbuf, (unsigned long)dyn[j].d_un.d_val);
      }
    }
    free(dyn);
    free(strtab);
  }
  free(shdrs);
}

int main(int argc, char **argv) {

  int show_h = 0, show_l = 0, show_s = 0, s_sym = 0, r_rel = 0, d_dyn = 0, wide = 0;
  int opt;

  while((opt = getopt(argc, argv, "hlSWsrd")) != -1) {
    switch(opt) {
      case 'h': show_h = 1; break;
      case 'l': show_l = 1; break;
      case 'S': show_s = 1; break;
      case 's': s_sym = 1; break;
      case 'r': r_rel = 1; break;
      case 'd': d_dyn = 1; break;
      case 'W': wide = 1; break;
      default:
        fprintf(stderr, "usage: %s [-h] [-l] [-S] [-s] [-r] [-d] [-W] file\n", argv[0]);
        return EXIT_FAILURE;
    }
  }

  (void)wide;

  if(optind >= argc) {
    fprintf(stderr, "usage: %s [-h] [-l] [-S] [-s] [-r] [-d] [-W] file\n", argv[0]);
    return EXIT_FAILURE;
  }

  FILE *file = load_elf(argv[optind]);
  if(!file) return EXIT_FAILURE;

  Elf64_Ehdr h;
  if(fread(&h, 1, sizeof h, file) != sizeof h) {
    fprintf(stderr, "[-] file too short for an ELF header\n");
    return EXIT_FAILURE;
  }

  int ec = ifelf(&h);
  if(ec != EXIT_SUCCESS) {
    fclose(file);
    return ec;
  }

  if(!show_h && !show_l && !show_s && !s_sym && !r_rel && !d_dyn) { show_h = show_l = show_s = s_sym = r_rel = d_dyn = 1; }
  if(show_h) DumpElfHeader(&h);
  if(show_l) DumpProgramHeaders(file, &h);
  if(show_s) DumpSectionHeaders(file, &h);
  if(s_sym) DumpSymbols(file, &h);
  if(r_rel) DumpRelocs(file, &h);
  if(d_dyn) DumpDynamic(file, &h);

  fclose(file);
  return ec;
}
