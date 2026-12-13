/*
 * ELF64 eBPF object parser.
 *
 * The input is untrusted. Headers are copied out with memcpy because the buffer
 * can be unaligned, and every offset is range-checked before use.
 */
#include <errno.h>
#include <stdio.h>
#include <string.h>

#include "qnxbpf_vm.h"

#define ELF_CLASS_64          2
#define ELF_DATA_LSB          1
#define ELF_VERSION_CURRENT   1
#define ELF_TYPE_RELOCATABLE  1
#define ELF_MACHINE_BPF       247

#define SECTION_NULL          0
#define SECTION_PROGBITS      1
#define SECTION_RELA          4
#define SECTION_NOBITS        8
#define SECTION_REL           9
#define SECTION_FLAG_EXEC     0x4

typedef struct elf64_header {
    uint8_t  ident[16];
    uint16_t type;
    uint16_t machine;
    uint32_t version;
    uint64_t entry;
    uint64_t program_header_offset;
    uint64_t section_header_offset;
    uint32_t flags;
    uint16_t header_size;
    uint16_t program_header_entry_size;
    uint16_t program_header_count;
    uint16_t section_header_entry_size;
    uint16_t section_header_count;
    uint16_t section_name_index;
} elf64_header_t;

typedef struct elf64_section {
    uint32_t name;
    uint32_t type;
    uint64_t flags;
    uint64_t address;
    uint64_t offset;
    uint64_t size;
    uint32_t link;
    uint32_t info;
    uint64_t alignment;
    uint64_t entry_size;
} elf64_section_t;

_Static_assert(sizeof(elf64_header_t) == 64, "ELF64 header is 64 bytes");
_Static_assert(sizeof(elf64_section_t) == 64, "ELF64 section header is 64 bytes");

static const char *find_header_error(const elf64_header_t *header, size_t len)
{
    static const uint8_t magic[4] = {0x7f, 'E', 'L', 'F'};

    if (memcmp(header->ident, magic, sizeof(magic)) != 0) {
        return "ELF: bad magic";
    }
    if (header->ident[4] != ELF_CLASS_64) {
        return "ELF: not ELFCLASS64";
    }
    if (header->ident[5] != ELF_DATA_LSB) {
        return "ELF: not little-endian";
    }
    if (header->ident[6] != ELF_VERSION_CURRENT || header->version != ELF_VERSION_CURRENT) {
        return "ELF: unsupported ELF version";
    }
    if (header->type != ELF_TYPE_RELOCATABLE) {
        return "ELF: not a relocatable object";
    }
    if (header->machine != ELF_MACHINE_BPF) {
        return "ELF: machine is not EM_BPF";
    }
    if (header->header_size != sizeof(elf64_header_t)) {
        return "ELF: bad header size";
    }
    if (header->section_header_entry_size != sizeof(elf64_section_t)) {
        return "ELF: bad section header entry size";
    }
    if (header->section_header_count == 0) {
        return "ELF: no section headers";
    }
    if (header->section_header_offset > len ||
        header->section_header_count * sizeof(elf64_section_t) >
            len - header->section_header_offset) {
        return "ELF: section header table is out of bounds";
    }
    return NULL;
}

static elf64_section_t read_section(const uint8_t *elf, const elf64_header_t *header,
                                    unsigned index)
{
    elf64_section_t section;

    memcpy(&section, elf + header->section_header_offset + index * sizeof(section),
           sizeof(section));
    return section;
}

int qnxbpf_elf_find_program(const uint8_t *elf, size_t len, const uint8_t **insns_out,
                            size_t *insns_len_out, char *error_msg, size_t error_msg_size)
{
    elf64_header_t header;
    elf64_section_t program = {0};
    unsigned program_index = 0; /* section 0 is always the null section */

    if (elf == NULL || len < sizeof(header)) {
        snprintf(error_msg, error_msg_size, "ELF: file is shorter than an ELF64 header");
        return -EINVAL;
    }
    memcpy(&header, elf, sizeof(header));

    const char *header_error = find_header_error(&header, len);
    if (header_error != NULL) {
        snprintf(error_msg, error_msg_size, "%s", header_error);
        return -EINVAL;
    }

    for (unsigned i = 1; i < header.section_header_count; i++) {
        elf64_section_t section = read_section(elf, &header, i);

        if (section.type == SECTION_NULL || section.type == SECTION_NOBITS) {
            continue;
        }
        if (section.offset > len || section.size > len - section.offset) {
            snprintf(error_msg, error_msg_size, "ELF: section %u is out of bounds", i);
            return -EINVAL;
        }
        /* clang always emits .text, and leaves it empty when SEC() names another section. */
        if (section.type != SECTION_PROGBITS || (section.flags & SECTION_FLAG_EXEC) == 0 ||
            section.size == 0) {
            continue;
        }
        if (program_index != 0) {
            snprintf(error_msg, error_msg_size,
                     "ELF: sections %u and %u both hold code, expected one program",
                     program_index, i);
            return -EINVAL;
        }
        program = section;
        program_index = i;
    }

    if (program_index == 0) {
        snprintf(error_msg, error_msg_size, "ELF: no executable program section");
        return -EINVAL;
    }

    /* Unresolved relocations leave placeholder operands, so the code would run wrong. */
    for (unsigned i = 1; i < header.section_header_count; i++) {
        elf64_section_t section = read_section(elf, &header, i);

        if ((section.type == SECTION_REL || section.type == SECTION_RELA) &&
            section.info == program_index && section.size != 0) {
            snprintf(error_msg, error_msg_size,
                     "ELF: program needs relocations (global data, maps or external calls)");
            return -EINVAL;
        }
    }

    *insns_out = elf + program.offset;
    *insns_len_out = (size_t)program.size;
    return 0;
}
