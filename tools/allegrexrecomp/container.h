
#ifndef ALLEGREX_CONTAINER_H
#define ALLEGREX_CONTAINER_H

#include <stdint.h>
#include <stdio.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    FMT_UNKNOWN = 0,
    FMT_ISO9660,
    FMT_PBP,
    FMT_PSP,
    FMT_SCE,
    FMT_ELF,
} psp_format;

psp_format psp_sniff(const uint8_t *data, size_t len);
const char *psp_format_name(psp_format f);

typedef struct {
    uint8_t *data;
    size_t   size;
} psp_blob;

int  psp_blob_read(const char *path, psp_blob *out);
void psp_blob_free(psp_blob *b);

#define ISO_SECTOR 2048

typedef struct {
    char     path[256];
    uint32_t lba;
    uint32_t size;
    int      is_dir;
} iso_entry;

int iso_list(FILE *f, iso_entry *out, int max_entries);

int iso_extract(FILE *f, const iso_entry *e, const char *dst_path);

int sfo_dump(const uint8_t *data, size_t len, FILE *out);

#define PBP_NUM_SEGMENTS 8

extern const char *const PBP_SEGMENT_NAMES[PBP_NUM_SEGMENTS];

typedef struct {
    uint32_t version;
    uint32_t offset[PBP_NUM_SEGMENTS];
    uint32_t size[PBP_NUM_SEGMENTS];
} pbp_info;

int pbp_parse(const uint8_t *data, size_t len, pbp_info *out);

#define PSP_HEADER_SIZE 0x150

typedef struct {
    char     modname[29];
    uint16_t mod_attr;
    uint16_t comp_attr;
    uint8_t  mod_ver_lo, mod_ver_hi;
    uint8_t  nsegments;
    uint32_t elf_size;
    uint32_t psp_size;
    uint32_t boot_entry;
    uint32_t modinfo_offset;
    uint32_t bss_size;
    uint32_t seg_address[4];
    uint32_t seg_size[4];
    uint32_t devkit_version;
    uint8_t  decrypt_mode;
    uint32_t tag;
} psp_header;

int psp_header_parse(const uint8_t *data, size_t len, psp_header *out);

#define ET_PSP_PRX 0xFFA0

typedef struct {
    uint32_t addr;
    uint32_t offset;
    uint32_t filesz;
    uint32_t memsz;
    uint32_t flags;
} elf_segment;

typedef struct {
    uint16_t type;
    uint32_t entry;
    int      nsegments;
    elf_segment seg[8];

    uint32_t text_addr, text_offset, text_size;
    int      text_from_section;

    uint32_t stub_addr, stub_offset, stub_size;

    uint32_t modinfo_addr, modinfo_offset, modinfo_size;

    int      nsections;

    uint32_t shoff, shentsize, shnum;
} elf_info;

#define R_MIPS_32    2
#define R_MIPS_26    4
#define R_MIPS_HI16  5
#define R_MIPS_LO16  6

int psp_collect_pointer_seeds(const uint8_t *data, size_t len, const elf_info *e,
                              uint32_t load_bias, uint32_t *out, int max);

int elf_parse(const uint8_t *data, size_t len, elf_info *out);

typedef struct {
    uint32_t attribute;
    uint8_t  version[2];
    char     name[29];
    uint32_t gp_value;
    uint32_t ent_top, ent_end;
    uint32_t stub_top, stub_end;
} psp_module_info;

int psp_modinfo_parse(const uint8_t *data, size_t len, uint32_t file_offset,
                      psp_module_info *out);

int psp_collect_exports(const uint8_t *data, size_t len,
                        const psp_module_info *mi, uint32_t load_bias,
                        uint32_t *out, int max);

typedef struct {
    uint32_t addr;
    uint32_t nid;
    char     lib[32];
} psp_import_entry;

int psp_collect_imports(const uint8_t *data, size_t len,
                        const psp_module_info *mi, uint32_t load_bias,
                        psp_import_entry *out, int max);

#ifdef __cplusplus
}
#endif

#endif
