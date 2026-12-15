/*
 * Portions derived from uOFW (https://github.com/uofw/uofw):
 *
 *   Copyright (c) 2011, 2012 The uOFW team
 *
 *   Permission is hereby granted, free of charge, to any person obtaining
 *   a copy of this software and associated documentation files (the
 *   "Software"), to deal in the Software without restriction, including
 *   without limitation the rights to use, copy, modify, merge, publish,
 *   distribute, sublicense, and/or sell copies of the Software, and to
 *   permit persons to whom the Software is furnished to do so, subject to
 *   the following conditions:
 *
 *   The above copyright notice and this permission notice shall be included
 *   in all copies or substantial portions of the Software.
 *
 *   THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
 *   EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
 *   MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
 *   IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
 *   CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
 *   TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
 *   SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */

#ifndef PSPRECOMP_CHNNLSV_H
#define PSPRECOMP_CHNNLSV_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint32_t mode, counter; uint8_t data[16]; } psp_sd_list;
typedef struct { uint32_t mode; uint8_t data[16], key[16]; uint32_t size; } psp_sd_index;

typedef struct {
    uint8_t sd_key[6][16];
    int   (*kirk_key)(uint32_t scramble_code, uint8_t key[16]);

    int   (*fuse_cbc)(int encrypt, uint8_t *data, uint32_t len);
    void  (*random)(uint8_t *out, uint32_t len);
} psp_chnnlsv_keys;

int psp_chnnlsv_set_keys(const psp_chnnlsv_keys *k);

int psp_chnnlsv_load_key_file(const char *path, char *err, size_t errcap);
int psp_chnnlsv_ready(void);

int psp_sd_set_index(psp_sd_index *ctx, int mode);
int psp_sd_remove_value(psp_sd_index *ctx, const uint8_t *data, uint32_t size);

int psp_sd_get_last_index(psp_sd_index *ctx, uint8_t hash[16], const uint8_t *key);

int psp_sd_create_list(psp_sd_list *ctx, int mode, int gen_mode, uint8_t data[16], const uint8_t *key);
int psp_sd_set_member(psp_sd_list *ctx, uint8_t *data, uint32_t size);
int psp_sd_clean_list(psp_sd_list *ctx);

#define PSP_CHNNLSV_ERROR_ILLEGAL_SIZE           0xFFFFFBFEu
#define PSP_CHNNLSV_ERROR_ILLEGAL_ALIGNMENT_SIZE 0xFFFFFBFFu
#define PSP_CHNNLSV_ERROR_KIRK_14_ERROR          0xFFFFFEFBu
#define PSP_CHNNLSV_ERROR_ILLEGAL_ADDR           0xFFFFFEFDu
#define PSP_CHNNLSV_ERROR_KIRK_IV_FUSE_ERROR     0xFFFFFEFEu
#define PSP_CHNNLSV_ERROR_KIRK_IV_ERROR          0xFFFFFEFFu

#ifdef __cplusplus
}
#endif

#endif
