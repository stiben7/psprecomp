
#ifndef PSPRECOMP_SHA1_H
#define PSPRECOMP_SHA1_H

#include <stdint.h>
#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SHA1_DIGEST_SIZE 20

void sha1(const void *data, size_t len, uint8_t out[SHA1_DIGEST_SIZE]);

uint32_t psp_nid(const char *name);

#ifdef __cplusplus
}
#endif

#endif
