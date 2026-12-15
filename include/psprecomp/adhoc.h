
#ifndef PSPRECOMP_ADHOC_H
#define PSPRECOMP_ADHOC_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint8_t mac[6];
    char    nickname[128];
} psp_adhoc_peer;

enum {
    PSP_ADHOC_LINK_IDLE = 0,
    PSP_ADHOC_LINK_ASKING,
    PSP_ADHOC_LINK_UP,
    PSP_ADHOC_LINK_FAILED
};

enum {
    PSP_ADHOC_ROLE_ASK = 0,
    PSP_ADHOC_ROLE_HOST,
    PSP_ADHOC_ROLE_JOIN
};

typedef struct {

    void (*begin)(int role);
    int  (*state)(void);
    void (*end)(void);
    void (*self)(uint8_t mac[6], char nickname[128]);
    int  (*peers)(psp_adhoc_peer *out, int max);
    int  (*send)(const uint8_t to[6], const uint8_t *data, uint32_t len);

    int  (*recv)(uint8_t from[6], uint8_t *buf, uint32_t cap);
} psp_adhoc_link;

void psp_adhoc_set_link(const psp_adhoc_link *link);

void psp_adhoc_set_late_member(void (*fn)(const uint8_t mac[6], int joined, const uint8_t *join, uint32_t joinlen));

void psp_adhoc_set_join_gate(int (*gate)(const uint8_t host[6]));

#ifdef __cplusplus
}
#endif

#endif
