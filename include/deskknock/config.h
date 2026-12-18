#ifndef DESKKNOCK_CONFIG_H
#define DESKKNOCK_CONFIG_H

#include "deskknock/deskknock.h"

#include <limits.h>
#include <stddef.h>
#include <stdint.h>

typedef struct {
    char phone_ip[64];
    uint16_t phone_port;
    char public_key_file[PATH_MAX];
    char public_key_b64[2048];
    uint32_t window_ms;
    uint32_t tolerance_ms;
    uint32_t min_taps;
    uint32_t max_taps;
    uint32_t response_grace_ms;
    uint32_t retransmit_ms;
    uint32_t retries;
    uint32_t max_extra_taps;
    uint32_t key_code;
    char prompt[128];
    int debug;
    char allowed_users[256];
    char allowed_services[256];
    int require_local_console;
} dk_config_t;

void dk_config_init(dk_config_t *cfg);
/* Apply one "key = value" option. Returns 0 on success, -1 on error. */
int dk_config_set_option(dk_config_t *cfg, const char *key, const char *value,
                         char *err, size_t errlen);
/* Parse a config file into cfg (existing values are kept as defaults for
 * absent keys) and validate the result. Returns 0 on success. */
int dk_config_load_file(dk_config_t *cfg, const char *path, char *err,
                        size_t errlen);
int dk_config_validate(const dk_config_t *cfg, char *err, size_t errlen);
/* 1 if name matches a comma/whitespace-separated list (empty list = allow). */
int dk_config_name_allowed(const char *list, const char *name);
/* Apply allowed_users / allowed_services / require_local_console policy.
 * Empty lists and require_local_console=0 impose no restriction. */
int dk_config_scope_allows(const dk_config_t *cfg, const char *user,
                           const char *service, const char *rhost);

#endif
