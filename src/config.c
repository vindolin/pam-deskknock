#include "deskknock/config.h"

#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <stdarg.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/stat.h>
#include <unistd.h>

static void set_err(char *err, size_t errlen, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void set_err(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || errlen == 0)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static char *trim(char *s)
{
    while (*s && isspace((unsigned char)*s))
        s++;
    char *e = s + strlen(s);
    while (e > s && isspace((unsigned char)e[-1]))
        e--;
    *e = '\0';
    return s;
}

void dk_config_init(dk_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->phone_port = DK_DEFAULT_PORT;
    cfg->window_ms = DK_DEFAULT_WINDOW_MS;
    cfg->tolerance_ms = DK_DEFAULT_TOLERANCE_MS;
    cfg->min_taps = DK_MIN_TAPS;
    cfg->max_taps = 8;
    cfg->response_grace_ms = DK_DEFAULT_RESPONSE_GRACE_MS;
    cfg->retransmit_ms = DK_DEFAULT_RETRANSMIT_MS;
    cfg->retries = DK_DEFAULT_RETRIES;
    cfg->max_extra_taps = DK_DEFAULT_MAX_EXTRA_TAPS;
    cfg->key_code = DK_DEFAULT_KEY_CODE;
    snprintf(cfg->prompt, sizeof(cfg->prompt), "%s",
             "\xf0\x9f\xa7\x90 Knock, Knock Who's There?");
    snprintf(cfg->allowed_services, sizeof(cfg->allowed_services), "%s",
             "sudo");
    cfg->debug = 0;
}

static int parse_u32(const char *s, uint32_t *out)
{
    if (!s || !*s)
        return -1;
    uint64_t v = 0;
    for (const char *p = s; *p; p++) {
        if (!isdigit((unsigned char)*p))
            return -1;
        v = v * 10 + (uint64_t)(*p - '0');
        if (v > UINT32_MAX)
            return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int parse_bool(const char *s, int *out)
{
    if (!s)
        return -1;
    if (strcasecmp(s, "1") == 0 || strcasecmp(s, "true") == 0 ||
        strcasecmp(s, "yes") == 0 || strcasecmp(s, "on") == 0) {
        *out = 1;
        return 0;
    }
    if (strcasecmp(s, "0") == 0 || strcasecmp(s, "false") == 0 ||
        strcasecmp(s, "no") == 0 || strcasecmp(s, "off") == 0) {
        *out = 0;
        return 0;
    }
    return -1;
}

static int parse_key_code(const char *s, uint32_t *out)
{
    if (parse_u32(s, out) == 0)
        return 0;
    static const struct {
        const char *name;
        uint32_t code;
    } keys[] = {
        { "KEY_LEFTCTRL", 29 },
        { "KEY_LEFTSHIFT", 42 },
        { "KEY_RIGHTSHIFT", 54 },
        { "KEY_LEFTALT", 56 },
        { "KEY_SPACE", 57 },
        { "KEY_F8", 66 },
        { "KEY_F9", 67 },
        { "KEY_F10", 68 },
        { "KEY_RIGHTCTRL", 97 },
        { "KEY_RIGHTALT", 100 },
        { "KEY_F11", 87 },
        { "KEY_F12", 88 },
        { "KEY_CAPSLOCK", 58 },
        { "KEY_TAB", 15 },
        { "KEY_ENTER", 28 },
    };
    for (size_t i = 0; i < sizeof(keys) / sizeof(keys[0]); i++) {
        if (strcasecmp(s, keys[i].name) == 0) {
            *out = keys[i].code;
            return 0;
        }
    }
    return -1;
}

int dk_config_set_option(dk_config_t *cfg, const char *key, const char *value,
                         char *err, size_t errlen)
{
    if (!cfg || !key || !value) {
        set_err(err, errlen, "invalid option");
        return -1;
    }
    uint32_t u = 0;

    if (strcmp(key, "phone_ip") == 0) {
        if (strlen(value) >= sizeof(cfg->phone_ip)) {
            set_err(err, errlen, "phone_ip is too long");
            return -1;
        }
        snprintf(cfg->phone_ip, sizeof(cfg->phone_ip), "%s", value);
    } else if (strcmp(key, "phone_port") == 0) {
        if (parse_u32(value, &u) != 0 || u == 0 || u > 65535) {
            set_err(err, errlen, "invalid phone_port '%s'", value);
            return -1;
        }
        cfg->phone_port = (uint16_t)u;
    } else if (strcmp(key, "public_key_file") == 0) {
        if (strlen(value) >= sizeof(cfg->public_key_file)) {
            set_err(err, errlen, "public_key_file path is too long");
            return -1;
        }
        snprintf(cfg->public_key_file, sizeof(cfg->public_key_file), "%s", value);
    } else if (strcmp(key, "public_key_b64") == 0) {
        if (strlen(value) >= sizeof(cfg->public_key_b64)) {
            set_err(err, errlen, "public_key_b64 is too long");
            return -1;
        }
        snprintf(cfg->public_key_b64, sizeof(cfg->public_key_b64), "%s", value);
    } else if (strcmp(key, "window_ms") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid window_ms '%s'", value);
            return -1;
        }
        cfg->window_ms = u;
    } else if (strcmp(key, "tolerance_ms") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid tolerance_ms '%s'", value);
            return -1;
        }
        cfg->tolerance_ms = u;
    } else if (strcmp(key, "min_taps") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid min_taps '%s'", value);
            return -1;
        }
        cfg->min_taps = u;
    } else if (strcmp(key, "max_taps") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid max_taps '%s'", value);
            return -1;
        }
        cfg->max_taps = u;
    } else if (strcmp(key, "response_grace_ms") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid response_grace_ms '%s'", value);
            return -1;
        }
        cfg->response_grace_ms = u;
    } else if (strcmp(key, "retransmit_ms") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid retransmit_ms '%s'", value);
            return -1;
        }
        cfg->retransmit_ms = u;
    } else if (strcmp(key, "retries") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid retries '%s'", value);
            return -1;
        }
        cfg->retries = u;
    } else if (strcmp(key, "max_extra_taps") == 0) {
        if (parse_u32(value, &u) != 0) {
            set_err(err, errlen, "invalid max_extra_taps '%s'", value);
            return -1;
        }
        cfg->max_extra_taps = u;
    } else if (strcmp(key, "key_code") == 0) {
        if (parse_key_code(value, &u) != 0) {
            set_err(err, errlen, "invalid key_code '%s'", value);
            return -1;
        }
        cfg->key_code = u;
    } else if (strcmp(key, "prompt") == 0) {
        if (!*value) {
            set_err(err, errlen, "prompt must not be empty");
            return -1;
        }
        if (strlen(value) >= sizeof(cfg->prompt)) {
            set_err(err, errlen, "prompt is too long");
            return -1;
        }
        for (const char *p = value; *p; p++) {
            if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7f ||
                *p == '#') {
                set_err(err, errlen,
                        "prompt must not contain control characters or '#'");
                return -1;
            }
        }
        snprintf(cfg->prompt, sizeof(cfg->prompt), "%s", value);
    } else if (strcmp(key, "debug") == 0) {
        int b = 0;
        if (parse_bool(value, &b) != 0) {
            set_err(err, errlen, "invalid debug value '%s'", value);
            return -1;
        }
        cfg->debug = b;
    } else if (strcmp(key, "allowed_users") == 0 ||
               strcmp(key, "allowed_services") == 0) {
        int is_users = strcmp(key, "allowed_users") == 0;
        char *dst = is_users ? cfg->allowed_users : cfg->allowed_services;
        size_t cap = is_users ? sizeof(cfg->allowed_users)
                              : sizeof(cfg->allowed_services);
        if (strlen(value) >= cap) {
            set_err(err, errlen, "%s list is too long", key);
            return -1;
        }
        for (const char *p = value; *p; p++) {
            if ((unsigned char)*p < 0x20 || (unsigned char)*p == 0x7f) {
                set_err(err, errlen, "%s contains control characters", key);
                return -1;
            }
        }
        snprintf(dst, cap, "%s", value);
    } else if (strcmp(key, "require_local_console") == 0) {
        int b = 0;
        if (parse_bool(value, &b) != 0) {
            set_err(err, errlen, "invalid require_local_console value '%s'",
                    value);
            return -1;
        }
        cfg->require_local_console = b;
    } else {
        set_err(err, errlen, "unknown option '%s'", key);
        return -1;
    }
    return 0;
}

static int open_trusted_config(const char *path, char *err, size_t errlen)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        set_err(err, errlen, "cannot open %s: %s", path, strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        set_err(err, errlen, "cannot stat %s: %s", path, strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        set_err(err, errlen, "%s is not a regular file", path);
        close(fd);
        return -1;
    }
    if (!((st.st_uid == 0) ||
          (geteuid() != 0 && st.st_uid == geteuid()))) {
        set_err(err, errlen,
                "%s must be owned by root (or the invoking user when not "
                "running as root)", path);
        close(fd);
        return -1;
    }
    if ((st.st_mode & 0022) != 0) {
        set_err(err, errlen, "%s must not be group/other-writable", path);
        close(fd);
        return -1;
    }
    return fd;
}

int dk_config_load_file(dk_config_t *cfg, const char *path, char *err,
                        size_t errlen)
{
    if (!cfg || !path) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    int cfd = open_trusted_config(path, err, errlen);
    if (cfd < 0)
        return -1;
    FILE *f = fdopen(cfd, "r");
    if (!f) {
        set_err(err, errlen, "cannot open %s: %s", path, strerror(errno));
        close(cfd);
        return -1;
    }

    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    unsigned long lineno = 0;
    int rc = 0;

    while ((n = getline(&line, &cap, f)) != -1) {
        lineno++;
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r'))
            line[--n] = '\0';
        char *p = trim(line);
        if (*p == '\0' || *p == '#')
            continue;
        char *eq = strchr(p, '=');
        if (!eq) {
            set_err(err, errlen, "%s:%lu: expected key = value", path, lineno);
            rc = -1;
            break;
        }
        *eq = '\0';
        char *key = trim(p);
        char *val = trim(eq + 1);

        /* Strip an inline comment introduced by whitespace + '#'. */
        for (char *q = val; *q; q++) {
            if (*q == '#' && (q == val || isspace((unsigned char)q[-1]))) {
                *q = '\0';
                break;
            }
        }
        val = trim(val);

        char oerr[128] = { 0 };
        if (*key == '\0' || *val == '\0') {
            set_err(err, errlen, "%s:%lu: empty key or value", path, lineno);
            rc = -1;
            break;
        }
        if (dk_config_set_option(cfg, key, val, oerr, sizeof(oerr)) != 0) {
            set_err(err, errlen, "%s:%lu: %s", path, lineno, oerr);
            rc = -1;
            break;
        }
    }
    if (ferror(f) && rc == 0) {
        set_err(err, errlen, "error reading %s: %s", path, strerror(errno));
        rc = -1;
    }
    free(line);
    fclose(f);
    if (rc != 0)
        return -1;
    return dk_config_validate(cfg, err, errlen);
}

int dk_config_name_allowed(const char *list, const char *name)
{
    if (!list || !*list)
        return 1;
    if (!name || !*name)
        return 0;
    const char *p = list;
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p))
            p++;
        size_t len = (size_t)(p - start);
        if (len == 1 && start[0] == '*')
            return 1;
        if (strlen(name) == len && memcmp(name, start, len) == 0)
            return 1;
    }
    return 0;
}

int dk_config_scope_allows(const dk_config_t *cfg, const char *user,
                           const char *service, const char *rhost)
{
    if (!cfg)
        return 0;
    if (cfg->allowed_users[0]) {
        if (!user || !dk_config_name_allowed(cfg->allowed_users, user))
            return 0;
    }
    if (cfg->allowed_services[0]) {
        if (!service || !dk_config_name_allowed(cfg->allowed_services, service))
            return 0;
    }
    if (cfg->require_local_console && rhost && *rhost)
        return 0;
    return 1;
}

int dk_config_validate(const dk_config_t *cfg, char *err, size_t errlen)
{
    if (!cfg) {
        set_err(err, errlen, "invalid configuration");
        return -1;
    }
    struct in_addr a4;
    struct in6_addr a6;
    if (inet_pton(AF_INET, cfg->phone_ip, &a4) != 1 &&
        inet_pton(AF_INET6, cfg->phone_ip, &a6) != 1) {
        set_err(err, errlen, "phone_ip must be a numeric IPv4/IPv6 address");
        return -1;
    }
    if (cfg->phone_port == 0) {
        set_err(err, errlen, "phone_port must be 1..65535");
        return -1;
    }
    int has_file = cfg->public_key_file[0] != '\0';
    int has_b64 = cfg->public_key_b64[0] != '\0';
    if (has_file == has_b64) {
        set_err(err, errlen,
                "set exactly one of public_key_file or public_key_b64");
        return -1;
    }
    if (cfg->window_ms < 500 || cfg->window_ms > 5000) {
        set_err(err, errlen, "window_ms must be 500..5000");
        return -1;
    }
    if (cfg->tolerance_ms > 1000) {
        set_err(err, errlen, "tolerance_ms must be 0..1000");
        return -1;
    }
    if (cfg->min_taps < DK_MIN_TAPS || cfg->min_taps > DK_MAX_TAPS) {
        set_err(err, errlen, "min_taps must be %d..%d", DK_MIN_TAPS, DK_MAX_TAPS);
        return -1;
    }
    if (cfg->max_taps < cfg->min_taps || cfg->max_taps > DK_MAX_TAPS) {
        set_err(err, errlen, "max_taps must be min_taps..%d", DK_MAX_TAPS);
        return -1;
    }
    if (cfg->response_grace_ms > 10000) {
        set_err(err, errlen, "response_grace_ms must be 0..10000");
        return -1;
    }
    if (cfg->retransmit_ms > 5000) {
        set_err(err, errlen, "retransmit_ms must be 0..5000");
        return -1;
    }
    if (cfg->retries > 5) {
        set_err(err, errlen, "retries must be 0..5");
        return -1;
    }
    if (cfg->max_extra_taps > DK_MAX_EXTRA_TAPS) {
        set_err(err, errlen, "max_extra_taps must be 0..%d", DK_MAX_EXTRA_TAPS);
        return -1;
    }
    if (cfg->key_code == 0 || cfg->key_code > 0x2ff) {
        set_err(err, errlen, "key_code must be a Linux input key code");
        return -1;
    }
    return 0;
}
