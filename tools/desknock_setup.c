/* desknock-setup — console setup helper for a new pam_desknock machine.
 *
 * Milestones 1-3: preflight/status, config + phone live test, PAM stack
 * planning/apply/backup/restore with a plain line-based console UI.
 */
#include "desknock/capture.h"
#include "desknock/config.h"
#include "desknock/crypto.h"
#include "desknock/desknock.h"
#include "desknock/log.h"
#include "desknock/session.h"

#include <arpa/inet.h>
#include <curses.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/evp.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define SETUP_DEFAULT_BACKUP_DIR "/var/lib/desknock/backups"
#define SETUP_MAX_FILE (1024U * 1024U)
#define SETUP_VERSION "0.1"

/* ------------------------------------------------------------------ */
/* small helpers                                                      */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} sbuf_t;

static int sb_reserve(sbuf_t *sb, size_t extra)
{
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap)
        return 0;
    size_t ncap = sb->cap ? sb->cap : 256;
    while (ncap < need)
        ncap *= 2;
    char *p = realloc(sb->data, ncap);
    if (!p)
        return -1;
    sb->data = p;
    sb->cap = ncap;
    return 0;
}

static int sb_append(sbuf_t *sb, const char *s, size_t n)
{
    if (sb_reserve(sb, n) != 0)
        return -1;
    memcpy(sb->data + sb->len, s, n);
    sb->len += n;
    sb->data[sb->len] = '\0';
    return 0;
}

static int sb_appendf(sbuf_t *sb, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    va_list ap2;
    va_copy(ap2, ap);
    int n = vsnprintf(NULL, 0, fmt, ap);
    va_end(ap);
    if (n < 0) {
        va_end(ap2);
        return -1;
    }
    if (sb_reserve(sb, (size_t)n) != 0) {
        va_end(ap2);
        return -1;
    }
    vsnprintf(sb->data + sb->len, (size_t)n + 1, fmt, ap2);
    va_end(ap2);
    sb->len += (size_t)n;
    return 0;
}

static void sb_free(sbuf_t *sb)
{
    free(sb->data);
    memset(sb, 0, sizeof(*sb));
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

static int read_file(const char *path, char **out, size_t *out_len)
{
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0)
        return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) ||
        (uint64_t)st.st_size > SETUP_MAX_FILE) {
        close(fd);
        errno = EINVAL;
        return -1;
    }
    size_t len = (size_t)st.st_size;
    char *buf = malloc(len + 1);
    if (!buf) {
        close(fd);
        errno = ENOMEM;
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            free(buf);
            close(fd);
            return -1;
        }
        if (n == 0)
            break;
        off += (size_t)n;
    }
    close(fd);
    buf[off] = '\0';
    *out = buf;
    if (out_len)
        *out_len = off;
    return 0;
}

static int mkdir_p(const char *path, mode_t mode)
{
    char tmp[PATH_MAX];
    if (!path || strlen(path) >= sizeof(tmp)) {
        errno = ENAMETOOLONG;
        return -1;
    }
    snprintf(tmp, sizeof(tmp), "%s", path);
    size_t len = strlen(tmp);
    while (len > 1 && tmp[len - 1] == '/')
        tmp[--len] = '\0';
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) != 0 && errno != EEXIST)
                return -1;
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) != 0 && errno != EEXIST)
        return -1;
    return 0;
}

static int write_atomic(const char *path, const char *data, size_t len,
                        mode_t mode, uid_t uid, gid_t gid, char *err,
                        size_t errlen)
{
    char tmpl[PATH_MAX];
    const char *slash = strrchr(path, '/');
    if (slash) {
        int n = snprintf(tmpl, sizeof(tmpl), "%.*s/.desknock.tmp.XXXXXX",
                         (int)(slash - path), path);
        if (n < 0 || (size_t)n >= sizeof(tmpl)) {
            snprintf(err, errlen, "path too long: %s", path);
            return -1;
        }
    } else {
        snprintf(tmpl, sizeof(tmpl), ".desknock.tmp.XXXXXX");
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        snprintf(err, errlen, "mkstemp for %s: %s", path, strerror(errno));
        return -1;
    }
    if (fchmod(fd, mode) != 0) {
        snprintf(err, errlen, "fchmod %s: %s", tmpl, strerror(errno));
        close(fd);
        unlink(tmpl);
        return -1;
    }
    if (geteuid() == 0 && fchown(fd, uid, gid) != 0) {
        snprintf(err, errlen, "fchown %s: %s", path, strerror(errno));
        close(fd);
        unlink(tmpl);
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            snprintf(err, errlen, "write %s: %s", path, strerror(errno));
            close(fd);
            unlink(tmpl);
            return -1;
        }
        off += (size_t)n;
    }
    if (fsync(fd) != 0) {
        snprintf(err, errlen, "fsync %s: %s", path, strerror(errno));
        close(fd);
        unlink(tmpl);
        return -1;
    }
    if (close(fd) != 0) {
        snprintf(err, errlen, "close %s: %s", path, strerror(errno));
        unlink(tmpl);
        return -1;
    }
    if (rename(tmpl, path) != 0) {
        snprintf(err, errlen, "rename %s: %s", path, strerror(errno));
        unlink(tmpl);
        return -1;
    }
    return 0;
}

static int prompt_line(const char *prompt, const char *def, char *out,
                       size_t cap)
{
    printf("%s", prompt);
    if (def && *def)
        printf(" [%s]", def);
    printf(": ");
    fflush(stdout);
    if (!fgets(out, (int)cap, stdin)) {
        printf("\n");
        return -1;
    }
    size_t n = strlen(out);
    while (n > 0 && (out[n - 1] == '\n' || out[n - 1] == '\r'))
        out[--n] = '\0';
    char *t = trim(out);
    if (t != out)
        memmove(out, t, strlen(t) + 1);
    if (out[0] == '\0' && def)
        snprintf(out, cap, "%s", def);
    return 0;
}

static int prompt_yesno(const char *question, int default_yes)
{
    char buf[32];
    for (;;) {
        if (prompt_line(question, default_yes ? "Y" : "N", buf,
                        sizeof(buf)) != 0)
            return -1;
        if (buf[0] == 'y' || buf[0] == 'Y' || strcasecmp(buf, "yes") == 0)
            return 1;
        if (buf[0] == 'n' || buf[0] == 'N' || strcasecmp(buf, "no") == 0)
            return 0;
        printf("Please answer y or n.\n");
    }
}

static int valid_numeric_ip(const char *s)
{
    struct in_addr a4;
    struct in6_addr a6;
    return inet_pton(AF_INET, s, &a4) == 1 ||
           inet_pton(AF_INET6, s, &a6) == 1;
}

static int contains_whitespace(const char *s)
{
    for (; *s; s++) {
        if (isspace((unsigned char)*s))
            return 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* preflight / status                                                 */

static const char *module_dirs[] = {
    "/usr/lib/security",
    "/lib/x86_64-linux-gnu/security",
    "/lib/security",
    "/usr/lib64/security",
};

static int find_pam_module(char *out, size_t cap)
{
    for (size_t i = 0; i < sizeof(module_dirs) / sizeof(module_dirs[0]); i++) {
        char path[PATH_MAX];
        snprintf(path, sizeof(path), "%s/pam_desknock.so", module_dirs[i]);
        if (access(path, R_OK) == 0) {
            snprintf(out, cap, "%s", path);
            return 0;
        }
    }
    return -1;
}

/* ------------------------------------------------------------------ */
/* PAM planner                                                        */

typedef struct {
    int is_auth;
    size_t auth_index;
    int have_success;
    size_t success_off; /* offset of digits in the line */
    size_t success_len;
    unsigned success_val;
    int is_unix;
} pam_line_info_t;

/* Parse a PAM line. Returns 1 if it is an auth line and fills info. */
static int parse_pam_line(const char *line, pam_line_info_t *info)
{
    memset(info, 0, sizeof(*info));
    const char *p = line;
    while (*p == ' ' || *p == '\t')
        p++;
    if (*p == '-')
        p++;
    if (strncmp(p, "auth", 4) != 0 || !isspace((unsigned char)p[4]))
        return 0;
    const char *auth_tok = p;
    (void)auth_tok;
    p += 4;
    while (*p == ' ' || *p == '\t')
        p++;
    const char *ctrl_start = p;
    const char *ctrl_end;
    if (*p == '[') {
        const char *rb = strchr(p, ']');
        if (!rb)
            return 0;
        ctrl_end = rb + 1;
        /* find "success=" inside the bracket */
        for (const char *q = p; q + 8 < ctrl_end; q++) {
            if (strncmp(q, "success=", 8) == 0) {
                const char *d = q + 8;
                const char *de = d;
                while (de < ctrl_end && isdigit((unsigned char)*de))
                    de++;
                if (de > d) {
                    unsigned long v = strtoul(d, NULL, 10);
                    info->have_success = 1;
                    info->success_val = (unsigned)v;
                    info->success_off = (size_t)(d - line);
                    info->success_len = (size_t)(de - d);
                }
                break;
            }
        }
    } else {
        while (*p && !isspace((unsigned char)*p))
            p++;
        ctrl_end = p;
    }
    if (ctrl_end == ctrl_start)
        return 0;
    p = ctrl_end;
    while (*p == ' ' || *p == '\t')
        p++;
    const char *mod_start = p;
    while (*p && !isspace((unsigned char)*p))
        p++;
    size_t mod_len = (size_t)(p - mod_start);
    info->is_auth = 1;
    if (mod_len == strlen("pam_unix.so") &&
        strncmp(mod_start, "pam_unix.so", mod_len) == 0)
        info->is_unix = 1;
    return 1;
}

static int path_has_pam_unix(const char *path)
{
    char *content = NULL;
    size_t len = 0;
    if (read_file(path, &content, &len) != 0)
        return 0;
    int found = 0;
    char *save = content;
    while (save < content + len) {
        char *nl = strchr(save, '\n');
        size_t ll = nl ? (size_t)(nl - save + 1) : strlen(save);
        char *line = malloc(ll + 1);
        if (!line)
            break;
        memcpy(line, save, ll);
        line[ll] = '\0';
        pam_line_info_t info;
        if (parse_pam_line(line, &info) && info.is_unix)
            found = 1;
        free(line);
        if (found || !nl)
            break;
        save = nl + 1;
    }
    free(content);
    return found;
}

static int detect_pam_target(const char *explicit_path, char *out, size_t cap,
                             int *found)
{
    if (explicit_path) {
        snprintf(out, cap, "%s", explicit_path);
        *found = 1;
        return 0;
    }
    const char *cands[] = {
        "/etc/pam.d/system-auth",
        "/etc/pam.d/common-auth",
    };
    for (size_t i = 0; i < sizeof(cands) / sizeof(cands[0]); i++) {
        if (access(cands[i], R_OK) == 0 && path_has_pam_unix(cands[i])) {
            snprintf(out, cap, "%s", cands[i]);
            *found = 1;
            return 0;
        }
    }
    *found = 0;
    return -1;
}

typedef struct {
    char display_path[PATH_MAX];
    char target_path[PATH_MAX];
    int already_configured;
    int changed;
    char *new_content;
    size_t new_len;
    char *preview;
} pam_plan_t;

static void pam_plan_free(pam_plan_t *p)
{
    free(p->new_content);
    free(p->preview);
    memset(p, 0, sizeof(*p));
}

static char *replace_digits(const char *line, size_t off, size_t len,
                            unsigned value)
{
    char num[32];
    snprintf(num, sizeof(num), "%u", value);
    size_t new_len = strlen(line) - len + strlen(num) + 1;
    char *out = malloc(new_len);
    if (!out)
        return NULL;
    memcpy(out, line, off);
    strcpy(out + off, num);
    strcat(out, line + off + len);
    return out;
}

static int build_pam_plan(const char *pam_path, const char *conf_path,
                          pam_plan_t *plan, char *err, size_t errlen)
{
    memset(plan, 0, sizeof(*plan));
    snprintf(plan->display_path, sizeof(plan->display_path), "%s", pam_path);
    char resolved[PATH_MAX];
    if (realpath(pam_path, resolved) != NULL)
        snprintf(plan->target_path, sizeof(plan->target_path), "%s", resolved);
    else
        snprintf(plan->target_path, sizeof(plan->target_path), "%s", pam_path);

    char *content = NULL;
    size_t len = 0;
    if (read_file(plan->target_path, &content, &len) != 0) {
        snprintf(err, errlen, "cannot read %.200s: %s", plan->target_path,
                 strerror(errno));
        return -1;
    }

    /* split into lines preserving newlines */
    size_t cap = 64, nlines = 0;
    char **lines = malloc(cap * sizeof(*lines));
    if (!lines) {
        free(content);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    const char *p = content;
    while ((size_t)(p - content) < len) {
        size_t consumed = (size_t)(p - content);
        size_t remain = len - consumed;
        const char *nl = memchr(p, '\n', remain);
        size_t ll = nl ? (size_t)(nl - p + 1) : remain;
        if (nlines == cap) {
            cap *= 2;
            char **tmp = realloc(lines, cap * sizeof(*lines));
            if (!tmp) {
                for (size_t i = 0; i < nlines; i++)
                    free(lines[i]);
                free(lines);
                free(content);
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            lines = tmp;
        }
        lines[nlines] = malloc(ll + 1);
        if (!lines[nlines]) {
            for (size_t i = 0; i < nlines; i++)
                free(lines[i]);
            free(lines);
            free(content);
            snprintf(err, errlen, "out of memory");
            return -1;
        }
        memcpy(lines[nlines], p, ll);
        lines[nlines][ll] = '\0';
        nlines++;
        p += ll;
    }
    free(content);

    pam_line_info_t *infos = calloc(nlines ? nlines : 1, sizeof(*infos));
    if (!infos) {
        for (size_t i = 0; i < nlines; i++)
            free(lines[i]);
        free(lines);
        snprintf(err, errlen, "out of memory");
        return -1;
    }

    int already = 0;
    unsigned auth_count = 0;
    ssize_t unix_line = -1;
    for (size_t i = 0; i < nlines; i++) {
        if (strstr(lines[i], "pam_desknock.so"))
            already = 1;
        if (parse_pam_line(lines[i], &infos[i])) {
            infos[i].auth_index = auth_count++;
            if (infos[i].is_unix && unix_line < 0)
                unix_line = (ssize_t)i;
        }
    }

    if (already) {
        plan->already_configured = 1;
        plan->changed = 0;
        for (size_t i = 0; i < nlines; i++)
            free(lines[i]);
        free(lines);
        free(infos);
        return 0;
    }
    if (unix_line < 0) {
        snprintf(err, errlen,
                 "no 'auth ... pam_unix.so' line found in %.200s; edit PAM manually",
                 plan->target_path);
        for (size_t i = 0; i < nlines; i++)
            free(lines[i]);
        free(lines);
        free(infos);
        return -1;
    }
    if (contains_whitespace(conf_path)) {
        snprintf(err, errlen, "config path must not contain whitespace");
        for (size_t i = 0; i < nlines; i++)
            free(lines[i]);
        free(lines);
        free(infos);
        return -1;
    }

    size_t u = (size_t)unix_line;
    unsigned unix_auth_idx = infos[u].auth_index;
    unsigned unix_skip = infos[u].have_success ? infos[u].success_val : 0;
    unsigned desk_skip = unix_skip + 1;

    unsigned char *increment = calloc(nlines ? nlines : 1, 1);
    if (!increment) {
        for (size_t i = 0; i < nlines; i++)
            free(lines[i]);
        free(lines);
        free(infos);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    for (size_t i = 0; i < u; i++) {
        if (infos[i].is_auth && infos[i].have_success) {
            if (infos[i].auth_index + infos[i].success_val >= unix_auth_idx)
                increment[i] = 1;
        }
    }

    char desk_line[PATH_MAX + 128];
    snprintf(desk_line, sizeof(desk_line),
             "auth       [success=%u default=ignore]  pam_desknock.so      conf=%s\n",
             desk_skip, conf_path);

    sbuf_t out = { 0 };
    sbuf_t preview = { 0 };
    for (size_t i = 0; i < nlines; i++) {
        if (i == u) {
            sb_append(&out, desk_line, strlen(desk_line));
            sb_appendf(&preview, "+%s", desk_line);
        }
        if (increment[i]) {
            char *mod = replace_digits(lines[i], infos[i].success_off,
                                       infos[i].success_len,
                                       infos[i].success_val + 1);
            if (!mod) {
                free(increment);
                for (size_t k = 0; k < nlines; k++)
                    free(lines[k]);
                free(lines);
                free(infos);
                sb_free(&out);
                sb_free(&preview);
                snprintf(err, errlen, "out of memory");
                return -1;
            }
            sb_append(&out, mod, strlen(mod));
            sb_appendf(&preview, "-%s+%s", lines[i], mod);
            free(mod);
        } else {
            sb_append(&out, lines[i], strlen(lines[i]));
        }
        if (infos[i].is_auth && !increment[i])
            sb_appendf(&preview, " %s", lines[i]);
        else if (infos[i].is_auth && increment[i]) {
            /* the +/- lines were already added */
        }
    }

    plan->new_content = out.data ? out.data : strdup("");
    plan->new_len = out.len;
    plan->preview = preview.data ? preview.data : strdup("");
    plan->changed = 1;

    free(increment);
    for (size_t i = 0; i < nlines; i++)
        free(lines[i]);
    free(lines);
    free(infos);
    return 0;
}

/* ------------------------------------------------------------------ */
/* backup / restore                                                   */

typedef struct {
    char pam_path[PATH_MAX];
    int pam_existed;
    mode_t pam_mode;
    uid_t pam_uid;
    gid_t pam_gid;
    char config_path[PATH_MAX];
    int config_existed;
    mode_t config_mode;
    uid_t config_uid;
    gid_t config_gid;
    char dir[PATH_MAX];
} backup_info_t;

static int copy_file_bytes(const char *src, const char *dst, char *err,
                           size_t errlen)
{
    char *data = NULL;
    size_t len = 0;
    if (read_file(src, &data, &len) != 0) {
        snprintf(err, errlen, "read %s: %s", src, strerror(errno));
        return -1;
    }
    int rc = write_atomic(dst, data, len, 0600, geteuid(), getegid(), err,
                          errlen);
    free(data);
    return rc;
}

static int create_backup(const char *backup_root, const char *pam_path,
                         const char *config_path, backup_info_t *info,
                         char *err, size_t errlen)
{
    memset(info, 0, sizeof(*info));
    if (mkdir_p(backup_root, 0700) != 0) {
        snprintf(err, errlen, "cannot create backup dir %s: %s", backup_root,
                 strerror(errno));
        return -1;
    }
    time_t now = time(NULL);
    struct tm tmv;
    localtime_r(&now, &tmv);
    char ts[64];
    strftime(ts, sizeof(ts), "%Y%m%d-%H%M%S", &tmv);
    char dir[PATH_MAX];
    for (int attempt = 0; attempt < 100; attempt++) {
        if (attempt == 0)
            snprintf(dir, sizeof(dir), "%s/%s", backup_root, ts);
        else
            snprintf(dir, sizeof(dir), "%s/%s-%d", backup_root, ts, attempt);
        if (mkdir(dir, 0700) == 0)
            break;
        if (errno != EEXIST) {
            snprintf(err, errlen, "cannot create %.200s: %s", dir,
                     strerror(errno));
            return -1;
        }
        if (attempt == 99) {
            snprintf(err, errlen, "cannot allocate backup directory");
            return -1;
        }
    }
    snprintf(info->dir, sizeof(info->dir), "%s", dir);

    snprintf(info->pam_path, sizeof(info->pam_path), "%s", pam_path);
    struct stat st;
    if (stat(pam_path, &st) == 0) {
        info->pam_existed = 1;
        info->pam_mode = st.st_mode & 07777;
        info->pam_uid = st.st_uid;
        info->pam_gid = st.st_gid;
        char dst[PATH_MAX + 32];
        snprintf(dst, sizeof(dst), "%s/pam.bak", dir);
        if (copy_file_bytes(pam_path, dst, err, errlen) != 0)
            return -1;
    }
    snprintf(info->config_path, sizeof(info->config_path), "%s", config_path);
    if (stat(config_path, &st) == 0) {
        info->config_existed = 1;
        info->config_mode = st.st_mode & 07777;
        info->config_uid = st.st_uid;
        info->config_gid = st.st_gid;
        char dst[PATH_MAX + 32];
        snprintf(dst, sizeof(dst), "%s/config.bak", dir);
        if (copy_file_bytes(config_path, dst, err, errlen) != 0)
            return -1;
    }

    sbuf_t meta = { 0 };
    sb_appendf(&meta,
               "pam_path=%s\npam_existed=%d\npam_mode=%04o\npam_uid=%u\npam_gid=%u\n"
               "config_path=%s\nconfig_existed=%d\nconfig_mode=%04o\nconfig_uid=%u\nconfig_gid=%u\n",
               info->pam_path, info->pam_existed, (unsigned)info->pam_mode,
               (unsigned)info->pam_uid, (unsigned)info->pam_gid,
               info->config_path, info->config_existed,
               (unsigned)info->config_mode, (unsigned)info->config_uid,
               (unsigned)info->config_gid);
    char meta_path[PATH_MAX + 16];
    snprintf(meta_path, sizeof(meta_path), "%s/meta", dir);
    int rc = write_atomic(meta_path, meta.data ? meta.data : "", meta.len,
                          0600, geteuid(), getegid(), err, errlen);
    sb_free(&meta);
    if (rc != 0)
        return -1;

    const char *base = strrchr(dir, '/');
    base = base ? base + 1 : dir;
    char latest_path[PATH_MAX];
    snprintf(latest_path, sizeof(latest_path), "%s/LATEST", backup_root);
    char latest_val[PATH_MAX];
    int n = snprintf(latest_val, sizeof(latest_val), "%s\n", base);
    if (write_atomic(latest_path, latest_val, (size_t)n, 0644, geteuid(),
                     getegid(), err, errlen) != 0)
        return -1;
    return 0;
}

static int restore_backup_dir(const char *backup_root, char *err,
                              size_t errlen)
{
    char latest_path[PATH_MAX];
    snprintf(latest_path, sizeof(latest_path), "%s/LATEST", backup_root);
    char *latest = NULL;
    size_t llen = 0;
    if (read_file(latest_path, &latest, &llen) != 0) {
        snprintf(err, errlen, "no backup found in %s: %s", backup_root,
                 strerror(errno));
        return -1;
    }
    char *name = trim(latest);
    if (!*name || strchr(name, '/') != NULL || strcmp(name, "..") == 0) {
        snprintf(err, errlen, "invalid backup pointer");
        free(latest);
        return -1;
    }
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/%s", backup_root, name);
    char meta_path[PATH_MAX + 16];
    snprintf(meta_path, sizeof(meta_path), "%s/meta", dir);
    char *meta = NULL;
    size_t mlen = 0;
    if (read_file(meta_path, &meta, &mlen) != 0) {
        snprintf(err, errlen, "cannot read %s: %s", meta_path, strerror(errno));
        free(latest);
        return -1;
    }

    backup_info_t info;
    memset(&info, 0, sizeof(info));
    snprintf(info.dir, sizeof(info.dir), "%s", dir);
    char *save = meta;
    while (save && *save) {
        char *nl = strchr(save, '\n');
        if (nl)
            *nl = '\0';
        char *v = strchr(save, '=');
        if (v) {
            *v++ = '\0';
            if (strcmp(save, "pam_path") == 0)
                snprintf(info.pam_path, sizeof(info.pam_path), "%s", v);
            else if (strcmp(save, "pam_existed") == 0)
                info.pam_existed = atoi(v);
            else if (strcmp(save, "pam_mode") == 0)
                info.pam_mode = (mode_t)strtoul(v, NULL, 8);
            else if (strcmp(save, "pam_uid") == 0)
                info.pam_uid = (uid_t)strtoul(v, NULL, 10);
            else if (strcmp(save, "pam_gid") == 0)
                info.pam_gid = (gid_t)strtoul(v, NULL, 10);
            else if (strcmp(save, "config_path") == 0)
                snprintf(info.config_path, sizeof(info.config_path), "%s", v);
            else if (strcmp(save, "config_existed") == 0)
                info.config_existed = atoi(v);
            else if (strcmp(save, "config_mode") == 0)
                info.config_mode = (mode_t)strtoul(v, NULL, 8);
            else if (strcmp(save, "config_uid") == 0)
                info.config_uid = (uid_t)strtoul(v, NULL, 10);
            else if (strcmp(save, "config_gid") == 0)
                info.config_gid = (gid_t)strtoul(v, NULL, 10);
        }
        save = nl ? nl + 1 : NULL;
    }
    free(meta);

    int rc = 0;
    /* restore config first then PAM */
    if (info.config_path[0]) {
        if (info.config_existed) {
            char src[PATH_MAX];
            snprintf(src, sizeof(src), "%s/config.bak", dir);
            char *data = NULL;
            size_t len = 0;
            if (read_file(src, &data, &len) != 0 ||
                write_atomic(info.config_path, data, len, info.config_mode,
                             info.config_uid, info.config_gid, err,
                             errlen) != 0) {
                if (!err[0])
                    snprintf(err, errlen, "cannot restore %s", info.config_path);
                rc = -1;
            } else {
                printf("Restored %s\n", info.config_path);
            }
            free(data);
        } else {
            if (unlink(info.config_path) == 0 || errno == ENOENT)
                printf("Removed %s (did not exist before setup)\n",
                       info.config_path);
            else {
                snprintf(err, errlen, "cannot remove %s: %s", info.config_path,
                         strerror(errno));
                rc = -1;
            }
        }
    }
    if (rc == 0 && info.pam_path[0] && info.pam_existed) {
        char src[PATH_MAX];
        snprintf(src, sizeof(src), "%s/pam.bak", dir);
        char *data = NULL;
        size_t len = 0;
        if (read_file(src, &data, &len) != 0 ||
            write_atomic(info.pam_path, data, len, info.pam_mode,
                         info.pam_uid, info.pam_gid, err, errlen) != 0) {
            if (!err[0])
                snprintf(err, errlen, "cannot restore %s", info.pam_path);
            rc = -1;
        } else {
            printf("Restored %s\n", info.pam_path);
        }
        free(data);
    }
    free(latest);
    return rc;
}

/* ------------------------------------------------------------------ */
/* config write / validation                                          */

static int validate_pubkey(const dk_config_t *cfg, char *err, size_t errlen)
{
    EVP_PKEY *key = NULL;
    if (dk_pubkey_load(cfg, &key, err, errlen) != 0)
        return -1;
    EVP_PKEY_free(key);
    return 0;
}

static int write_config_text(const dk_config_t *cfg, sbuf_t *out)
{
    sb_appendf(out, "# pam_desknock configuration (written by desknock-setup)\n");
    sb_appendf(out, "phone_ip = %s\n", cfg->phone_ip);
    sb_appendf(out, "phone_port = %u\n", (unsigned)cfg->phone_port);
    if (cfg->public_key_b64[0])
        sb_appendf(out, "public_key_b64 = %s\n", cfg->public_key_b64);
    else
        sb_appendf(out, "public_key_file = %s\n", cfg->public_key_file);
    sb_appendf(out, "window_ms = %u\n", (unsigned)cfg->window_ms);
    sb_appendf(out, "tolerance_ms = %u\n", (unsigned)cfg->tolerance_ms);
    sb_appendf(out, "min_taps = %u\n", (unsigned)cfg->min_taps);
    sb_appendf(out, "max_taps = %u\n", (unsigned)cfg->max_taps);
    sb_appendf(out, "max_extra_taps = %u\n", (unsigned)cfg->max_extra_taps);
    sb_appendf(out, "response_grace_ms = %u\n",
               (unsigned)cfg->response_grace_ms);
    sb_appendf(out, "retransmit_ms = %u\n", (unsigned)cfg->retransmit_ms);
    sb_appendf(out, "retries = %u\n", (unsigned)cfg->retries);
    sb_appendf(out, "key_code = %u\n", (unsigned)cfg->key_code);
    sb_appendf(out, "debug = %s\n", cfg->debug ? "true" : "false");
    return 0;
}

/* ------------------------------------------------------------------ */
/* live test                                                          */

static void print_delta_line(const char *label, const uint32_t *d, size_t n)
{
    printf("%s [", label);
    for (size_t i = 0; i < n; i++)
        printf("%s%u", i ? "," : "", d[i]);
    printf("]");
}

static int run_live_test(const dk_config_t *cfg)
{
    printf("\nLive tap test: sending challenge to %s:%u (window %u ms)...\n",
           cfg->phone_ip, (unsigned)cfg->phone_port,
           (unsigned)cfg->window_ms);
    printf("Tap %s 4-5 times firmly on the desk now (~200 ms apart).\n",
           cfg->key_code == DK_DEFAULT_KEY_CODE ? "Right Ctrl" : "the configured key");
    fflush(stdout);
    dk_capture_t *cap = dk_capture_create(cfg->key_code);
    if (!cap) {
        printf("[FAIL] out of memory\n");
        return -1;
    }
    int ndev = dk_capture_open_devices(cap, cfg->debug);
    if (ndev <= 0) {
        printf("[FAIL] no readable /dev/input/event* devices support key_code %u\n",
               (unsigned)cfg->key_code);
        dk_capture_free(cap);
        return -1;
    }
    dk_session_result_t res;
    if (dk_session_run(cfg, cap, &res, cfg->debug) != 0) {
        printf("[FAIL] internal session error\n");
        dk_capture_free(cap);
        return -1;
    }
    dk_capture_free(cap);
    printf("Linux deltas: ");
    print_delta_line("", res.linux_deltas, res.linux_count);
    printf("\nPhone deltas: ");
    print_delta_line("", res.phone_deltas, res.phone_count);
    printf("\nResult: %s — %s\n",
           res.status == DK_OK ? "PASS" : "FAIL", res.detail);
    if (res.status != DK_OK && res.worst_diff_ms)
        printf("Worst interval difference: %u ms (tolerance %u ms)\n",
               res.worst_diff_ms, (unsigned)cfg->tolerance_ms);
    return res.status == DK_OK ? 0 : 1;
}


/* ------------------------------------------------------------------ */
/* ncurses / line UI layer                                            */

typedef struct {
    int active;
    int no_tui;
    int colors;
} ui_state_t;

static ui_state_t g_ui;

enum {
    PAIR_OK = 1,
    PAIR_FAIL = 2,
    PAIR_WARN = 3,
    PAIR_TITLE = 4,
};

static void ui_log_silent(int level, const char *msg)
{
    (void)level;
    (void)msg;
}

static void ui_shutdown(void)
{
    if (g_ui.active) {
        g_ui.active = 0;
        curs_set(0);
        endwin();
    }
}

static void ui_signal_handler(int sig)
{
    ui_shutdown();
    _exit(128 + sig);
}

static int ui_start(void)
{
    if (g_ui.no_tui || !isatty(STDIN_FILENO) || !isatty(STDOUT_FILENO))
        return 0;
    const char *term = getenv("TERM");
    if (!term || strcmp(term, "dumb") == 0)
        return 0;
    if (!initscr()) {
        fprintf(stderr, "cannot initialize ncurses; falling back to line mode\n");
        return 0;
    }
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    if (has_colors()) {
        start_color();
#if defined(NCURSES_VERSION)
        use_default_colors();
        init_pair(PAIR_OK, COLOR_GREEN, -1);
        init_pair(PAIR_FAIL, COLOR_RED, -1);
        init_pair(PAIR_WARN, COLOR_YELLOW, -1);
        init_pair(PAIR_TITLE, COLOR_CYAN, -1);
        g_ui.colors = 1;
#else
        init_pair(PAIR_OK, COLOR_GREEN, COLOR_BLACK);
        init_pair(PAIR_FAIL, COLOR_RED, COLOR_BLACK);
        init_pair(PAIR_WARN, COLOR_YELLOW, COLOR_BLACK);
        init_pair(PAIR_TITLE, COLOR_CYAN, COLOR_BLACK);
        g_ui.colors = 1;
#endif
    }
    g_ui.active = 1;
    dk_log_set_handler(ui_log_silent);
    atexit(ui_shutdown);
    signal(SIGINT, ui_signal_handler);
    signal(SIGTERM, ui_signal_handler);
    return 0;
}

static attr_t ui_pair_attr(int pair)
{
    if (!g_ui.colors)
        return 0;
    return COLOR_PAIR(pair);
}

static int tui_ensure_size(void)
{
    for (;;) {
        if (LINES >= 20 && COLS >= 70)
            return 0;
        erase();
        attron(A_BOLD);
        mvprintw(LINES / 2, 0, "Terminal too small (need at least 70x20). Resize, or press q to quit.");
        attroff(A_BOLD);
        refresh();
        int ch = getch();
        if (ch == 'q' || ch == 'Q' || ch == 27)
            return -1;
        if (ch == KEY_RESIZE)
            continue;
    }
}

static void tui_header(const char *title)
{
    attron(ui_pair_attr(PAIR_TITLE) | A_BOLD);
    mvhline(0, 0, ' ', COLS);
    mvprintw(0, 1, "DeskKnock Setup — %s", title);
    attroff(ui_pair_attr(PAIR_TITLE) | A_BOLD);
}

static void tui_footer(const char *hint)
{
    attron(A_REVERSE);
    mvhline(LINES - 1, 0, ' ', COLS);
    mvprintw(LINES - 1, 1, "%s", hint);
    attroff(A_REVERSE);
}

static attr_t tui_line_attr(const char *line)
{
    if (line[0] == '+')
        return ui_pair_attr(PAIR_OK);
    if (line[0] == '-')
        return ui_pair_attr(PAIR_FAIL);
    if (strstr(line, "[OK]"))
        return ui_pair_attr(PAIR_OK);
    if (strstr(line, "[WARN]"))
        return ui_pair_attr(PAIR_WARN);
    if (strstr(line, "[FAIL]"))
        return ui_pair_attr(PAIR_FAIL);
    return 0;
}

/* Wrap text into display lines of at most width columns. */
static int wrap_text_lines(const char *body, int width, char ***out,
                           size_t *out_n)
{
    if (width < 10)
        width = 10;
    size_t cap = 32, n = 0;
    char **arr = malloc(cap * sizeof(*arr));
    if (!arr)
        return -1;
    const char *p = body ? body : "";
    while (*p) {
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        if (len == 0) {
            if (n == cap) {
                cap *= 2;
                char **tmp = realloc(arr, cap * sizeof(*arr));
                if (!tmp) goto fail;
                arr = tmp;
            }
            arr[n] = strdup("");
            if (!arr[n]) goto fail;
            n++;
            if (!nl)
                break;
            p = nl + 1;
            continue;
        }
        size_t off = 0;
        while (off < len) {
            size_t chunk = len - off;
            if (chunk > (size_t)width)
                chunk = (size_t)width;
            if (n == cap) {
                cap *= 2;
                char **tmp = realloc(arr, cap * sizeof(*arr));
                if (!tmp) goto fail;
                arr = tmp;
            }
            arr[n] = malloc(chunk + 1);
            if (!arr[n]) goto fail;
            memcpy(arr[n], p + off, chunk);
            arr[n][chunk] = '\0';
            n++;
            off += chunk;
        }
        if (!nl)
            break;
        p = nl + 1;
    }
    *out = arr;
    *out_n = n;
    return 0;
fail:
    for (size_t i = 0; i < n; i++)
        free(arr[i]);
    free(arr);
    return -1;
}

static int tui_info(const char *title, const char *body, const char *hint,
                    int allow_quit)
{
    int scroll = 0;
    keypad(stdscr, TRUE);
    for (;;) {
        if (tui_ensure_size() != 0)
            return -1;
        char **lines = NULL;
        size_t n = 0;
        if (wrap_text_lines(body, COLS - 4, &lines, &n) != 0)
            return -1;
        int rows = LINES - 3;
        if (rows < 1)
            rows = 1;
        int max_scroll = n > (size_t)rows ? (int)n - rows : 0;
        if (scroll > max_scroll)
            scroll = max_scroll;
        if (scroll < 0)
            scroll = 0;

        erase();
        tui_header(title);
        for (int r = 0; r < rows; r++) {
            size_t idx = (size_t)(scroll + r);
            if (idx >= n)
                break;
            attr_t at = tui_line_attr(lines[idx]);
            if (at)
                attron(at);
            mvprintw(2 + r, 2, "%s", lines[idx]);
            if (at)
                attroff(at);
        }
        char foot[256];
        if (n > (size_t)rows)
            snprintf(foot, sizeof(foot),
                     "%s  |  Up/Down or PgUp/PgDn: scroll  Enter: OK%s",
                     hint, allow_quit ? "  q: cancel" : "");
        else
            snprintf(foot, sizeof(foot), "%s%s", hint,
                     allow_quit ? "  |  q: cancel" : "");
        tui_footer(foot);
        refresh();

        for (size_t i = 0; i < n; i++)
            free(lines[i]);
        free(lines);

        int ch = getch();
        if (ch == KEY_UP || ch == 'k') {
            scroll--;
        } else if (ch == KEY_DOWN || ch == 'j') {
            scroll++;
        } else if (ch == KEY_PPAGE) {
            scroll -= rows;
        } else if (ch == KEY_NPAGE || ch == ' ') {
            scroll += rows;
        } else if (ch == KEY_HOME || ch == 'g') {
            scroll = 0;
        } else if (ch == KEY_END || ch == 'G') {
            scroll = max_scroll;
        } else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
            return 0;
        } else if (ch == 'q' || ch == 'Q' || ch == 27) {
            if (allow_quit)
                return -1;
            return 0;
        }
    }
}

static int ui_show_info(const char *title, const char *body, const char *hint,
                        int allow_quit)
{
    if (g_ui.active)
        return tui_info(title, body, hint, allow_quit);
    fputs(body, stdout);
    if (body[0] && body[strlen(body) - 1] != '\n')
        putchar('\n');
    return 0;
}

static void ui_error_msg(const char *fmt, ...)
{
    char buf[1024];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);
    if (g_ui.active) {
        char msg[1200];
        snprintf(msg, sizeof(msg), "%s\n", buf);
        tui_info("Error", msg, "Enter: OK", 0);
    } else {
        fprintf(stderr, "%s\n", buf);
    }
}

static int tui_input_dialog(const char *title, const char *label,
                            const char *def, const char *help, char *out,
                            size_t cap)
{
    char buf[2048];
    snprintf(buf, sizeof(buf), "%s", def ? def : "");
    size_t len = strlen(buf);
    size_t cursor = len;
    size_t view = 0;
    int help_lines = 0;
    if (help) {
        for (const char *p = help; *p; p++)
            if (*p == '\n')
                help_lines++;
        help_lines++;
    }
    for (;;) {
        if (tui_ensure_size() != 0)
            return -1;
        int w = COLS - 4;
        if (w > 110)
            w = 110;
        if (w < 40)
            w = COLS - 2;
        int h = 8 + help_lines;
        if (h > LINES - 2)
            h = LINES - 2;
        int y = (LINES - h) / 2;
        int x = (COLS - w) / 2;
        WINDOW *win = newwin(h, w, y, x);
        if (!win)
            return -1;
        keypad(win, TRUE);
        curs_set(1);

        werase(win);
        box(win, 0, 0);
        wattron(win, A_BOLD);
        mvwprintw(win, 1, 2, "%s", title);
        wattroff(win, A_BOLD);
        mvwprintw(win, 3, 2, "%s", label);
        if (help) {
            char *hc = strdup(help);
            if (hc) {
                int row = 4;
                char *save = hc;
                while (save && *save && row < h - 4) {
                    char *nl = strchr(save, '\n');
                    if (nl)
                        *nl = '\0';
                    mvwaddnstr(win, row++, 2, save, w - 4);
                    save = nl ? nl + 1 : NULL;
                }
                free(hc);
            }
        }
        int field_row = h - 3;
        int field_w = w - 4;
        if (field_w < 1)
            field_w = 1;
        if (cursor < view)
            view = cursor;
        if (cursor >= view + (size_t)field_w)
            view = cursor - (size_t)field_w + 1;
        if (view > len)
            view = 0;
        mvwprintw(win, field_row, 1, " ");
        mvwaddnstr(win, field_row, 2, buf + view, field_w);
        for (int i = (int)(len > view ? (len - view < (size_t)field_w
                                              ? len - view
                                              : (size_t)field_w)
                                       : 0);
             i < field_w; i++)
            mvwaddch(win, field_row, 2 + i, ' ');
        mvwprintw(win, h - 1, 2,
                  "Enter: OK  Esc: Cancel  Ctrl-U: clear  ←/→: move cursor");
        wmove(win, field_row,
              2 + (int)(cursor >= view ? cursor - view : 0));
        wrefresh(win);

        int ch = wgetch(win);
        if (ch == 27) {
            delwin(win);
            curs_set(0);
            return -1;
        }
        if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
            snprintf(out, cap, "%s", buf);
            delwin(win);
            curs_set(0);
            return 0;
        }
        if (ch == KEY_RESIZE) {
            delwin(win);
            curs_set(0);
            continue;
        }
        if (ch == KEY_BACKSPACE || ch == 127 || ch == 8) {
            if (cursor > 0) {
                memmove(buf + cursor - 1, buf + cursor, len - cursor + 1);
                len--;
                cursor--;
            }
            continue;
        }
        if (ch == KEY_DC) {
            if (cursor < len) {
                memmove(buf + cursor, buf + cursor + 1, len - cursor);
                len--;
            }
            continue;
        }
        if (ch == KEY_LEFT) {
            if (cursor > 0)
                cursor--;
            continue;
        }
        if (ch == KEY_RIGHT) {
            if (cursor < len)
                cursor++;
            continue;
        }
        if (ch == KEY_HOME) {
            cursor = 0;
            continue;
        }
        if (ch == KEY_END) {
            cursor = len;
            continue;
        }
        if (ch == 21) { /* Ctrl-U */
            buf[0] = '\0';
            len = 0;
            cursor = 0;
            view = 0;
            continue;
        }
        if (ch >= 32 && ch < 256 && len + 1 < cap) {
            if (len + 1 >= sizeof(buf))
                continue;
            memmove(buf + cursor + 1, buf + cursor, len - cursor + 1);
            buf[cursor++] = (char)ch;
            len++;
        }
    }
}

static int ui_input(const char *title, const char *label, const char *def,
                    const char *help, char *out, size_t cap)
{
    if (g_ui.active)
        return tui_input_dialog(title, label, def, help, out, cap);
    return prompt_line(label, def, out, cap);
}

static int tui_yesno(const char *title, const char *question, int default_yes)
{
    int sel = default_yes ? 0 : 1;
    for (;;) {
        if (tui_ensure_size() != 0)
            return -1;
        int w = COLS - 4;
        if (w > 78)
            w = 78;
        int h = 9;
        int y = (LINES - h) / 2;
        int x = (COLS - w) / 2;
        WINDOW *win = newwin(h, w, y, x);
        if (!win)
            return -1;
        keypad(win, TRUE);
        werase(win);
        box(win, 0, 0);
        wattron(win, A_BOLD);
        mvwprintw(win, 1, 2, "%s", title);
        wattroff(win, A_BOLD);
        char **ql = NULL;
        size_t qn = 0;
        if (wrap_text_lines(question, w - 4, &ql, &qn) != 0) {
            delwin(win);
            return -1;
        }
        for (size_t i = 0; i < qn && (int)i < 3; i++)
            mvwprintw(win, 3 + (int)i, 2, "%s", ql[i]);
        for (size_t i = 0; i < qn; i++)
            free(ql[i]);
        free(ql);
        int by = h - 3;
        int bx = w / 2 - 10;
        if (sel == 0) {
            wattron(win, A_REVERSE);
            mvwprintw(win, by, bx, " [ Yes ] ");
            wattroff(win, A_REVERSE);
            mvwprintw(win, by, bx + 12, " [ No ] ");
        } else {
            mvwprintw(win, by, bx, " [ Yes ] ");
            wattron(win, A_REVERSE);
            mvwprintw(win, by, bx + 12, " [ No ] ");
            wattroff(win, A_REVERSE);
        }
        mvwprintw(win, h - 1, 2, "←/→ or y/n: choose   Enter: confirm   Esc: cancel");
        wrefresh(win);
        int ch = wgetch(win);
        delwin(win);
        if (ch == 27)
            return -1;
        if (ch == 'y' || ch == 'Y')
            return 1;
        if (ch == 'n' || ch == 'N')
            return 0;
        if (ch == KEY_LEFT || ch == KEY_RIGHT || ch == '\t')
            sel = 1 - sel;
        else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER)
            return sel == 0;
        else if (ch == KEY_RESIZE)
            continue;
    }
}

static int ui_yesno(const char *title, const char *question, int default_yes)
{
    if (g_ui.active)
        return tui_yesno(title, question, default_yes);
    return prompt_yesno(question, default_yes);
}

static int tui_menu(const char *title, const char *question,
                    const char *const *items, int n, int initial)
{
    int sel = initial < 0 || initial >= n ? 0 : initial;
    int top = 0;
    for (;;) {
        if (tui_ensure_size() != 0)
            return -1;
        int rows = LINES - 7;
        if (rows < 1)
            rows = 1;
        if (sel < top)
            top = sel;
        if (sel >= top + rows)
            top = sel - rows + 1;
        erase();
        tui_header(title);
        mvprintw(2, 2, "%s", question);
        for (int r = 0; r < rows; r++) {
            int idx = top + r;
            if (idx >= n)
                break;
            if (idx == sel)
                attron(A_REVERSE);
            mvprintw(4 + r, 2, "%s %s", idx == sel ? ">" : " ", items[idx]);
            if (idx == sel)
                attroff(A_REVERSE);
        }
        if (n > rows)
            tui_footer("Up/Down: select   Enter: choose   Esc: cancel   (list scrolls)");
        else
            tui_footer("Up/Down or j/k: select   Enter: choose   Esc: cancel");
        refresh();
        int ch = getch();
        if (ch == KEY_UP || ch == 'k') {
            if (sel > 0)
                sel--;
        } else if (ch == KEY_DOWN || ch == 'j') {
            if (sel + 1 < n)
                sel++;
        } else if (ch == KEY_HOME || ch == 'g') {
            sel = 0;
        } else if (ch == KEY_END || ch == 'G') {
            sel = n - 1;
        } else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
            return sel;
        } else if (ch == 27 || ch == 'q' || ch == 'Q') {
            return -1;
        }
    }
}

static int ui_menu(const char *title, const char *question,
                   const char *const *items, int n, int initial)
{
    if (g_ui.active)
        return tui_menu(title, question, items, n, initial);
    printf("\n%s\n%s\n", title, question);
    for (int i = 0; i < n; i++)
        printf("  %d) %s\n", i + 1, items[i]);
    for (;;) {
        char buf[32];
        if (prompt_line("Choice", "1", buf, sizeof(buf)) != 0)
            return -1;
        char *end = NULL;
        long v = strtol(buf, &end, 10);
        if (end && *end == '\0' && v >= 1 && v <= n)
            return (int)v - 1;
        printf("Invalid choice.\n");
    }
}

/* Live test worker for the TUI progress screen. */
typedef struct {
    const dk_config_t *cfg;
    dk_capture_t *cap;
    dk_session_result_t res;
    int rc;
    atomic_int done;
} live_job_t;

static void *live_worker(void *arg)
{
    live_job_t *j = arg;
    j->rc = dk_session_run(j->cfg, j->cap, &j->res, j->cfg->debug);
    atomic_store(&j->done, 1);
    return NULL;
}

static uint64_t ui_mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static int tui_live_test(const dk_config_t *cfg)
{
    if (tui_ensure_size() != 0)
        return -1;
    dk_capture_t *cap = dk_capture_create(cfg->key_code);
    if (!cap) {
        ui_error_msg("Out of memory");
        return -1;
    }
    int ndev = dk_capture_open_devices(cap, 0);
    if (ndev <= 0) {
        dk_capture_free(cap);
        ui_error_msg("No readable /dev/input/event* devices support key_code %u.\n"
                     "Run as root or add the user to the 'input' group.",
                     (unsigned)cfg->key_code);
        return -1;
    }

    live_job_t job;
    memset(&job, 0, sizeof(job));
    job.cfg = cfg;
    job.cap = cap;
    atomic_init(&job.done, 0);
    pthread_t th;
    if (pthread_create(&th, NULL, live_worker, &job) != 0) {
        dk_capture_free(cap);
        ui_error_msg("Cannot start capture worker");
        return -1;
    }

    uint64_t start = ui_mono_ms();
    uint64_t window_end = start + (uint64_t)cfg->window_ms;
    for (;;) {
        if (tui_ensure_size() != 0) {
            pthread_join(th, NULL);
            dk_capture_free(cap);
            return -1;
        }
        uint64_t now = ui_mono_ms();
        int done = atomic_load(&job.done);
        erase();
        tui_header("Live tap test");
        mvprintw(2, 2, "Phone: %s:%u   (window %u ms)", cfg->phone_ip,
                 (unsigned)cfg->phone_port, (unsigned)cfg->window_ms);
        attron(A_BOLD);
        mvprintw(4, 2, "Tap Right Ctrl 4-5 times firmly on the desk (~200 ms apart).");
        attroff(A_BOLD);
        if (now < window_end) {
            uint64_t remain = window_end - now;
            int barw = COLS - 24;
            if (barw > 60)
                barw = 60;
            if (barw < 10)
                barw = 10;
            uint64_t elapsed = now - start;
            int filled = (int)((elapsed * (uint64_t)barw) / cfg->window_ms);
            if (filled > barw)
                filled = barw;
            mvprintw(6, 2, "Capturing... %.1f s remaining", remain / 1000.0);
            move(8, 2);
            attron(ui_pair_attr(PAIR_OK));
            for (int i = 0; i < barw; i++)
                addch(i < filled ? '#' : '-');
            attroff(ui_pair_attr(PAIR_OK));
        } else if (!done) {
            mvprintw(6, 2, "Capture window complete — waiting for phone response...");
        } else {
            mvprintw(6, 2, "Response received.");
        }
        tui_footer("Please tap the configured key now; do not close this window");
        refresh();
        if (done)
            break;
        napms(50);
    }
    pthread_join(th, NULL);
    dk_capture_free(cap);

    char body[2048];
    char lin[256] = "", pho[256] = "";
    size_t lo = 0, po = 0;
    for (size_t i = 0; i < job.res.linux_count && lo + 16 < sizeof(lin); i++)
        lo += (size_t)snprintf(lin + lo, sizeof(lin) - lo, "%s%u",
                               i ? "," : "", job.res.linux_deltas[i]);
    for (size_t i = 0; i < job.res.phone_count && po + 16 < sizeof(pho); i++)
        po += (size_t)snprintf(pho + po, sizeof(pho) - po, "%s%u",
                               i ? "," : "", job.res.phone_deltas[i]);
    snprintf(body, sizeof(body),
             "Linux deltas: [%s]\nPhone deltas: [%s]\n%s\n%s\n",
             lin, pho,
             job.res.status == DK_OK ? "[OK]   PASS — would authenticate"
                                     : "[FAIL] Proof not accepted",
             job.res.detail);
    if (job.res.status != DK_OK && job.res.worst_diff_ms) {
        size_t l = strlen(body);
        snprintf(body + l, sizeof(body) - l,
                 "Worst interval difference: %u ms (tolerance %u ms)\n",
                 job.res.worst_diff_ms, (unsigned)cfg->tolerance_ms);
    }
    int interrupted = (job.rc != 0);
    if (interrupted && job.res.status == DK_OK) {
        tui_info("Live test result", "Internal session error.\n", "Enter: OK", 0);
        return -1;
    }
    tui_info("Live test result", body, "Enter: continue", 0);
    return job.res.status == DK_OK ? 0 : 1;
}

static int ui_run_live_test(const dk_config_t *cfg)
{
    if (g_ui.active)
        return tui_live_test(cfg);
    return run_live_test(cfg);
}

/* TUI form for all advanced options. */
static void tui_edit_options(dk_config_t *cfg)
{
    const char *keys[] = {
        "phone_port", "window_ms", "tolerance_ms", "min_taps", "max_taps",
        "max_extra_taps", "response_grace_ms", "retransmit_ms", "retries",
        "key_code", "debug",
    };
    const size_t nkeys = sizeof(keys) / sizeof(keys[0]);
    int sel = 0;
    char items[16][160];
    for (;;) {
        for (size_t i = 0; i < nkeys; i++) {
            if (i == 0)
                snprintf(items[i], sizeof(items[i]), "phone_port = %u",
                         (unsigned)cfg->phone_port);
            else if (i == 1)
                snprintf(items[i], sizeof(items[i]), "window_ms = %u",
                         (unsigned)cfg->window_ms);
            else if (i == 2)
                snprintf(items[i], sizeof(items[i]), "tolerance_ms = %u",
                         (unsigned)cfg->tolerance_ms);
            else if (i == 3)
                snprintf(items[i], sizeof(items[i]), "min_taps = %u",
                         (unsigned)cfg->min_taps);
            else if (i == 4)
                snprintf(items[i], sizeof(items[i]), "max_taps = %u",
                         (unsigned)cfg->max_taps);
            else if (i == 5)
                snprintf(items[i], sizeof(items[i]), "max_extra_taps = %u",
                         (unsigned)cfg->max_extra_taps);
            else if (i == 6)
                snprintf(items[i], sizeof(items[i]), "response_grace_ms = %u",
                         (unsigned)cfg->response_grace_ms);
            else if (i == 7)
                snprintf(items[i], sizeof(items[i]), "retransmit_ms = %u",
                         (unsigned)cfg->retransmit_ms);
            else if (i == 8)
                snprintf(items[i], sizeof(items[i]), "retries = %u",
                         (unsigned)cfg->retries);
            else if (i == 9)
                snprintf(items[i], sizeof(items[i]), "key_code = %u",
                         (unsigned)cfg->key_code);
            else
                snprintf(items[i], sizeof(items[i]), "debug = %s",
                         cfg->debug ? "true" : "false");
        }
        snprintf(items[nkeys], sizeof(items[nkeys]), "Done — save options");
        const char *ptrs[16];
        for (size_t i = 0; i <= nkeys; i++)
            ptrs[i] = items[i];
        int choice = tui_menu("Advanced options",
                              "Select a field to edit, or Done to continue:",
                              ptrs, (int)nkeys + 1, sel);
        if (choice < 0)
            return;
        sel = choice;
        if ((size_t)choice == nkeys)
            return;
        if ((size_t)choice == nkeys - 1) {
            int d = ui_yesno("Debug logging", "Enable debug logging?", cfg->debug);
            if (d >= 0)
                cfg->debug = d;
            continue;
        }
        char cur[64] = "";
        switch (choice) {
        case 0: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->phone_port); break;
        case 1: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->window_ms); break;
        case 2: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->tolerance_ms); break;
        case 3: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->min_taps); break;
        case 4: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->max_taps); break;
        case 5: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->max_extra_taps); break;
        case 6: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->response_grace_ms); break;
        case 7: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->retransmit_ms); break;
        case 8: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->retries); break;
        default: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->key_code); break;
        }
        char val[128];
        if (ui_input("Edit option", keys[choice], cur, NULL, val, sizeof(val)) != 0)
            continue;
        char oerr[128] = { 0 };
        if (dk_config_set_option(cfg, keys[choice], val, oerr, sizeof(oerr)) != 0)
            ui_error_msg("%s", oerr);
    }
}


/* ------------------------------------------------------------------ */
/* preflight output                                                   */

static void build_preflight_text(sbuf_t *sb, const char *conf_path,
                                    const char *pam_path, int pam_detected,
                                    const char *backup_root,
                                    const dk_config_t *cfg,
                                    const char *module_path, int *ndev_out)
{
    sb_appendf(sb, "=== Preflight ===\n");
    if (geteuid() == 0)
        sb_appendf(sb, "[OK]   Running as root\n");
    else
        sb_appendf(sb, "[WARN] Running as uid %u (writes to system paths need root)\n",
                   (unsigned)geteuid());
    if (module_path[0])
        sb_appendf(sb, "[OK]   PAM module: %s\n", module_path);
    else
        sb_appendf(sb, "[WARN] pam_desknock.so not found in standard PAM module dirs "
                   "(run 'sudo make install')\n");
    sb_appendf(sb, "[INFO] Config file: %s%s\n", conf_path,
               access(conf_path, R_OK) == 0 ? " (exists)" : " (will be created)");
    if (pam_detected)
        sb_appendf(sb, "[OK]   PAM auth target: %s\n", pam_path);
    else
        sb_appendf(sb, "[WARN] No standard PAM auth target detected; use --pam-auth PATH\n");
    sb_appendf(sb, "[INFO] Backup dir: %s\n", backup_root);

    dk_capture_t *cap = dk_capture_create(cfg->key_code);
    int ndev = cap ? dk_capture_open_devices(cap, 0) : 0;
    if (cap)
        dk_capture_free(cap);
    if (ndev_out)
        *ndev_out = ndev;
    if (ndev > 0)
        sb_appendf(sb, "[OK]   %d input device(s) support key_code %u\n", ndev,
                   (unsigned)cfg->key_code);
    else
        sb_appendf(sb, "[WARN] No readable input devices for key_code %u "
                   "(root or 'input' group needed)\n", (unsigned)cfg->key_code);
}

/* ------------------------------------------------------------------ */
/* CLI / modes                                                        */

typedef struct {
    const char *key;
    const char *value;
} override_t;

static void usage(FILE *f)
{
    fprintf(f,
            "desknock-setup " SETUP_VERSION " — configure pam_desknock on this machine\n"
            "\n"
            "Usage:\n"
            "  sudo desknock-setup [options]           interactive setup wizard\n"
            "  desknock-setup --status [options]       show installed state\n"
            "  desknock-setup --test [--conf FILE]     run one live tap test\n"
            "  sudo desknock-setup --restore           restore latest PAM/config backup\n"
            "\n"
            "Options:\n"
            "  --conf FILE              Config path (default " DK_DEFAULT_CONF ")\n"
            "  --pam-auth FILE          PAM auth file (default auto-detect system-auth/common-auth)\n"
            "  --backup-dir DIR         Backup root (default " SETUP_DEFAULT_BACKUP_DIR ")\n"
            "  --phone-ip IP            Phone LAN IP\n"
            "  --phone-port PORT        Phone UDP port\n"
            "  --public-key-b64 KEY     Base64 SPKI public key (from Android app)\n"
            "  --public-key-file FILE   PEM public key file\n"
            "  --window-ms N            Capture window\n"
            "  --tolerance-ms N         Per-interval tolerance\n"
            "  --min-taps N             Minimum taps\n"
            "  --max-taps N             Maximum taps\n"
            "  --max-extra-taps N       Extra phone events allowed\n"
            "  --key-code CODE          Linux key code or KEY_* name\n"
            "  --debug                  Verbose logging\n"
            "  --yes                    Non-interactive (requires required options)\n"
            "  --dry-run                Plan and print PAM preview without writing\n"
            "  --skip-test              Skip live tap test\n"
            "  --force                  Continue even if module is missing\n"
            "  --no-tui                 Force plain line-based UI even on a TTY\n"
            "  --help                   Show this help\n");
}

static int load_existing_config(const char *path, dk_config_t *cfg)
{
    dk_config_init(cfg);
    if (access(path, R_OK) != 0)
        return -1;
    dk_config_t tmp;
    dk_config_init(&tmp);
    char err[256] = { 0 };
    if (dk_config_load_file(&tmp, path, err, sizeof(err)) != 0)
        return -1;
    *cfg = tmp;
    return 0;
}

static int apply_overrides(dk_config_t *cfg, const override_t *ov, size_t n,
                           char *err, size_t errlen)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(ov[i].key, "public_key_b64") == 0) {
            cfg->public_key_file[0] = '\0';
        } else if (strcmp(ov[i].key, "public_key_file") == 0) {
            cfg->public_key_b64[0] = '\0';
        }
        if (dk_config_set_option(cfg, ov[i].key, ov[i].value, err,
                                 errlen) != 0)
            return -1;
    }
    return 0;
}

static int do_status(const char *conf_path, const char *pam_opt,
                     const char *backup_root)
{
    sbuf_t out = { 0 };
    sb_appendf(&out, "desknock-setup " SETUP_VERSION " — status (uid %u)\n",
               (unsigned)geteuid());
    char mod[PATH_MAX];
    if (find_pam_module(mod, sizeof(mod)) == 0)
        sb_appendf(&out, "Module:   %s\n", mod);
    else
        sb_appendf(&out, "Module:   NOT FOUND\n");

    struct stat st;
    if (stat(conf_path, &st) == 0) {
        sb_appendf(&out, "Config:   %s (mode %04o)\n", conf_path,
                   (unsigned)(st.st_mode & 07777));
        dk_config_t cfg;
        if (load_existing_config(conf_path, &cfg) == 0) {
            sb_appendf(&out, "  phone:  %s:%u\n", cfg.phone_ip,
                       (unsigned)cfg.phone_port);
            sb_appendf(&out, "  key:    %s\n",
                       cfg.public_key_b64[0] ? "inline public_key_b64"
                                             : cfg.public_key_file);
            sb_appendf(&out,
                       "  tuning: window=%u tolerance=%u extra=%u min=%u max=%u\n",
                       (unsigned)cfg.window_ms, (unsigned)cfg.tolerance_ms,
                       (unsigned)cfg.max_extra_taps, (unsigned)cfg.min_taps,
                       (unsigned)cfg.max_taps);
        } else {
            sb_appendf(&out, "  (cannot read/validate config; try sudo)\n");
        }
    } else {
        sb_appendf(&out, "Config:   %s (missing)\n", conf_path);
    }

    char pam_path[PATH_MAX];
    int found = 0;
    detect_pam_target(pam_opt, pam_path, sizeof(pam_path), &found);
    if (!found) {
        sb_appendf(&out, "PAM:      no standard auth target found\n");
    } else {
        char resolved[PATH_MAX];
        if (realpath(pam_path, resolved) == NULL)
            snprintf(resolved, sizeof(resolved), "%s", pam_path);
        char *content = NULL;
        size_t len = 0;
        if (read_file(resolved, &content, &len) == 0) {
            int patched = strstr(content, "pam_desknock.so") != NULL;
            sb_appendf(&out, "PAM:      %s -> %s (%s)\n", pam_path, resolved,
                       patched ? "pam_desknock configured"
                               : "pam_desknock NOT configured");
            free(content);
        } else {
            sb_appendf(&out, "PAM:      %s (cannot read: %s)\n", resolved,
                       strerror(errno));
        }
    }

    char latest_path[PATH_MAX];
    snprintf(latest_path, sizeof(latest_path), "%s/LATEST", backup_root);
    char *latest = NULL;
    size_t llen = 0;
    if (read_file(latest_path, &latest, &llen) == 0) {
        char *n = trim(latest);
        sb_appendf(&out, "Backup:   %s/%s (restore with --restore)\n",
                   backup_root, n);
        free(latest);
    } else {
        sb_appendf(&out, "Backup:   none in %s\n", backup_root);
    }

    if (g_ui.active) {
        ui_show_info("Status", out.data ? out.data : "", "Enter: exit", 0);
    } else {
        fputs(out.data ? out.data : "", stdout);
    }
    sb_free(&out);
    return 0;
}

static int do_test(const char *conf_path)
{
    dk_config_t cfg;
    char err[256] = { 0 };
    if (access(conf_path, R_OK) != 0) {
        ui_error_msg("Cannot read %s: %s (try sudo?)", conf_path,
                     strerror(errno));
        return 1;
    }
    if (load_existing_config(conf_path, &cfg) != 0) {
        dk_config_init(&cfg);
        if (dk_config_load_file(&cfg, conf_path, err, sizeof(err)) != 0) {
            ui_error_msg("Config error: %s", err);
            return 1;
        }
    }
    dk_log_set_debug(cfg.debug);
    return ui_run_live_test(&cfg) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    int mode_status = 0, mode_test = 0, mode_restore = 0;
    int yes = 0, dry_run = 0, skip_test = 0, force = 0, debug = 0;
    const char *conf_path = DK_DEFAULT_CONF;
    const char *pam_opt = NULL;
    const char *backup_root = SETUP_DEFAULT_BACKUP_DIR;
    override_t ov[32];
    char ov_keys[32][32];
    size_t nov = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(a, "--status") == 0) {
            mode_status = 1;
        } else if (strcmp(a, "--test") == 0) {
            mode_test = 1;
        } else if (strcmp(a, "--restore") == 0) {
            mode_restore = 1;
        } else if (strcmp(a, "--yes") == 0) {
            yes = 1;
        } else if (strcmp(a, "--dry-run") == 0) {
            dry_run = 1;
        } else if (strcmp(a, "--skip-test") == 0) {
            skip_test = 1;
        } else if (strcmp(a, "--force") == 0) {
            force = 1;
        } else if (strcmp(a, "--debug") == 0) {
            debug = 1;
        } else if (strcmp(a, "--no-tui") == 0) {
            g_ui.no_tui = 1;
        } else if (strcmp(a, "--conf") == 0 && i + 1 < argc) {
            conf_path = argv[++i];
        } else if (strcmp(a, "--pam-auth") == 0 && i + 1 < argc) {
            pam_opt = argv[++i];
        } else if (strcmp(a, "--backup-dir") == 0 && i + 1 < argc) {
            backup_root = argv[++i];
        } else if (i + 1 < argc &&
                   (strcmp(a, "--phone-ip") == 0 ||
                    strcmp(a, "--phone-port") == 0 ||
                    strcmp(a, "--public-key-b64") == 0 ||
                    strcmp(a, "--public-key-file") == 0 ||
                    strcmp(a, "--window-ms") == 0 ||
                    strcmp(a, "--tolerance-ms") == 0 ||
                    strcmp(a, "--min-taps") == 0 ||
                    strcmp(a, "--max-taps") == 0 ||
                    strcmp(a, "--max-extra-taps") == 0 ||
                    strcmp(a, "--key-code") == 0)) {
            if (nov >= sizeof(ov) / sizeof(ov[0])) {
                fprintf(stderr, "too many overrides\n");
                return 2;
            }
            snprintf(ov_keys[nov], sizeof(ov_keys[nov]), "%s", a + 2);
            for (char *k = ov_keys[nov]; *k; k++) {
                if (*k == '-')
                    *k = '_';
            }
            ov[nov].key = ov_keys[nov];
            ov[nov].value = argv[++i];
            nov++;
        } else {
            fprintf(stderr, "unknown argument: %s\n", a);
            usage(stderr);
            return 2;
        }
    }

    if (mode_status + mode_test + (int)mode_restore > 1) {
        fprintf(stderr, "Use only one of --status, --test, --restore\n");
        return 2;
    }
    if (mode_restore) {
        char err[512] = { 0 };
        if (restore_backup_dir(backup_root, err, sizeof(err)) != 0) {
            fprintf(stderr, "Restore failed: %s\n", err);
            return 1;
        }
        printf("Restore complete.\n");
        return 0;
    }
    ui_start();
    if (mode_status)
        return do_status(conf_path, pam_opt, backup_root);
    if (mode_test)
        return do_test(conf_path);

    dk_log_set_debug(debug);
    dk_config_t cfg;
    int existing = load_existing_config(conf_path, &cfg) == 0;
    if (!existing)
        dk_config_init(&cfg);
    if (debug)
        cfg.debug = 1;

    char oerr[128] = { 0 };
    if (apply_overrides(&cfg, ov, nov, oerr, sizeof(oerr)) != 0) {
        ui_error_msg("Option error: %s", oerr);
        return 2;
    }

    char mod_path[PATH_MAX] = { 0 };
    int module_ok = find_pam_module(mod_path, sizeof(mod_path)) == 0;
    char pam_path[PATH_MAX] = { 0 };
    int pam_found = 0;
    detect_pam_target(pam_opt, pam_path, sizeof(pam_path), &pam_found);

    int ndev = 0;
    sbuf_t pre = { 0 };
    build_preflight_text(&pre, conf_path, pam_path, pam_found, backup_root,
                         &cfg, mod_path, &ndev);
    if (g_ui.active) {
        if (ui_show_info("Preflight", pre.data ? pre.data : "",
                         "Enter: continue   q: quit", 1) != 0) {
            sb_free(&pre);
            return 0;
        }
    } else {
        fputs(pre.data ? pre.data : "", stdout);
    }
    sb_free(&pre);

    if (!yes) {
        char buf[2048];
        for (;;) {
            if (ui_input("Phone address", "Phone LAN IP", cfg.phone_ip,
                         "Numeric IPv4 or IPv6 address of the phone.",
                         buf, 64) != 0)
                return 1;
            if (valid_numeric_ip(buf)) {
                snprintf(cfg.phone_ip, sizeof(cfg.phone_ip), "%s", buf);
                break;
            }
            ui_error_msg("Enter a numeric IPv4 or IPv6 address.");
        }

        int have_key = cfg.public_key_b64[0] || cfg.public_key_file[0];
        if (!g_ui.active)
            printf("\nPublic key: paste public_key_b64 or a PEM file path%s.\n",
                   have_key ? " (Enter keeps current)" : "");
        for (;;) {
            if (ui_input("Public key", "Public key", NULL,
                         "Paste public_key_b64, a PEM file path, or a line\n"
                         "containing public_key_b64 = ...\n"
                         "Leave empty to keep the current key.",
                         buf, sizeof(buf)) != 0)
                return 1;
            if (buf[0] == '\0') {
                if (have_key)
                    break;
                ui_error_msg("A public key is required.");
                continue;
            }
            char value[2048];
            const char *kv = strstr(buf, "public_key_b64");
            if (kv) {
                const char *eq = strchr(kv, '=');
                if (!eq) {
                    ui_error_msg("Invalid public_key_b64 line.");
                    continue;
                }
                snprintf(value, sizeof(value), "%s", trim((char *)eq + 1));
                cfg.public_key_file[0] = '\0';
                snprintf(cfg.public_key_b64, sizeof(cfg.public_key_b64), "%s",
                         value);
            } else if (access(buf, R_OK) == 0) {
                cfg.public_key_b64[0] = '\0';
                snprintf(cfg.public_key_file, sizeof(cfg.public_key_file), "%s",
                         buf);
            } else {
                cfg.public_key_file[0] = '\0';
                snprintf(cfg.public_key_b64, sizeof(cfg.public_key_b64), "%s",
                         buf);
            }
            if (validate_pubkey(&cfg, oerr, sizeof(oerr)) == 0) {
                have_key = 1;
                break;
            }
            ui_error_msg("Key rejected: %s", oerr);
        }

        if (g_ui.active) {
            tui_edit_options(&cfg);
            dk_log_set_debug(cfg.debug);
        } else {
        printf("\n=== Options ===\n");
        int adv = prompt_yesno("Edit advanced options?", 0);
        if (adv < 0)
            return 1;
        if (adv) {
            struct {
                const char *label;
                const char *key;
                char def[64];
            } fields[] = {
                { "phone_port", "phone_port", "" },
                { "window_ms", "window_ms", "" },
                { "tolerance_ms", "tolerance_ms", "" },
                { "min_taps", "min_taps", "" },
                { "max_taps", "max_taps", "" },
                { "max_extra_taps", "max_extra_taps", "" },
                { "response_grace_ms", "response_grace_ms", "" },
                { "retransmit_ms", "retransmit_ms", "" },
                { "retries", "retries", "" },
                { "key_code", "key_code", "" },
            };
            for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
                char cur[64];
                switch (i) {
                case 0: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.phone_port); break;
                case 1: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.window_ms); break;
                case 2: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.tolerance_ms); break;
                case 3: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.min_taps); break;
                case 4: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.max_taps); break;
                case 5: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.max_extra_taps); break;
                case 6: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.response_grace_ms); break;
                case 7: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.retransmit_ms); break;
                case 8: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.retries); break;
                default: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.key_code); break;
                }
                for (;;) {
                    if (prompt_line(fields[i].label, cur, buf, sizeof(buf)) != 0)
                        return 1;
                    if (dk_config_set_option(&cfg, fields[i].key, buf, oerr,
                                             sizeof(oerr)) == 0)
                        break;
                    printf("Invalid: %s\n", oerr);
                }
            }
            int d = prompt_yesno("Enable debug logging?", cfg.debug);
            if (d >= 0)
                cfg.debug = d;
            dk_log_set_debug(cfg.debug);
        }
        }
    }

    char err[512] = { 0 };
    if (dk_config_validate(&cfg, err, sizeof(err)) != 0) {
        ui_error_msg("Configuration error: %s", err);
        return 1;
    }
    if (validate_pubkey(&cfg, err, sizeof(err)) != 0) {
        ui_error_msg("Public key error: %s", err);
        return 1;
    }

    sbuf_t summary = { 0 };
    sb_appendf(&summary, "Phone:   %s:%u\n", cfg.phone_ip,
               (unsigned)cfg.phone_port);
    sb_appendf(&summary, "Key:     %s\n",
               cfg.public_key_b64[0] ? "inline public_key_b64"
                                     : cfg.public_key_file);
    sb_appendf(&summary,
               "Tuning:  window=%u ms tolerance=%u ms extra=%u min=%u max=%u key=%u\n",
               (unsigned)cfg.window_ms, (unsigned)cfg.tolerance_ms,
               (unsigned)cfg.max_extra_taps, (unsigned)cfg.min_taps,
               (unsigned)cfg.max_taps, (unsigned)cfg.key_code);
    if (g_ui.active) {
        ui_show_info("Summary", summary.data ? summary.data : "",
                     "Enter: continue", 0);
    } else {
        printf("\n=== Summary ===\n%s", summary.data ? summary.data : "");
    }
    sb_free(&summary);

    if (!skip_test) {
        if (yes) {
            if (ui_run_live_test(&cfg) != 0) {
                ui_error_msg("Live test failed.");
                return 1;
            }
        } else {
            int do_t = ui_yesno("Live tap test", "Run live tap test now?", 1);
            if (do_t < 0)
                return 1;
            while (do_t) {
                if (ui_run_live_test(&cfg) == 0)
                    break;
                const char *items[] = {
                    "Retry test",
                    "Adjust tolerance_ms",
                    "Skip test",
                    "Cancel",
                };
                int sel = ui_menu("Live test failed",
                                  "What would you like to do?", items, 4, 0);
                if (sel < 0)
                    sel = 3;
                if (sel == 0)
                    continue;
                if (sel == 1) {
                    char def[32];
                    char buf[32];
                    snprintf(def, sizeof(def), "%u",
                             (unsigned)cfg.tolerance_ms);
                    if (ui_input("Tolerance", "tolerance_ms", def,
                                 "Inclusive maximum difference per tap interval (0..1000 ms).",
                                 buf, sizeof(buf)) == 0 &&
                        dk_config_set_option(&cfg, "tolerance_ms", buf, oerr,
                                             sizeof(oerr)) != 0)
                        ui_error_msg("Invalid tolerance: %s", oerr);
                    continue;
                }
                if (sel == 2)
                    break;
                ui_show_info("Cancelled", "Nothing written.\n",
                             "Enter: exit", 0);
                return 1;
            }
        }
    }

    if (!pam_found) {
        ui_error_msg("No PAM auth target detected. Re-run with --pam-auth FILE.");
        return 1;
    }
    if (!module_ok && !force) {
        ui_error_msg("pam_desknock.so is not installed; run 'sudo make install' "
                     "or pass --force.");
        return 1;
    }

    pam_plan_t plan;
    if (build_pam_plan(pam_path, conf_path, &plan, err, sizeof(err)) != 0) {
        ui_error_msg("PAM planning error: %s", err);
        return 1;
    }

    sbuf_t plan_text = { 0 };
    sb_appendf(&plan_text, "Target: %s%s\n", plan.target_path,
               strcmp(plan.target_path, plan.display_path) != 0
                   ? " (resolved symlink)" : "");
    if (plan.already_configured) {
        sb_appendf(&plan_text, "pam_desknock.so is already present; no PAM change needed.\n");
    } else {
        sb_appendf(&plan_text, "Proposed auth block changes:\n%s", plan.preview);
    }
    if (g_ui.active) {
        if (ui_show_info("PAM plan", plan_text.data ? plan_text.data : "",
                         "Enter: continue   q: cancel", 1) != 0) {
            sb_free(&plan_text);
            pam_plan_free(&plan);
            return 0;
        }
    } else {
        printf("\n=== PAM plan ===\n%s", plan_text.data ? plan_text.data : "");
    }
    sb_free(&plan_text);

    sbuf_t conf_text = { 0 };
    write_config_text(&cfg, &conf_text);

    /* Avoid creating a new backup if nothing would change. */
    int conf_same = 0;
    {
        char *old_conf = NULL;
        size_t old_len = 0;
        if (read_file(conf_path, &old_conf, &old_len) == 0) {
            if (old_len == conf_text.len &&
                memcmp(old_conf, conf_text.data, old_len) == 0)
                conf_same = 1;
            free(old_conf);
        }
    }
    if (plan.already_configured && !plan.changed && conf_same) {
        if (g_ui.active)
            ui_show_info("Already configured",
                         "PAM and config are already up to date; nothing to change.\n",
                         "Enter: exit", 0);
        else
            printf("\nAlready configured; nothing to change.\n");
        sb_free(&conf_text);
        pam_plan_free(&plan);
        return 0;
    }

    if (dry_run) {
        char msg[PATH_MAX + 128];
        snprintf(msg, sizeof(msg),
                 "Dry run: would write %s and %s\n", conf_path,
                 plan.already_configured ? "(no PAM change)" : plan.target_path);
        if (g_ui.active)
            ui_show_info("Dry run", msg, "Enter: exit", 0);
        else
            printf("\n%s", msg);
        sb_free(&conf_text);
        pam_plan_free(&plan);
        return 0;
    }

    if (!yes) {
        int apply = ui_yesno("Apply changes",
                             "Apply configuration and PAM changes?", 0);
        if (apply <= 0) {
            ui_show_info("Cancelled", "Nothing written.\n", "Enter: exit", 0);
            sb_free(&conf_text);
            pam_plan_free(&plan);
            return apply < 0 ? 1 : 0;
        }
    }

    backup_info_t binfo;
    if (create_backup(backup_root, plan.target_path, conf_path, &binfo, err,
                      sizeof(err)) != 0) {
        ui_error_msg("Backup failed: %s", err);
        sb_free(&conf_text);
        pam_plan_free(&plan);
        return 1;
    }
    if (!g_ui.active)
        printf("Backup created: %s\n", binfo.dir);

    mode_t cfg_mode = 0640;
    uid_t cfg_uid = geteuid() == 0 ? 0 : geteuid();
    gid_t cfg_gid = geteuid() == 0 ? 0 : getegid();
    if (write_atomic(conf_path, conf_text.data ? conf_text.data : "",
                     conf_text.len, cfg_mode, cfg_uid, cfg_gid, err,
                     sizeof(err)) != 0) {
        ui_error_msg("Failed to write config: %s", err);
        ui_shutdown();
        char rerr[256] = { 0 };
        restore_backup_dir(backup_root, rerr, sizeof(rerr));
        sb_free(&conf_text);
        pam_plan_free(&plan);
        return 1;
    }
    int wrote_pam = 0;
    if (!g_ui.active)
        printf("Wrote %s (mode 0640)\n", conf_path);

    if (plan.changed) {
        struct stat pst;
        if (stat(plan.target_path, &pst) != 0) {
            ui_error_msg("stat %s failed: %s", plan.target_path,
                         strerror(errno));
            sb_free(&conf_text);
            pam_plan_free(&plan);
            return 1;
        }
        if (write_atomic(plan.target_path, plan.new_content, plan.new_len,
                         pst.st_mode & 07777, pst.st_uid, pst.st_gid, err,
                         sizeof(err)) != 0) {
            ui_error_msg("Failed to write PAM file: %s", err);
            ui_shutdown();
            char rerr[256] = { 0 };
            if (restore_backup_dir(backup_root, rerr, sizeof(rerr)) == 0)
                fprintf(stderr, "Rolled back from backup.\n");
            else
                fprintf(stderr, "Rollback failed: %s\n", rerr);
            sb_free(&conf_text);
            pam_plan_free(&plan);
            return 1;
        }
        wrote_pam = 1;
        if (!g_ui.active)
            printf("Updated %s\n", plan.target_path);
    } else {
        if (!g_ui.active)
            printf("PAM already configured; left unchanged.\n");
    }

    sbuf_t done = { 0 };
    sb_appendf(&done, "Config: %s (mode 0640)\n", conf_path);
    sb_appendf(&done, "PAM: %s\n",
               wrote_pam ? plan.target_path : "(no change needed)");
    sb_appendf(&done, "Backup: %s\n\n", binfo.dir);
    sb_appendf(&done,
               "Rollback: sudo desknock-setup --restore --backup-dir %s\n"
               "Test: run 'sudo -k -v' and tap the key, or lock the screen.\n",
               backup_root);
    if (g_ui.active) {
        ui_show_info("Setup complete", done.data ? done.data : "",
                     "Enter: exit", 0);
    } else {
        printf("\nSetup complete.\n%s", done.data ? done.data : "");
    }
    sb_free(&done);

    sb_free(&conf_text);
    pam_plan_free(&plan);
    return 0;
}
