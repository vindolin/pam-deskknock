/* deskknock-setup — console setup helper for a new pam_deskknock machine.
 *
 * Milestones 1-3: preflight/status, config + phone live test, PAM stack
 * planning/apply/backup/restore with a plain line-based console UI.
 */
#include "deskknock/capture.h"
#include "deskknock/config.h"
#include "deskknock/crypto.h"
#include "deskknock/deskknock.h"
#include "deskknock/log.h"
#include "deskknock/pair.h"
#include "deskknock/session.h"

#include <arpa/inet.h>
#include <curses.h>
#include <dirent.h>
#include <ifaddrs.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <locale.h>
#include <net/if.h>
#include <netinet/in.h>
#include <poll.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/x509.h>
#include <pwd.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#if defined(HAVE_QRENCODE)
#include <qrencode.h>
#endif

#define SETUP_DEFAULT_BACKUP_DIR "/var/lib/deskknock/backups"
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

static int backup_owner_ok(const struct stat *st)
{
    if (geteuid() == 0)
        return st->st_uid == 0;
    return st->st_uid == geteuid();
}

/* Validate a directory we are about to trust for backups: must be a real
 * directory (not a symlink), owned by root (or the current user when not
 * running as root), and not group/other-writable. */
static int verify_dir_secure(const char *path, char *err, size_t errlen)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        snprintf(err, errlen, "cannot stat %.200s: %s", path, strerror(errno));
        return -1;
    }
    if (!S_ISDIR(st.st_mode)) {
        snprintf(err, errlen, "%.200s is not a real directory", path);
        return -1;
    }
    if (!backup_owner_ok(&st)) {
        snprintf(err, errlen, "%.200s is not owned by %s", path,
                 geteuid() == 0 ? "root" : "the current user");
        return -1;
    }
    if ((st.st_mode & 0022) != 0) {
        snprintf(err, errlen,
                 "%.200s is group/other-writable (mode %04o)", path,
                 (unsigned)(st.st_mode & 07777));
        return -1;
    }
    return 0;
}

static int read_file_secure(const char *path, char **out, size_t *out_len,
                            char *err, size_t errlen)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        snprintf(err, errlen, "cannot stat %.200s: %s", path, strerror(errno));
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        snprintf(err, errlen, "%.200s is not a regular file", path);
        return -1;
    }
    if (!backup_owner_ok(&st)) {
        snprintf(err, errlen, "%.200s has an untrusted owner", path);
        return -1;
    }
    if ((st.st_mode & 0022) != 0) {
        snprintf(err, errlen, "%.200s is group/other-writable", path);
        return -1;
    }
    if ((uint64_t)st.st_size > SETUP_MAX_FILE) {
        snprintf(err, errlen, "%.200s is too large", path);
        return -1;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        snprintf(err, errlen, "cannot open %.200s: %s", path, strerror(errno));
        return -1;
    }
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) ||
        !backup_owner_ok(&fst) || (fst.st_mode & 0022) != 0 ||
        (uint64_t)fst.st_size > SETUP_MAX_FILE) {
        close(fd);
        snprintf(err, errlen, "%.200s changed while being opened", path);
        return -1;
    }
    size_t len = (size_t)fst.st_size;
    char *buf = malloc(len + 1);
    if (!buf) {
        close(fd);
        snprintf(err, errlen, "out of memory");
        return -1;
    }
    size_t off = 0;
    while (off < len) {
        ssize_t n = read(fd, buf + off, len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            snprintf(err, errlen, "read %.200s failed: %s", path,
                     strerror(errno));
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

static int mkdir_verify(const char *path, mode_t mode)
{
    if (mkdir(path, mode) != 0) {
        if (errno != EEXIST)
            return -1;
        struct stat st;
        if (lstat(path, &st) != 0)
            return -1;
        if (!S_ISDIR(st.st_mode)) {
            errno = ENOTDIR;
            return -1;
        }
        if (geteuid() == 0 && st.st_uid != 0) {
            errno = EPERM;
            return -1;
        }
    }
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
            if (mkdir_verify(tmp, mode) != 0)
                return -1;
            *p = '/';
        }
    }
    if (mkdir_verify(tmp, mode) != 0)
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
        int n = snprintf(tmpl, sizeof(tmpl), "%.*s/.deskknock.tmp.XXXXXX",
                         (int)(slash - path), path);
        if (n < 0 || (size_t)n >= sizeof(tmpl)) {
            snprintf(err, errlen, "path too long: %s", path);
            return -1;
        }
    } else {
        snprintf(tmpl, sizeof(tmpl), ".deskknock.tmp.XXXXXX");
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        snprintf(err, errlen, "mkstemp for %s: %s", path, strerror(errno));
        return -1;
    }
    if (fchmod(fd, mode) != 0) {
        snprintf(err, errlen, "fchmod %.200s: %s", tmpl, strerror(errno));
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
        snprintf(path, sizeof(path), "%s/pam_deskknock.so", module_dirs[i]);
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
        if (strstr(lines[i], "pam_deskknock.so"))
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
             "auth       [success=%u default=ignore]  pam_deskknock.so      conf=%s\n",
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

static int backup_path_abs(const char *in, char *out, size_t cap)
{
    if (!in || !out || cap == 0)
        return -1;
    char rp[PATH_MAX];
    const char *src = in;
    if (realpath(in, rp) != NULL) {
        src = rp;
    } else if (in[0] != '/') {
        char cwd[PATH_MAX];
        if (getcwd(cwd, sizeof(cwd)) == NULL)
            return -1;
        size_t clen = strlen(cwd);
        size_t ilen = strlen(in);
        if (clen + 1 + ilen >= cap)
            return -1;
        memcpy(out, cwd, clen);
        out[clen] = '/';
        memcpy(out + clen + 1, in, ilen + 1);
        return 0;
    }
    size_t len = strlen(src);
    if (len >= cap)
        return -1;
    memcpy(out, src, len + 1);
    return 0;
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
    if (verify_dir_secure(backup_root, err, errlen) != 0)
        return -1;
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
    if (verify_dir_secure(dir, err, errlen) != 0)
        return -1;
    snprintf(info->dir, sizeof(info->dir), "%s", dir);

    struct stat st;
    if (pam_path && *pam_path) {
        if (backup_path_abs(pam_path, info->pam_path,
                            sizeof(info->pam_path)) != 0) {
            snprintf(err, errlen, "PAM path too long: %.200s", pam_path);
            return -1;
        }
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
    }
    if (config_path && *config_path) {
        if (backup_path_abs(config_path, info->config_path,
                            sizeof(info->config_path)) != 0) {
            snprintf(err, errlen, "config path too long: %.200s", config_path);
            return -1;
        }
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
    if (write_atomic(latest_path, latest_val, (size_t)n, 0600, geteuid(),
                     getegid(), err, errlen) != 0)
        return -1;
    return 0;
}

static int path_is_canonical_abs(const char *p)
{
    if (!p || p[0] != '/' || p[1] == '\0')
        return 0;
    size_t len = strlen(p);
    if (p[len - 1] == '/')
        return 0;
    for (const char *q = p; *q; q++) {
        if ((unsigned char)*q < 0x20)
            return 0;
    }
    if (strstr(p, "//"))
        return 0;
    const char *comp = p + 1;
    while (*comp) {
        const char *slash = strchr(comp, '/');
        size_t clen = slash ? (size_t)(slash - comp) : strlen(comp);
        if (clen == 1 && comp[0] == '.')
            return 0;
        if (clen == 2 && comp[0] == '.' && comp[1] == '.')
            return 0;
        if (!slash)
            break;
        comp = slash + 1;
    }
    return 1;
}

static int path_matches_arg(const char *meta_path, const char *arg)
{
    if (!arg || !*arg)
        return 0;
    if (strcmp(meta_path, arg) == 0)
        return 1;
    char resolved[PATH_MAX];
    if (realpath(arg, resolved) != NULL && strcmp(meta_path, resolved) == 0)
        return 1;
    return 0;
}

static int is_standard_pam_path(const char *p)
{
    const char *prefix = "/etc/pam.d/";
    size_t plen = strlen(prefix);
    if (strncmp(p, prefix, plen) != 0)
        return 0;
    const char *rest = p + plen;
    return *rest && strchr(rest, '/') == NULL;
}

static mode_t sanitize_restore_mode(mode_t mode)
{
    /* Strip setuid/setgid/sticky/exec/other-write bits from backup metadata. */
    mode_t m = (mode & 0777) & 0644;
    return m ? m : 0644;
}

static int verify_restore_target(const char *path, char *err, size_t errlen)
{
    struct stat st;
    if (lstat(path, &st) == 0) {
        if (!S_ISREG(st.st_mode)) {
            snprintf(err, errlen, "restore target %.200s is not a regular file",
                     path);
            return -1;
        }
        if (!backup_owner_ok(&st)) {
            snprintf(err, errlen, "restore target %.200s has an untrusted owner",
                     path);
            return -1;
        }
        if ((st.st_mode & 0022) != 0) {
            snprintf(err, errlen,
                     "restore target %.200s is group/other-writable", path);
            return -1;
        }
    } else if (errno != ENOENT) {
        snprintf(err, errlen, "cannot stat restore target %.200s: %s", path,
                 strerror(errno));
        return -1;
    }
    const char *slash = strrchr(path, '/');
    if (!slash || slash == path) {
        snprintf(err, errlen, "invalid restore target %.200s", path);
        return -1;
    }
    char parent[PATH_MAX];
    size_t plen = (size_t)(slash - path);
    if (plen >= sizeof(parent)) {
        snprintf(err, errlen, "restore target path too long");
        return -1;
    }
    memcpy(parent, path, plen);
    parent[plen] = '\0';
    return verify_dir_secure(parent, err, errlen);
}

static int restore_backup_dir(const char *backup_root, const char *conf_opt,
                              const char *pam_opt, char *err, size_t errlen)
{
    if (verify_dir_secure(backup_root, err, errlen) != 0)
        return -1;
    char latest_path[PATH_MAX];
    snprintf(latest_path, sizeof(latest_path), "%s/LATEST", backup_root);
    char *latest = NULL;
    size_t llen = 0;
    if (read_file_secure(latest_path, &latest, &llen, err, errlen) != 0)
        return -1;
    char *name = trim(latest);
    if (!*name || strchr(name, '/') != NULL || strcmp(name, ".") == 0 ||
        strcmp(name, "..") == 0) {
        snprintf(err, errlen, "invalid backup pointer");
        free(latest);
        return -1;
    }
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s/%s", backup_root, name);
    if (verify_dir_secure(dir, err, errlen) != 0) {
        free(latest);
        return -1;
    }
    char meta_path[PATH_MAX + 16];
    snprintf(meta_path, sizeof(meta_path), "%s/meta", dir);
    char *meta = NULL;
    size_t mlen = 0;
    if (read_file_secure(meta_path, &meta, &mlen, err, errlen) != 0) {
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

    /* Never trust paths, ownership or modes from backup metadata.  PAM has
     * to target a standard /etc/pam.d file (or an explicitly supplied
     * --pam-auth path), config has to be /etc/pam_deskknock.conf (or an
     * explicitly supplied --conf path), and both must be canonical absolute
     * paths.  A config-only backup may omit the PAM path and vice versa. */
    int have_pam = info.pam_path[0] != '\0';
    int have_conf = info.config_path[0] != '\0';
    if ((!have_pam && info.pam_existed) ||
        (!have_conf && info.config_existed)) {
        snprintf(err, errlen, "inconsistent backup metadata");
        free(latest);
        return -1;
    }
    if (have_pam && !path_is_canonical_abs(info.pam_path)) {
        snprintf(err, errlen, "invalid restore paths in backup metadata");
        free(latest);
        return -1;
    }
    if (have_conf && !path_is_canonical_abs(info.config_path)) {
        snprintf(err, errlen, "invalid restore paths in backup metadata");
        free(latest);
        return -1;
    }
    if (have_pam && !is_standard_pam_path(info.pam_path) &&
        !path_matches_arg(info.pam_path, pam_opt)) {
        snprintf(err, errlen,
                 "backup PAM path %.200s is not an allowed restore target",
                 info.pam_path);
        free(latest);
        return -1;
    }
    if (have_conf && strcmp(info.config_path, DK_DEFAULT_CONF) != 0 &&
        !path_matches_arg(info.config_path, conf_opt)) {
        snprintf(err, errlen,
                 "backup config path %.200s is not an allowed restore target",
                 info.config_path);
        free(latest);
        return -1;
    }
    if (geteuid() == 0) {
        info.pam_uid = 0;
        info.pam_gid = 0;
        info.config_uid = 0;
        info.config_gid = 0;
    } else {
        info.pam_uid = geteuid();
        info.pam_gid = getegid();
        info.config_uid = geteuid();
        info.config_gid = getegid();
    }
    info.pam_mode = sanitize_restore_mode(info.pam_mode);
    info.config_mode = sanitize_restore_mode(info.config_mode);
    if ((info.pam_existed &&
         verify_restore_target(info.pam_path, err, errlen) != 0) ||
        (have_conf && verify_restore_target(info.config_path, err, errlen) != 0)) {
        free(latest);
        return -1;
    }

    int rc = 0;
    /* restore config first then PAM */
    if (info.config_path[0]) {
        if (info.config_existed) {
            char src[PATH_MAX + 32];
            snprintf(src, sizeof(src), "%s/config.bak", dir);
            char *data = NULL;
            size_t len = 0;
            if (read_file_secure(src, &data, &len, err, errlen) != 0 ||
                write_atomic(info.config_path, data, len, info.config_mode,
                             info.config_uid, info.config_gid, err,
                             errlen) != 0) {
                if (!err[0])
                    snprintf(err, errlen, "cannot restore %.200s", info.config_path);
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
                snprintf(err, errlen, "cannot remove %.200s: %s", info.config_path,
                         strerror(errno));
                rc = -1;
            }
        }
    }
    if (rc == 0 && info.pam_path[0] && info.pam_existed) {
        char src[PATH_MAX + 32];
        snprintf(src, sizeof(src), "%s/pam.bak", dir);
        char *data = NULL;
        size_t len = 0;
        if (read_file_secure(src, &data, &len, err, errlen) != 0 ||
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

static int key_file_trusted(const char *path, char *err, size_t errlen)
{
    struct stat st;
    if (lstat(path, &st) != 0) {
        snprintf(err, errlen, "cannot stat key file %.200s: %s", path,
                 strerror(errno));
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        snprintf(err, errlen,
                 "key file %.200s must be a regular file (not a symlink)", path);
        return -1;
    }
    if (!backup_owner_ok(&st)) {
        snprintf(err, errlen, "key file %.200s must be owned by %s", path,
                 geteuid() == 0 ? "root" : "the current user");
        return -1;
    }
    if ((st.st_mode & 0022) != 0) {
        snprintf(err, errlen,
                 "key file %.200s must not be group/other-writable", path);
        return -1;
    }
    return 0;
}

static const char *scope_display(const char *v)
{
    return (v && *v && strcmp(v, "*") != 0) ? v : "(any)";
}

static int validate_pubkey(const dk_config_t *cfg, char *err, size_t errlen)
{
    if (cfg->public_key_file[0]) {
        char kerr[256] = { 0 };
        if (key_file_trusted(cfg->public_key_file, kerr, sizeof(kerr)) != 0) {
            if (err && errlen)
                snprintf(err, errlen, "%s", kerr);
            return -1;
        }
    }
    EVP_PKEY *key = NULL;
    if (dk_pubkey_load(cfg, &key, err, errlen) != 0)
        return -1;
    EVP_PKEY_free(key);
    return 0;
}

/* Short human-verifiable fingerprint: first 128 bits of SHA-256(SPKI DER),
 * formatted as four groups of eight uppercase hex digits. Matches the Android
 * app's DeskKnockCrypto.fingerprintOf(). */
static int config_key_fingerprint(const dk_config_t *cfg, char *out,
                                  size_t cap)
{
    if (!cfg || !out || cap < 36)
        return -1;
    EVP_PKEY *key = NULL;
    char err[128] = { 0 };
    if (dk_pubkey_load(cfg, &key, err, sizeof(err)) != 0)
        return -1;
    int len = i2d_PUBKEY(key, NULL);
    if (len <= 0) {
        EVP_PKEY_free(key);
        return -1;
    }
    unsigned char *der = malloc((size_t)len);
    if (!der) {
        EVP_PKEY_free(key);
        return -1;
    }
    unsigned char *p = der;
    if (i2d_PUBKEY(key, &p) != len) {
        free(der);
        EVP_PKEY_free(key);
        return -1;
    }
    unsigned char md[EVP_MAX_MD_SIZE];
    unsigned int mdlen = 0;
    int ok = EVP_Digest(der, (size_t)len, md, &mdlen, EVP_sha256(), NULL) == 1;
    free(der);
    EVP_PKEY_free(key);
    if (!ok || mdlen < 16)
        return -1;
    static const char hex[] = "0123456789ABCDEF";
    size_t o = 0;
    for (int i = 0; i < 16; i++) {
        if (i > 0 && i % 4 == 0)
            out[o++] = ' ';
        out[o++] = hex[(md[i] >> 4) & 0xf];
        out[o++] = hex[md[i] & 0xf];
    }
    out[o] = '\0';
    return 0;
}

static int write_config_text(const dk_config_t *cfg, sbuf_t *out)
{
    sb_appendf(out, "# pam_deskknock configuration (written by deskknock-setup)\n");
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
    sb_appendf(out, "prompt = %s\n", cfg->prompt);
    sb_appendf(out, "debug = %s\n", cfg->debug ? "true" : "false");
    if (cfg->allowed_users[0])
        sb_appendf(out, "allowed_users = %s\n", cfg->allowed_users);
    sb_appendf(out, "allowed_services = %s\n",
               cfg->allowed_services[0] ? cfg->allowed_services : "*");
    if (cfg->require_local_console)
        sb_appendf(out, "require_local_console = true\n");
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

static int result_rate_limited(const dk_session_result_t *res)
{
    return res->status == DK_FAIL_REMOTE &&
           strstr(res->detail, "rate_limited") != NULL;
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
    if (res.status == DK_FAIL_ABORTED)
        return 2;
    if (result_rate_limited(&res))
        return 3;
    return res.status == DK_OK ? 0 : 1;
}


/* ------------------------------------------------------------------ */
/* ncurses / line UI layer                                            */

typedef struct {
    int active;
    int no_tui;
    int colors;
    int step;
    const char *step_label;
    int test_attempt;
} ui_state_t;

static ui_state_t g_ui;

enum {
    PAIR_OK = 1,
    PAIR_FAIL = 2,
    PAIR_WARN = 3,
    PAIR_TITLE = 4,
    PAIR_ACCENT = 5,
    PAIR_HILITE = 6,
    PAIR_HOT = 7,
    PAIR_BORDER = 8,
};

static const char *const ui_step_labels[] = {
    "Preflight", "Phone", "Key", "Options", "Test", "PAM", "Done",
};
#define UI_STEP_COUNT ((int)(sizeof(ui_step_labels) / sizeof(ui_step_labels[0])))

static void ui_set_step(int step, const char *label)
{
    g_ui.step = step;
    g_ui.step_label = label;
}

static void ui_set_test_attempt(int attempt)
{
    g_ui.test_attempt = attempt < 1 ? 1 : attempt;
}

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
#if defined(NCURSES_VERSION)
    set_escdelay(25);
#endif
    cbreak();
    noecho();
    keypad(stdscr, TRUE);
    curs_set(0);
    if (has_colors() && getenv("NO_COLOR") == NULL) {
        start_color();
#if defined(NCURSES_VERSION)
        use_default_colors();
        init_pair(PAIR_OK, COLOR_GREEN, -1);
        init_pair(PAIR_FAIL, COLOR_RED, -1);
        init_pair(PAIR_WARN, COLOR_YELLOW, -1);
        init_pair(PAIR_TITLE, COLOR_CYAN, -1);
        init_pair(PAIR_ACCENT, COLOR_MAGENTA, -1);
        init_pair(PAIR_HILITE, COLOR_BLACK, COLOR_CYAN);
        init_pair(PAIR_HOT, COLOR_BLACK, COLOR_GREEN);
        init_pair(PAIR_BORDER, COLOR_BLUE, -1);
#else
        init_pair(PAIR_OK, COLOR_GREEN, COLOR_BLACK);
        init_pair(PAIR_FAIL, COLOR_RED, COLOR_BLACK);
        init_pair(PAIR_WARN, COLOR_YELLOW, COLOR_BLACK);
        init_pair(PAIR_TITLE, COLOR_CYAN, COLOR_BLACK);
        init_pair(PAIR_ACCENT, COLOR_MAGENTA, COLOR_BLACK);
        init_pair(PAIR_HILITE, COLOR_BLACK, COLOR_CYAN);
        init_pair(PAIR_HOT, COLOR_BLACK, COLOR_GREEN);
        init_pair(PAIR_BORDER, COLOR_BLUE, COLOR_BLACK);
#endif
        g_ui.colors = 1;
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

static attr_t ui_border_attr(void)
{
    return ui_pair_attr(PAIR_BORDER) | A_BOLD;
}

static void tui_shadow(int y, int x, int h, int w)
{
    attron(A_DIM);
    if (y + h < LINES)
        for (int c = 2; c < w + 2 && x + c < COLS; c++)
            mvaddch(y + h, x + c, ' ');
    if (x + w < COLS)
        for (int r = 1; r <= h && y + r < LINES; r++)
            mvaddch(y + r, x + w, ' ');
    attroff(A_DIM);
}

static void tui_draw_panel(void)
{
    int top = 2, bottom = LINES - 2;
    if (bottom <= top + 1)
        return;
    attr_t at = ui_border_attr();
    attron(at);
    mvaddch(top, 0, ACS_ULCORNER);
    mvhline(top, 1, ACS_HLINE, COLS - 2);
    mvaddch(top, COLS - 1, ACS_URCORNER);
    mvvline(top + 1, 0, ACS_VLINE, bottom - top - 1);
    mvvline(top + 1, COLS - 1, ACS_VLINE, bottom - top - 1);
    mvaddch(bottom, 0, ACS_LLCORNER);
    mvhline(bottom, 1, ACS_HLINE, COLS - 2);
    mvaddch(bottom, COLS - 1, ACS_LRCORNER);
    attroff(at);
}

static void tui_box_title(WINDOW *win, const char *title)
{
    wattron(win, ui_border_attr());
    box(win, 0, 0);
    wattroff(win, ui_border_attr());
    if (!title || !*title)
        return;
    int w = getmaxx(win);
    if (w < 12)
        return;
    char buf[128];
    int avail = w - 10;
    if (avail < 1)
        avail = 1;
    snprintf(buf, sizeof(buf), "%.*s", avail, title);
    int tl = (int)strlen(buf);
    int tx = (w - tl - 4) / 2;
    if (tx < 2)
        tx = 2;
    wattron(win, ui_pair_attr(PAIR_TITLE) | A_BOLD);
    mvwaddch(win, 0, tx - 1, ACS_LTEE);
    mvwprintw(win, 0, tx, " %s ", buf);
    waddch(win, ACS_RTEE);
    wattroff(win, ui_pair_attr(PAIR_TITLE) | A_BOLD);
}

static void tui_draw_steps(void)
{
    int x = 2;
    for (int i = 0; i < UI_STEP_COUNT; i++) {
        char seg[40];
        snprintf(seg, sizeof(seg), " %d %s ", i + 1, ui_step_labels[i]);
        int len = (int)strlen(seg);
        if (x + len >= COLS - 1)
            break;
        int current = (g_ui.step == i + 1);
        int done = (g_ui.step > i + 1);
        attr_t at = 0;
        if (current)
            at = g_ui.colors ? (ui_pair_attr(PAIR_HOT) | A_BOLD)
                             : (A_REVERSE | A_BOLD);
        else if (done)
            at = ui_pair_attr(PAIR_OK);
        else
            at = A_DIM;
        if (at)
            attron(at);
        mvprintw(1, x, "%s", seg);
        if (at)
            attroff(at);
        x += len;
        if (i + 1 < UI_STEP_COUNT && x < COLS - 2) {
            attron(ui_border_attr());
            mvaddch(1, x, ACS_RARROW);
            attroff(ui_border_attr());
            x += 2;
        }
    }
}

static void tui_header(const char *title)
{
    attron(ui_pair_attr(PAIR_TITLE) | A_BOLD);
    mvhline(0, 0, ' ', COLS);
    mvaddch(0, 1, ACS_DIAMOND);
    mvprintw(0, 3, "DeskKnock Setup");
    attroff(ui_pair_attr(PAIR_TITLE) | A_BOLD);
    if (title && *title) {
        int tl = (int)strlen(title);
        int tx = (COLS - tl) / 2;
        if (tx > 22 && tx + tl < COLS - 14) {
            attron(A_BOLD);
            mvprintw(0, tx, "%s", title);
            attroff(A_BOLD);
        }
    }
    if (g_ui.step > 0) {
        char st[48];
        snprintf(st, sizeof(st), " Step %d/%d ", g_ui.step, UI_STEP_COUNT);
        int sx = COLS - (int)strlen(st) - 1;
        if (sx > 0) {
            attron(ui_pair_attr(PAIR_ACCENT) | A_BOLD);
            mvprintw(0, sx, "%s", st);
            attroff(ui_pair_attr(PAIR_ACCENT) | A_BOLD);
        }
        tui_draw_steps();
    } else {
        attron(ui_border_attr());
        mvhline(1, 0, ACS_HLINE, COLS);
        attroff(ui_border_attr());
    }
}

static void tui_footer(const char *hint)
{
    int y = LINES - 1;
    if (g_ui.colors && hint && *hint == '[') {
        /* keep normal reverse styling */
    }
    attr_t bar = g_ui.colors ? (ui_pair_attr(PAIR_HILITE) | A_BOLD) : A_REVERSE;
    attron(bar);
    mvhline(y, 0, ' ', COLS);
    mvprintw(y, 1, " %s", hint);
    attroff(bar);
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

/* Matches the 16-byte key fingerprint format:
 * "XXXXXXXX XXXXXXXX XXXXXXXX XXXXXXXX" (uppercase hex, 8 digits per group). */
static int is_fingerprint_line(const char *line)
{
    while (*line == ' ')
        line++;
    for (int g = 0; g < 4; g++) {
        for (int i = 0; i < 8; i++) {
            char c = line[g * 9 + i];
            if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F')))
                return 0;
        }
        char sep = line[g * 9 + 8];
        if (g < 3 ? sep != ' ' : sep != '\0')
            return 0;
    }
    return 1;
}

static attr_t tui_line_attr(const char *line)
{
    if (line[0] == '+')
        return ui_pair_attr(PAIR_OK);
    if (line[0] == '-')
        return ui_pair_attr(PAIR_FAIL);
    if (is_fingerprint_line(line))
        return ui_pair_attr(PAIR_OK);
    if (strstr(line, "[OK]"))
        return ui_pair_attr(PAIR_OK);
    if (strstr(line, "[WARN]"))
        return ui_pair_attr(PAIR_WARN);
    if (strstr(line, "[FAIL]"))
        return ui_pair_attr(PAIR_FAIL);
    if (strstr(line, "[INFO]"))
        return ui_pair_attr(PAIR_TITLE);
    if (strncmp(line, "Phone:", 6) == 0 ||
        strncmp(line, "Paired Linux:", 13) == 0 ||
        strncmp(line, "Prompt:", 7) == 0 ||
        strncmp(line, "Tuning:", 7) == 0 ||
        strncmp(line, "Scope:", 6) == 0 ||
        strncmp(line, "Key:", 4) == 0 ||
        strncmp(line, "Key fingerprint", 15) == 0)
        return ui_pair_attr(PAIR_TITLE);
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
        int rows = LINES - 5;
        if (rows < 1)
            rows = 1;
        int max_scroll = n > (size_t)rows ? (int)n - rows : 0;
        if (scroll > max_scroll)
            scroll = max_scroll;
        if (scroll < 0)
            scroll = 0;

        erase();
        tui_header(title);
        tui_draw_panel();
        for (int r = 0; r < rows; r++) {
            size_t idx = (size_t)(scroll + r);
            if (idx >= n)
                break;
            attr_t at = tui_line_attr(lines[idx]);
            if (at)
                attron(at);
            mvprintw(3 + r, 2, "%s", lines[idx]);
            if (at)
                attroff(at);
        }
        char foot[320];
        if (n > (size_t)rows) {
            int pct = max_scroll > 0 ? (scroll * 100) / max_scroll : 0;
            snprintf(foot, sizeof(foot),
                     "%s  |  Up/Down PgUp/PgDn: scroll (%d%%)  Enter: OK%s",
                     hint, pct, allow_quit ? "  q: cancel" : "");
        } else {
            snprintf(foot, sizeof(foot), "%s%s", hint,
                     allow_quit ? "  |  q: cancel" : "");
        }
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
        int w = COLS - 8;
        if (w > 104)
            w = 104;
        if (w < 44)
            w = COLS - 4;
        int h = 11 + help_lines;
        if (h > LINES - 3)
            h = LINES - 3;
        int y = (LINES - h) / 2;
        int x = (COLS - w) / 2;

        erase();
        tui_header(title);
        tui_draw_panel();
        tui_shadow(y, x, h, w);
        refresh();

        WINDOW *win = newwin(h, w, y, x);
        if (!win)
            return -1;
        keypad(win, TRUE);
        curs_set(1);
        werase(win);
        tui_box_title(win, title);

        wattron(win, ui_pair_attr(PAIR_ACCENT) | A_BOLD);
        mvwprintw(win, 2, 2, "%s", label);
        wattroff(win, ui_pair_attr(PAIR_ACCENT) | A_BOLD);
        if (help) {
            char *hc = strdup(help);
            if (hc) {
                int row = 3;
                char *save = hc;
                while (save && *save && row < h - 5) {
                    char *nl = strchr(save, '\n');
                    if (nl)
                        *nl = '\0';
                    wattron(win, A_DIM);
                    mvwaddnstr(win, row++, 2, save, w - 4);
                    wattroff(win, A_DIM);
                    save = nl ? nl + 1 : NULL;
                }
                free(hc);
            }
        }
        int field_row = h - 4;
        int field_w = w - 4;
        if (field_w < 1)
            field_w = 1;

        /* Draw a small inner box around the edit field. */
        wattron(win, ui_border_attr());
        mvwaddch(win, field_row - 1, 1, ACS_ULCORNER);
        mvwhline(win, field_row - 1, 2, ACS_HLINE, w - 4);
        mvwaddch(win, field_row - 1, w - 2, ACS_URCORNER);
        mvwaddch(win, field_row, 1, ACS_VLINE);
        mvwaddch(win, field_row, w - 2, ACS_VLINE);
        mvwaddch(win, field_row + 1, 1, ACS_LLCORNER);
        mvwhline(win, field_row + 1, 2, ACS_HLINE, w - 4);
        mvwaddch(win, field_row + 1, w - 2, ACS_LRCORNER);
        wattroff(win, ui_border_attr());

        if (cursor < view)
            view = cursor;
        if (cursor >= view + (size_t)field_w)
            view = cursor - (size_t)field_w + 1;
        if (view > len)
            view = 0;
        wmove(win, field_row, 2);
        wattron(win, A_BOLD);
        for (int i = 0; i < field_w; i++) {
            int idx = (int)view + i;
            if (idx < (int)len)
                waddch(win, (unsigned char)buf[idx]);
            else
                waddch(win, ' ');
        }
        wattroff(win, A_BOLD);
        /* character count on the field's top border */
        char count[32];
        snprintf(count, sizeof(count), " %zu chars ", len);
        if ((int)strlen(count) + 8 < w) {
            mvwprintw(win, field_row - 1, w - 3 - (int)strlen(count), "%s", count);
        }
        wattron(win, A_DIM);
        mvwprintw(win, h - 1, 2,
                  "Enter: OK   Esc: Cancel   Ctrl-U: clear   arrows: move cursor");
        wattroff(win, A_DIM);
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
        int w = COLS - 8;
        if (w > 80)
            w = 80;
        if (w < 44)
            w = COLS - 4;
        int h = 10;
        int y = (LINES - h) / 2;
        int x = (COLS - w) / 2;

        erase();
        tui_header(title);
        tui_draw_panel();
        tui_shadow(y, x, h, w);
        refresh();

        WINDOW *win = newwin(h, w, y, x);
        if (!win)
            return -1;
        keypad(win, TRUE);
        werase(win);
        tui_box_title(win, title);
        char **ql = NULL;
        size_t qn = 0;
        if (wrap_text_lines(question, w - 6, &ql, &qn) != 0) {
            delwin(win);
            return -1;
        }
        for (size_t i = 0; i < qn && (int)i < 4; i++) {
            attr_t at = is_fingerprint_line(ql[i])
                            ? (ui_pair_attr(PAIR_OK) | A_BOLD)
                            : 0;
            if (at)
                attron(at);
            mvwprintw(win, 2 + (int)i, 3, "%s", ql[i]);
            if (at)
                attroff(at);
        }
        for (size_t i = 0; i < qn; i++)
            free(ql[i]);
        free(ql);

        int by = h - 4;
        int bx = w / 2 - 14;
        const char *yes_label = "   Yes   ";
        const char *no_label = "   No    ";
        attr_t focus = g_ui.colors ? (ui_pair_attr(PAIR_HOT) | A_BOLD)
                                   : (A_REVERSE | A_BOLD);
        if (sel == 0) {
            attron(focus);
            mvwprintw(win, by, bx, " %s ", yes_label);
            attroff(focus);
            wattron(win, ui_border_attr());
            mvwprintw(win, by, bx + 16, " %s ", no_label);
            wattroff(win, ui_border_attr());
        } else {
            wattron(win, ui_border_attr());
            mvwprintw(win, by, bx, " %s ", yes_label);
            wattroff(win, ui_border_attr());
            attron(focus);
            mvwprintw(win, by, bx + 16, " %s ", no_label);
            attroff(focus);
        }
        wattron(win, A_DIM);
        mvwprintw(win, h - 1, 2,
                  "Left/Right or y/n: choose   Enter: confirm   Esc: cancel");
        wattroff(win, A_DIM);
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
        int rows = LINES - 8;
        if (rows < 1)
            rows = 1;
        if (sel < top)
            top = sel;
        if (sel >= top + rows)
            top = sel - rows + 1;
        erase();
        tui_header(title);
        tui_draw_panel();
        wattron(stdscr, A_BOLD);
        mvprintw(3, 2, "%.*s", COLS - 4, question ? question : "");
        wattroff(stdscr, A_BOLD);
        for (int r = 0; r < rows; r++) {
            int idx = top + r;
            if (idx >= n)
                break;
            int y = 5 + r;
            if (idx == sel) {
                attr_t focus = g_ui.colors
                                   ? (ui_pair_attr(PAIR_HILITE) | A_BOLD)
                                   : (A_REVERSE | A_BOLD);
                attron(focus);
                mvhline(y, 2, ' ', COLS - 4);
                mvprintw(y, 2, " > %2d. %.*s", idx + 1, COLS - 12, items[idx]);
                attroff(focus);
            } else {
                attron(ui_pair_attr(PAIR_TITLE) | A_BOLD);
                mvprintw(y, 2, "   %2d.", idx + 1);
                attroff(ui_pair_attr(PAIR_TITLE) | A_BOLD);
                mvprintw(y, 8, " %.*s", COLS - 12, items[idx]);
            }
        }
        if (n > rows) {
            int track_h = rows;
            int thumb = (sel * track_h) / (n > 0 ? n : 1);
            int vx = COLS - 2;
            attron(ui_pair_attr(PAIR_ACCENT) | A_BOLD);
            mvaddch(5 + thumb, vx, ACS_BLOCK);
            attroff(ui_pair_attr(PAIR_ACCENT) | A_BOLD);
            (void)track_h;
        }
        char foot[256];
        if (n > rows)
            snprintf(foot, sizeof(foot),
                     "Up/Down or j/k: select   Enter: choose   Esc: cancel   [%d/%d]",
                     sel + 1, n);
        else
            snprintf(foot, sizeof(foot),
                     "Up/Down or j/k: select   Enter: choose   Esc: cancel   [%d/%d]",
                     sel + 1, n);
        tui_footer(foot);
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
        } else if (ch == KEY_PPAGE) {
            sel -= rows;
            if (sel < 0) sel = 0;
        } else if (ch == KEY_NPAGE) {
            sel += rows;
            if (sel >= n) sel = n - 1;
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

static void tui_center(int row, const char *text, attr_t at)
{
    int len = (int)strlen(text);
    int x = (COLS - len) / 2;
    if (x < 2)
        x = 2;
    if (x + len > COLS - 2)
        len = COLS - 2 - x;
    if (len <= 0)
        return;
    if (at)
        attron(at);
    mvprintw(row, x, "%.*s", len, text);
    if (at)
        attroff(at);
}

static int tui_live_test(const dk_config_t *cfg, int repeat_mode)
{
    if (tui_ensure_size() != 0)
        return -1;
    ui_set_step(5, "Live test");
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
    const char *spinner = "|/-\\";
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
        tui_draw_panel();

        int inner_top = 3;
        int inner_bottom = LINES - 3;
        int mid = (inner_top + inner_bottom) / 2;
        if (mid < inner_top + 7)
            mid = inner_top + 7;
        int row_phone = inner_top + 1;
        int row_prompt = mid - 3;
        int row_pulse = mid - 1;
        int row_bar = mid + 1;
        int row_wait = mid + 3;
        if (row_wait > inner_bottom - 1)
            row_wait = inner_bottom - 1;

        char line[256];
        attr_t accent = ui_pair_attr(PAIR_ACCENT) | A_BOLD;
        attr_t ok_at = ui_pair_attr(PAIR_OK) | A_BOLD;
        attr_t warn_at = ui_pair_attr(PAIR_WARN) | A_BOLD;

        snprintf(line, sizeof(line),
                 "Attempt %d  ·  Phone: %s:%u  ·  Window: %u ms  ·  Key: %u",
                 g_ui.test_attempt > 0 ? g_ui.test_attempt : 1,
                 cfg->phone_ip, (unsigned)cfg->phone_port,
                 (unsigned)cfg->window_ms, (unsigned)cfg->key_code);
        mvprintw(row_phone, 3, "%.*s", COLS - 20, line);
        if (now < window_end) {
            attron(ok_at);
            mvprintw(row_phone, COLS - 14, " CAPTURING ");
            attroff(ok_at);
        } else if (!done) {
            attron(warn_at);
            mvprintw(row_phone, COLS - 14, "  WAITING  ");
            attroff(warn_at);
        } else {
            attron(ok_at);
            mvprintw(row_phone, COLS - 14, "   DONE    ");
            attroff(ok_at);
        }

        tui_center(row_prompt,
                   "Tap Right Ctrl 4-5 times firmly on the desk (~200 ms apart)",
                   g_ui.colors ? (ui_pair_attr(PAIR_ACCENT) | A_BOLD)
                               : (A_REVERSE | A_BOLD));
        if (now < window_end) {
            static const char *pulse_frames[] = {
                "(   TAP   )", "((  TAP  ))", "((( TAP )))", "((  TAP  ))",
            };
            int frame = (int)((now / 140) % 4);
            tui_center(row_pulse, pulse_frames[frame], accent);

            uint64_t remain = window_end - now;
            int barw = COLS - 28;
            if (barw > 64)
                barw = 64;
            if (barw < 12)
                barw = 12;
            uint64_t elapsed = now - start;
            int filled = (int)((elapsed * (uint64_t)barw) / cfg->window_ms);
            if (filled > barw)
                filled = barw;
            int bx = (COLS - barw) / 2;
            for (int i = 0; i < barw; i++) {
                if (i < filled) {
                    attron(ok_at);
                    mvaddch(row_bar, bx + i, ACS_BLOCK);
                    attroff(ok_at);
                } else {
                    attron(A_DIM);
                    mvaddch(row_bar, bx + i, ACS_BULLET);
                    attroff(A_DIM);
                }
            }
            snprintf(line, sizeof(line), "%.1f s", remain / 1000.0);
            attron(accent);
            mvprintw(row_bar - 1, bx, "Capturing");
            mvprintw(row_bar - 1, bx + barw - (int)strlen(line), "%s", line);
            attroff(accent);
        } else {
            tui_center(row_pulse, "Capture complete", ok_at);
            int barw = COLS - 28;
            if (barw > 64)
                barw = 64;
            if (barw < 12)
                barw = 12;
            int bx = (COLS - barw) / 2;
            attron(ok_at);
            for (int i = 0; i < barw; i++)
                mvaddch(row_bar, bx + i, ACS_BLOCK);
            attroff(ok_at);
            if (!done) {
                char wline[128];
                snprintf(wline, sizeof(wline), "%c  Waiting for phone response...",
                         spinner[(now / 120) % 4]);
                tui_center(row_wait, wline, warn_at);
            } else {
                tui_center(row_wait, "Response received", ok_at);
            }
        }
        tui_center(inner_bottom - 1,
                   "Keep the phone flat on the desk and the app listening",
                   A_DIM);
        tui_footer("Live capture in progress — keys are being timed, please tap now");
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
             "%s\nAttempt: %d\n\nLinux deltas: [%s]\nPhone deltas: [%s]\n"
             "Linux taps: %zu   Phone events: %zu\n\n%s\n",
             job.res.status == DK_OK
                 ? "+ [OK] PASS — would authenticate"
                 : "- [FAIL] Proof not accepted",
             g_ui.test_attempt > 0 ? g_ui.test_attempt : 1,
             lin, pho, job.res.linux_count, job.res.phone_count,
             job.res.detail);
    if (job.res.status != DK_OK && job.res.worst_diff_ms) {
        size_t l = strlen(body);
        snprintf(body + l, sizeof(body) - l,
                 "Worst interval difference: %u ms (tolerance %u ms)\n",
                 job.res.worst_diff_ms, (unsigned)cfg->tolerance_ms);
    }
    if (job.res.status == DK_FAIL_ABORTED)
        return 2;
    if (result_rate_limited(&job.res))
        return 3;
    if (job.rc != 0 && job.res.status == DK_OK) {
        tui_info("Live test result", "- Internal session error.\n", "Enter: OK", 0);
        return -1;
    }
    if (repeat_mode) {
        erase();
        tui_header("Live test result");
        tui_draw_panel();
        char **lines = NULL;
        size_t nlines = 0;
        if (wrap_text_lines(body, COLS - 4, &lines, &nlines) == 0) {
            int rows = LINES - 6;
            if (rows < 1)
                rows = 1;
            for (size_t i = 0; i < nlines && (int)i < rows; i++) {
                attr_t at = tui_line_attr(lines[i]);
                if (at)
                    attron(at);
                mvprintw(3 + (int)i, 2, "%s", lines[i]);
                if (at)
                    attroff(at);
                free(lines[i]);
            }
            free(lines);
        }
        tui_footer("Next attempt starting...  (press Esc during capture to stop)");
        refresh();
        napms(1200);
        return job.res.status == DK_OK ? 0 : 1;
    }
    tui_info("Live test result", body, "Enter: choose next", 0);
    return job.res.status == DK_OK ? 0 : 1;
}

static int ui_run_live_test(const dk_config_t *cfg, int repeat_mode)
{
    if (g_ui.active)
        return tui_live_test(cfg, repeat_mode);
    return run_live_test(cfg);
}

/* TUI form for all advanced options. */
#define MAX_SCOPE_OPTIONS 64

static int cmp_scope_option(const void *a, const void *b)
{
    return strcmp((const char *)a, (const char *)b);
}

static int add_scope_option(char options[][64], int n, int max,
                            const char *name)
{
    if (!name || !*name || n >= max)
        return n;
    for (int i = 0; i < n; i++) {
        if (strcmp(options[i], name) == 0)
            return n;
    }
    snprintf(options[n], 64, "%s", name);
    return n + 1;
}

static int detect_pam_services(char options[][64], int max)
{
    static const char *const skip[] = {
        "system-auth", "system-login", "system-local-login",
        "system-remote-login", "system-services", "other",
    };
    char dirs[2][PATH_MAX];
    snprintf(dirs[0], sizeof(dirs[0]), "/etc/pam.d");
    snprintf(dirs[1], sizeof(dirs[1]), "/usr/lib/pam.d");
    int n = 0;
    for (int d = 0; d < 2; d++) {
        DIR *dir = opendir(dirs[d]);
        if (!dir)
            continue;
        struct dirent *ent;
        while ((ent = readdir(dir)) != NULL) {
            const char *name = ent->d_name;
            if (name[0] == '.' || strlen(name) >= 64)
                continue;
            if (strstr(name, ".pacsave") || strstr(name, ".bak") ||
                strstr(name, ".pre-") || strstr(name, "~"))
                continue;
            int is_skip = 0;
            for (size_t k = 0; k < sizeof(skip) / sizeof(skip[0]); k++) {
                if (strcmp(name, skip[k]) == 0)
                    is_skip = 1;
            }
            if (!is_skip)
                n = add_scope_option(options, n, max, name);
        }
        closedir(dir);
    }
    qsort(options, (size_t)n, 64, cmp_scope_option);
    return n;
}

static int detect_local_users(char options[][64], int max)
{
    int n = 0;
    struct passwd *pw;
    setpwent();
    while ((pw = getpwent()) != NULL) {
        if (!pw->pw_name || !pw->pw_shell || !*pw->pw_shell)
            continue;
        if (strstr(pw->pw_shell, "nologin") ||
            strstr(pw->pw_shell, "false"))
            continue;
        n = add_scope_option(options, n, max, pw->pw_name);
    }
    endpwent();
    qsort(options, (size_t)n, 64, cmp_scope_option);
    return n;
}

static void parse_scope_list(const char *list, char out[][64], int *count,
                             int max)
{
    int n = 0;
    const char *p = list ? list : "";
    while (*p) {
        while (*p == ',' || isspace((unsigned char)*p))
            p++;
        if (!*p)
            break;
        const char *start = p;
        while (*p && *p != ',' && !isspace((unsigned char)*p))
            p++;
        size_t len = (size_t)(p - start);
        if (len == 0 || len >= 64 || n >= max)
            continue;
        char tok[64];
        memcpy(tok, start, len);
        tok[len] = '\0';
        n = add_scope_option(out, n, max, tok);
    }
    *count = n;
}

static int tui_checklist(const char *title, const char *question,
                         const char *const *items, unsigned char *checked,
                         int n)
{
    int sel = 0, top = 0;
    for (;;) {
        if (tui_ensure_size() != 0)
            return -1;
        int rows = LINES - 9;
        if (rows < 1)
            rows = 1;
        if (sel < top)
            top = sel;
        if (sel >= top + rows)
            top = sel - rows + 1;
        erase();
        tui_header(title);
        tui_draw_panel();
        attron(A_BOLD);
        mvprintw(3, 2, "%.*s", COLS - 4, question);
        attroff(A_BOLD);
        for (int r = 0; r < rows; r++) {
            int idx = top + r;
            if (idx >= n)
                break;
            int y = 5 + r;
            if (idx == sel) {
                attr_t focus = g_ui.colors
                                   ? (ui_pair_attr(PAIR_HILITE) | A_BOLD)
                                   : (A_REVERSE | A_BOLD);
                attron(focus);
                mvhline(y, 2, ' ', COLS - 4);
                mvprintw(y, 2, " > [%c] %.*s",
                         checked[idx] ? 'x' : ' ', COLS - 12, items[idx]);
                attroff(focus);
            } else {
                attr_t ck = ui_pair_attr(checked[idx] ? PAIR_OK : PAIR_WARN) |
                            (checked[idx] ? A_BOLD : A_DIM);
                attron(ck);
                mvprintw(y, 2, "   [%c]", checked[idx] ? 'x' : ' ');
                attroff(ck);
                if (!checked[idx])
                    attron(A_DIM);
                mvprintw(y, 8, " %.*s", COLS - 12, items[idx]);
                if (!checked[idx])
                    attroff(A_DIM);
            }
        }
        char foot[256];
        snprintf(foot, sizeof(foot),
                 "Up/Down: move   Space: toggle   Enter: save   Esc: cancel   [%d/%d]",
                 sel + 1, n);
        tui_footer(foot);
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
        } else if (ch == KEY_PPAGE) {
            sel -= rows;
            if (sel < 0)
                sel = 0;
        } else if (ch == KEY_NPAGE) {
            sel += rows;
            if (sel >= n)
                sel = n - 1;
        } else if (ch == ' ') {
            checked[sel] = checked[sel] ? 0 : 1;
        } else if (ch == '\n' || ch == '\r' || ch == KEY_ENTER) {
            return 0;
        } else if (ch == 27 || ch == 'q' || ch == 'Q') {
            return -1;
        }
    }
}

static void edit_scope_list(dk_config_t *cfg, int services)
{
    char found[MAX_SCOPE_OPTIONS + 1][64];
    int n = services ? detect_pam_services(found, MAX_SCOPE_OPTIONS)
                     : detect_local_users(found, MAX_SCOPE_OPTIONS);
    const char *cur = services ? cfg->allowed_services : cfg->allowed_users;
    char extra[MAX_SCOPE_OPTIONS + 1][64];
    int nextra = 0;
    if (cur[0])
        parse_scope_list(cur, extra, &nextra, MAX_SCOPE_OPTIONS);
    for (int i = 0; i < nextra; i++)
        n = add_scope_option(found, n, MAX_SCOPE_OPTIONS + 1, extra[i]);

    char items[MAX_SCOPE_OPTIONS + 2][64];
    const char *ptrs[MAX_SCOPE_OPTIONS + 2];
    snprintf(items[0], sizeof(items[0]), "%s",
             services ? "Allow any service" : "Allow any user");
    for (int i = 0; i < n; i++)
        snprintf(items[i + 1], sizeof(items[i + 1]), "%.63s", found[i]);
    int count = n + 1;
    for (int i = 0; i < count; i++)
        ptrs[i] = items[i];

    unsigned char checked[MAX_SCOPE_OPTIONS + 2];
    memset(checked, 0, sizeof(checked));
    if (!cur[0] || strcmp(cur, "*") == 0) {
        checked[0] = 1;
    } else {
        for (int i = 0; i < nextra; i++) {
            for (int j = 1; j < count; j++) {
                if (strcmp(items[j], extra[i]) == 0)
                    checked[j] = 1;
            }
        }
    }
    for (;;) {
        int rc = tui_checklist(
            services ? "Allowed PAM services" : "Allowed PAM users",
            services ? "Check services allowed to use DeskKnock (or Allow any):"
                     : "Check users allowed to use DeskKnock (or Allow any):",
            ptrs, checked, count);
        if (rc != 0)
            return;
        if (checked[0]) {
            if (services)
                snprintf(cfg->allowed_services,
                         sizeof(cfg->allowed_services), "%s", "*");
            else
                snprintf(cfg->allowed_users,
                         sizeof(cfg->allowed_users), "%s", "*");
            return;
        }
        char out[256] = { 0 };
        size_t o = 0;
        int selected = 0;
        for (int i = 1; i < count; i++) {
            if (!checked[i])
                continue;
            size_t l = strlen(items[i]);
            if (o + (selected ? 1 : 0) + l >= sizeof(out))
                break;
            if (selected)
                out[o++] = ',';
            memcpy(out + o, items[i], l);
            o += l;
            selected++;
        }
        if (selected == 0) {
            ui_error_msg("Select at least one %s, or choose Allow any %s.",
                         services ? "service" : "user",
                         services ? "service" : "user");
            continue;
        }
        out[o] = '\0';
        char oerr[128] = { 0 };
        if (dk_config_set_option(cfg,
                                 services ? "allowed_services" : "allowed_users",
                                 out, oerr, sizeof(oerr)) != 0) {
            ui_error_msg("%s", oerr);
        }
        return;
    }
}

static void tui_edit_options(dk_config_t *cfg)
{
    const char *keys[] = {
        "phone_port", "window_ms", "tolerance_ms", "min_taps", "max_taps",
        "max_extra_taps", "response_grace_ms", "retransmit_ms", "retries",
        "key_code", "prompt", "allowed_users", "allowed_services",
        "require_local_console", "debug",
    };
    const size_t nkeys = sizeof(keys) / sizeof(keys[0]);
    const size_t idx_local = 13;
    const size_t idx_debug = 14;
    int sel = 0;
    char items[16][320];
    for (;;) {
        for (size_t i = 0; i < nkeys; i++) {
            switch (i) {
            case 0:
                snprintf(items[i], sizeof(items[i]), "phone_port = %u",
                         (unsigned)cfg->phone_port);
                break;
            case 1:
                snprintf(items[i], sizeof(items[i]), "window_ms = %u",
                         (unsigned)cfg->window_ms);
                break;
            case 2:
                snprintf(items[i], sizeof(items[i]), "tolerance_ms = %u",
                         (unsigned)cfg->tolerance_ms);
                break;
            case 3:
                snprintf(items[i], sizeof(items[i]), "min_taps = %u",
                         (unsigned)cfg->min_taps);
                break;
            case 4:
                snprintf(items[i], sizeof(items[i]), "max_taps = %u",
                         (unsigned)cfg->max_taps);
                break;
            case 5:
                snprintf(items[i], sizeof(items[i]), "max_extra_taps = %u",
                         (unsigned)cfg->max_extra_taps);
                break;
            case 6:
                snprintf(items[i], sizeof(items[i]), "response_grace_ms = %u",
                         (unsigned)cfg->response_grace_ms);
                break;
            case 7:
                snprintf(items[i], sizeof(items[i]), "retransmit_ms = %u",
                         (unsigned)cfg->retransmit_ms);
                break;
            case 8:
                snprintf(items[i], sizeof(items[i]), "retries = %u",
                         (unsigned)cfg->retries);
                break;
            case 9:
                snprintf(items[i], sizeof(items[i]), "key_code = %u",
                         (unsigned)cfg->key_code);
                break;
            case 10:
                snprintf(items[i], sizeof(items[i]), "prompt = %.100s",
                         cfg->prompt);
                break;
            case 11:
                snprintf(items[i], sizeof(items[i]), "allowed_users = %s",
                         scope_display(cfg->allowed_users));
                break;
            case 12:
                snprintf(items[i], sizeof(items[i]), "allowed_services = %s",
                         scope_display(cfg->allowed_services));
                break;
            case 13:
                snprintf(items[i], sizeof(items[i]),
                         "require_local_console = %s",
                         cfg->require_local_console ? "true" : "false");
                break;
            default:
                snprintf(items[i], sizeof(items[i]), "debug = %s",
                         cfg->debug ? "true" : "false");
                break;
            }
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
        if ((size_t)choice == idx_debug) {
            int d = ui_yesno("Debug logging", "Enable debug logging?", cfg->debug);
            if (d >= 0)
                cfg->debug = d;
            continue;
        }
        if ((size_t)choice == idx_local) {
            int d = ui_yesno(
                "Local console only",
                "Reject PAM requests with PAM_RHOST set (remote/SSH)?",
                cfg->require_local_console);
            if (d >= 0)
                cfg->require_local_console = d;
            continue;
        }
        if ((size_t)choice == 11) {
            edit_scope_list(cfg, 0);
            continue;
        }
        if ((size_t)choice == 12) {
            edit_scope_list(cfg, 1);
            continue;
        }
        char cur[256] = "";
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
        case 9: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg->key_code); break;
        case 10: snprintf(cur, sizeof(cur), "%s", cfg->prompt); break;
        case 11: snprintf(cur, sizeof(cur), "%s", cfg->allowed_users); break;
        case 12: snprintf(cur, sizeof(cur), "%s", cfg->allowed_services); break;
        default: break;
        }
        const char *help = NULL;
        if (choice == 10)
            help = "Text shown in the PAM prompt during capture.";
        else if (choice == 11)
            help = "Comma-separated PAM usernames allowed to use DeskKnock.\nLeave empty to allow any user.";
        else if (choice == 12)
            help = "Comma-separated PAM service names allowed to use DeskKnock.\nExamples: sudo,gdm-password,login,polkit-1\nLeave empty to allow any service.";
        char val[256];
        if (ui_input("Edit option", keys[choice], cur, help, val, sizeof(val)) != 0)
            continue;
        char oerr[128] = { 0 };
        if (dk_config_set_option(cfg, keys[choice], val, oerr, sizeof(oerr)) != 0)
            ui_error_msg("%s", oerr);
    }
}


/* ------------------------------------------------------------------ */
/* mDNS / DNS-SD discovery (via avahi-browse)                         */

typedef struct {
    char name[128];
    char address[64];
    uint16_t port;
    char pub_b64[2048];
    char model[64];
    int is_ipv6;
} dk_discovered_t;

#define DK_MAX_DISCOVERED 16

static int discover_phones(dk_discovered_t *out, size_t max, char *err,
                           size_t errlen)
{
    if (err && errlen)
        err[0] = '\0';
    const char *cmd;
    if (access("/usr/bin/timeout", X_OK) == 0 ||
        access("/bin/timeout", X_OK) == 0) {
        cmd = "timeout 3 avahi-browse -r -t -p _deskknock._udp 2>/dev/null";
    } else {
        cmd = "avahi-browse -r -t -p _deskknock._udp 2>/dev/null";
    }
    FILE *fp = popen(cmd, "r");
    if (!fp) {
        snprintf(err, errlen, "cannot run avahi-browse: %s", strerror(errno));
        return -1;
    }
    size_t n = 0;
    char *line = NULL;
    size_t cap = 0;
    ssize_t len;
    while ((len = getline(&line, &cap, fp)) != -1) {
        if (len < 2 || line[0] != '=' || line[1] != ';')
            continue;
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r'))
            line[--len] = '\0';
        char *fields[10];
        int nf = 0;
        fields[0] = line;
        for (char *q = line; *q && nf < 9; q++) {
            if (*q == ';') {
                *q = '\0';
                fields[++nf] = q + 1;
            }
        }
        if (nf < 9)
            continue;
        if (strcmp(fields[4], "_deskknock._udp") != 0)
            continue;
        uint32_t port = (uint32_t)strtoul(fields[8], NULL, 10);
        if (port == 0 || port > 65535)
            continue;
        dk_discovered_t d;
        memset(&d, 0, sizeof(d));
        snprintf(d.name, sizeof(d.name), "%s", fields[3]);
        snprintf(d.address, sizeof(d.address), "%s", fields[7]);
        d.port = (uint16_t)port;
        d.is_ipv6 = strcmp(fields[2], "IPv6") == 0;

        const char *t = fields[9];
        while ((t = strchr(t, '"')) != NULL) {
            t++;
            const char *e = strchr(t, '"');
            if (!e)
                break;
            size_t tl = (size_t)(e - t);
            if (tl >= 2047)
                tl = 2047;
            char kv[2048];
            memcpy(kv, t, tl);
            kv[tl] = '\0';
            char *eq = strchr(kv, '=');
            if (eq) {
                *eq = '\0';
                const char *v = eq + 1;
                if (strcmp(kv, "pub") == 0 && v[0])
                    snprintf(d.pub_b64, sizeof(d.pub_b64), "%s", v);
                else if (strcmp(kv, "model") == 0 && v[0])
                    snprintf(d.model, sizeof(d.model), "%s", v);
            }
            t = e + 1;
        }
        int dup = 0;
        for (size_t i = 0; i < n; i++) {
            if (out[i].port == d.port &&
                strcmp(out[i].address, d.address) == 0 &&
                strcmp(out[i].name, d.name) == 0) {
                dup = 1;
                break;
            }
        }
        if (!dup && n < max)
            out[n++] = d;
    }
    free(line);
    int st = pclose(fp);
    /* Prefer IPv4 when both families were reported for the same service. */
    size_t w = 0;
    for (size_t i = 0; i < n; i++) {
        if (out[i].is_ipv6) {
            int has_v4 = 0;
            for (size_t j = 0; j < n; j++) {
                if (!out[j].is_ipv6 &&
                    strcmp(out[j].name, out[i].name) == 0) {
                    has_v4 = 1;
                    break;
                }
            }
            if (has_v4)
                continue;
        }
        out[w++] = out[i];
    }
    n = w;
    if (n == 0) {
        int code = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        if (code == 127)
            snprintf(err, errlen,
                     "avahi-browse not installed (install avahi-utils or enter the phone IP manually)");
        else
            snprintf(err, errlen,
                     "no DeskKnock phones found via mDNS (check the phone app is running its listener on the same Wi-Fi)");
        return 0;
    }
    return (int)n;
}

/* TUI phone discovery. Returns 0 if a phone was selected, 1 for manual entry,
 * -1 if cancelled. */
static int tui_discover_phone(dk_config_t *cfg)
{
    if (tui_ensure_size() != 0)
        return -1;
    erase();
    tui_header("Phone discovery");
    tui_draw_panel();
    tui_center(6, "Searching the local network for DeskKnock phones (mDNS)...",
               A_BOLD);
    tui_center(8, "This can take up to 3 seconds", A_DIM);
    tui_footer("Searching via DNS-SD / _deskknock._udp ...");
    refresh();

    dk_discovered_t found[DK_MAX_DISCOVERED];
    char err[256] = { 0 };
    int n = discover_phones(found, DK_MAX_DISCOVERED, err, sizeof(err));
    if (n <= 0) {
        char msg[768];
        snprintf(msg, sizeof(msg),
                 "No DeskKnock phone was discovered automatically.\n\n%s\n\n"
                 "You can still enter the phone IP manually.",
                 err[0] ? err : "No matching service found.");
        ui_show_info("Phone discovery", msg, "Enter: continue", 0);
        return 1;
    }
    char labels[DK_MAX_DISCOVERED][512];
    const char *items[DK_MAX_DISCOVERED + 1];
    for (int i = 0; i < n; i++) {
        char extra[128] = "";
        if (found[i].model[0] && found[i].pub_b64[0])
            snprintf(extra, sizeof(extra), " — %s, key available",
                     found[i].model);
        else if (found[i].model[0])
            snprintf(extra, sizeof(extra), " — %s", found[i].model);
        else if (found[i].pub_b64[0])
            snprintf(extra, sizeof(extra), " — key available");
        snprintf(labels[i], sizeof(labels[i]), "%.127s — %.63s:%u%.127s",
                 found[i].name, found[i].address, (unsigned)found[i].port,
                 extra);
        items[i] = labels[i];
    }
    items[n] = "Enter phone IP manually";
    int sel = ui_menu("Phone discovery",
                      "Select a DeskKnock phone on your network:", items,
                      n + 1, 0);
    if (sel < 0)
        return -1;
    if (sel == n)
        return 1;
    if (found[sel].pub_b64[0]) {
        dk_config_t keycfg;
        dk_config_init(&keycfg);
        snprintf(keycfg.public_key_b64, sizeof(keycfg.public_key_b64), "%s",
                 found[sel].pub_b64);
        char fp[64] = { 0 };
        if (config_key_fingerprint(&keycfg, fp, sizeof(fp)) != 0) {
            ui_error_msg("Discovered public key is invalid; enter the phone "
                         "address and public key manually.");
            return 1;
        }
        char q[512];
        snprintf(q, sizeof(q),
                 "DNS-SD is unauthenticated. Compare this key fingerprint with "
                 "the one shown in the DeskKnock app:\n\n%s\n\n"
                 "Only confirm if both fingerprints match exactly.",
                 fp);
        int confirmed = ui_yesno("Verify phone key", q, 0);
        if (confirmed != 1) {
            ui_error_msg("Key fingerprint not confirmed. Enter the phone address "
                         "and public key manually and verify the fingerprint "
                         "shown in the summary.");
            return 1;
        }
    }
    snprintf(cfg->phone_ip, sizeof(cfg->phone_ip), "%s", found[sel].address);
    cfg->phone_port = found[sel].port;
    if (found[sel].pub_b64[0]) {
        cfg->public_key_file[0] = '\0';
        snprintf(cfg->public_key_b64, sizeof(cfg->public_key_b64), "%s",
                 found[sel].pub_b64);
    }
    return 0;
}

static int do_discover(void)
{
    dk_discovered_t found[DK_MAX_DISCOVERED];
    char err[256] = { 0 };
    int n = discover_phones(found, DK_MAX_DISCOVERED, err, sizeof(err));
    if (n <= 0) {
        fprintf(stderr, "%s\n",
                err[0] ? err : "No DeskKnock phones found via mDNS.");
        return 1;
    }
    printf("Discovered DeskKnock phones:\n");
    for (int i = 0; i < n; i++) {
        printf("  %d) %s — %s:%u", i + 1, found[i].name, found[i].address,
               (unsigned)found[i].port);
        if (found[i].model[0])
            printf(" (%s)", found[i].model);
        if (found[i].pub_b64[0])
            printf(" [public key available]");
        printf("\n");
        if (found[i].pub_b64[0]) {
            dk_config_t kc;
            dk_config_init(&kc);
            snprintf(kc.public_key_b64, sizeof(kc.public_key_b64), "%s",
                     found[i].pub_b64);
            char fp[64] = { 0 };
            if (config_key_fingerprint(&kc, fp, sizeof(fp)) == 0)
                printf("     key fingerprint: %s\n", fp);
        }
    }
    return 0;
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
        sb_appendf(sb, "[WARN] pam_deskknock.so not found in standard PAM module dirs "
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
            "deskknock-setup " SETUP_VERSION " — configure pam_deskknock on this machine\n"
            "\n"
            "Usage:\n"
            "  sudo deskknock-setup [options]           interactive setup wizard\n"
            "  deskknock-setup status [options]         show installed state\n"
            "  deskknock-setup test [--conf FILE]       run one live tap test\n"
            "  deskknock-setup try [options]            repeat live tap tests until Esc (no writes)\n"
            "  deskknock-setup pair [options]           pair with the phone by scanning a QR code\n"
            "  deskknock-setup discover                 list phones advertised via mDNS\n"
            "  sudo deskknock-setup restore             restore latest PAM/config backup\n"
            "\n"
            "(the legacy --status/--test/--try/--pair/--discover/--restore flags also work)\n"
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
            "  --key-code CODE          Linux key code or KEY_* name (overrides)\n"
            "  --prompt TEXT            Prompt text shown while capturing\n"
            "  --allowed-users LIST     Restrict PAM users (comma-separated)\n"
            "  --allowed-services LIST  Restrict PAM services (comma-separated)\n"
            "  --require-local-console  Reject PAM requests with PAM_RHOST set\n"
            "  --debug                  Verbose logging\n"
            "  --yes                    Non-interactive (requires required options)\n"
            "  --dry-run                Plan and print PAM preview without writing\n"
            "  --skip-test              Skip live tap test\n"
            "  --force                  Continue even if module is missing\n"
            "  --no-discover            Skip automatic mDNS discovery in the wizard\n"
            "  --no-tui                 Force plain line-based UI even on a TTY\n"
            "  --pair-ip IP             Local IPv4 address to put in the --pair QR (default: auto)\n"
            "  --pair-port PORT         UDP port to listen on during --pair (default: 47654)\n"
            "  --pair-timeout SEC       Seconds to wait for the phone during --pair (default: 120)\n"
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
    sb_appendf(&out, "deskknock-setup " SETUP_VERSION " — status (uid %u)\n",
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
            sb_appendf(&out, "  prompt: %s\n", cfg.prompt);
            sb_appendf(&out,
                       "  scope:  users=%s services=%s local_only=%s\n",
                       scope_display(cfg.allowed_users),
                       scope_display(cfg.allowed_services),
                       cfg.require_local_console ? "true" : "false");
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
            int patched = strstr(content, "pam_deskknock.so") != NULL;
            sb_appendf(&out, "PAM:      %s -> %s (%s)\n", pam_path, resolved,
                       patched ? "pam_deskknock configured"
                               : "pam_deskknock NOT configured");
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

static int do_try(const char *conf_path, const override_t *ov, size_t nov,
                  int debug)
{
    dk_config_t cfg;
    char err[256] = { 0 };
    if (load_existing_config(conf_path, &cfg) != 0)
        dk_config_init(&cfg);
    if (debug)
        cfg.debug = 1;
    char oerr[128] = { 0 };
    if (apply_overrides(&cfg, ov, nov, oerr, sizeof(oerr)) != 0) {
        ui_error_msg("Option error: %s", oerr);
        return 2;
    }
    if (dk_config_validate(&cfg, err, sizeof(err)) != 0) {
        ui_error_msg("Configuration error: %s", err);
        return 2;
    }
    if (validate_pubkey(&cfg, err, sizeof(err)) != 0) {
        ui_error_msg("Public key error: %s", err);
        return 2;
    }
    dk_log_set_debug(cfg.debug);
    if (!g_ui.active) {
        char fp[64] = { 0 };
        if (config_key_fingerprint(&cfg, fp, sizeof(fp)) == 0)
            printf("Key fingerprint: %s\n", fp);
        fflush(stdout);
    }
    ui_set_step(5, "Live test");
    int attempt = 1;
    for (;;) {
        ui_set_test_attempt(attempt);
        int rc = ui_run_live_test(&cfg, 1);
        if (rc == 2) {
            if (!g_ui.active) {
                printf("Stopped by Escape.\n");
                fflush(stdout);
            }
            return 0;
        }
        if (rc == 3) {
            if (g_ui.active)
                ui_error_msg("Phone rate limit reached; wait a minute and retry.");
            else {
                printf("Phone rate limit reached; wait a minute and retry.\n");
                fflush(stdout);
            }
            return 1;
        }
        if (rc < 0)
            return 1;
        attempt++;
    }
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
    ui_set_step(5, "Live test");
    return ui_run_live_test(&cfg, 0) == 0 ? 0 : 1;
}

static int print_pair_qr(const char *text)
{
#if defined(HAVE_QRENCODE)
    QRcode *qr = QRcode_encodeString(text, 0, QR_ECLEVEL_M, QR_MODE_8, 1);
    if (!qr)
        return -1;
    int margin = 4;
    int n = qr->width + margin * 2;
    fputs("\033[30m\033[47m", stdout);
    for (int y = 0; y < n; y += 2) {
        for (int x = 0; x < n; x++) {
            int gx = x - margin;
            int y0 = y - margin;
            int y1 = y + 1 - margin;
            int d0 = gx >= 0 && gx < qr->width && y0 >= 0 &&
                     y0 < qr->width && (qr->data[y0 * qr->width + gx] & 1);
            int d1 = gx >= 0 && gx < qr->width && y1 >= 0 &&
                     y1 < qr->width && (qr->data[y1 * qr->width + gx] & 1);
            if (d0 && d1)
                fputs("\xe2\x96\x88", stdout);
            else if (d0)
                fputs("\xe2\x96\x80", stdout);
            else if (d1)
                fputs("\xe2\x96\x84", stdout);
            else
                fputc(' ', stdout);
        }
        fputc('\n', stdout);
    }
    fputs("\033[0m", stdout);
    fflush(stdout);
    QRcode_free(qr);
    return 0;
#else
    (void)text;
    return -1;
#endif
}

static int is_virtual_iface(const char *name)
{
    static const char *const prefixes[] = {
        "lo", "docker", "br-", "veth", "virbr", "tun", "tap", "wg",
        "zt", "tailscale", "ppp", "dummy", "sit", "ip6tnl", "gre",
        "v4-", "rmnet", "ccmni", "podman", "cni", "flannel", "kube",
    };
    for (size_t i = 0; i < sizeof(prefixes) / sizeof(prefixes[0]); i++) {
        if (strncmp(name, prefixes[i], strlen(prefixes[i])) == 0)
            return 1;
    }
    return 0;
}

static int detect_local_ipv4(char *out, size_t cap)
{
    struct ifaddrs *ifas = NULL;
    if (getifaddrs(&ifas) != 0)
        return -1;
    int best = -1;
    char best_ip[INET_ADDRSTRLEN] = { 0 };
    for (struct ifaddrs *ifa = ifas; ifa; ifa = ifa->ifa_next) {
        if (!ifa->ifa_addr || ifa->ifa_addr->sa_family != AF_INET)
            continue;
        if (!(ifa->ifa_flags & IFF_UP) || (ifa->ifa_flags & IFF_LOOPBACK))
            continue;
        if (!ifa->ifa_name || is_virtual_iface(ifa->ifa_name))
            continue;
        struct sockaddr_in *sin = (struct sockaddr_in *)ifa->ifa_addr;
        uint32_t a = ntohl(sin->sin_addr.s_addr);
        if ((a >> 24) == 127 || a == 0 || (a >> 16) == 0xa9fe)
            continue;
        int score = 1;
        if ((a >> 24) == 10 || (a >> 20) == 0xac1 || (a >> 16) == 0xc0a8)
            score += 2;
        const char *nm = ifa->ifa_name;
        if (strncmp(nm, "wl", 2) == 0 || strncmp(nm, "wlan", 4) == 0)
            score += 10;
        else if (strncmp(nm, "en", 2) == 0 || strncmp(nm, "eth", 3) == 0)
            score += 9;
        else if (strncmp(nm, "usb", 3) == 0 || strncmp(nm, "rndis", 5) == 0)
            score += 5;
        char ip[INET_ADDRSTRLEN];
        if (!inet_ntop(AF_INET, &sin->sin_addr, ip, sizeof(ip)))
            continue;
        if (score > best) {
            best = score;
            snprintf(best_ip, sizeof(best_ip), "%s", ip);
        }
    }
    freeifaddrs(ifas);
    if (best < 0)
        return -1;
    snprintf(out, cap, "%s", best_ip);
    return 0;
}

static int do_pair(const char *conf_path, const char *backup_root,
                   const char *pair_ip_opt, uint16_t pair_port_opt,
                   int timeout_s, int yes)
{
#if !defined(HAVE_QRENCODE)
    (void)conf_path; (void)backup_root; (void)pair_ip_opt;
    (void)pair_port_opt; (void)timeout_s; (void)yes;
    fprintf(stderr,
            "Pairing mode needs libqrencode (install libqrencode-dev and rebuild).\n");
    return 1;
#else
    char local_ip[64] = { 0 };
    if (pair_ip_opt && *pair_ip_opt) {
        struct in_addr a4;
        if (inet_pton(AF_INET, pair_ip_opt, &a4) != 1) {
            fprintf(stderr, "invalid --pair-ip (numeric IPv4 required): %s\n",
                    pair_ip_opt);
            return 2;
        }
        snprintf(local_ip, sizeof(local_ip), "%s", pair_ip_opt);
    } else if (detect_local_ipv4(local_ip, sizeof(local_ip)) != 0) {
        fprintf(stderr,
                "could not detect a LAN IPv4 address; pass --pair-ip IP\n");
        return 2;
    }
    int sock = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        perror("socket");
        return 1;
    }
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof(addr));
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
    addr.sin_port = htons(pair_port_opt);
    if (bind(sock, (struct sockaddr *)&addr, sizeof(addr)) != 0) {
        perror("bind");
        close(sock);
        return 1;
    }
    socklen_t alen = sizeof(addr);
    if (getsockname(sock, (struct sockaddr *)&addr, &alen) != 0) {
        perror("getsockname");
        close(sock);
        return 1;
    }
    uint16_t port = ntohs(addr.sin_port);
    uint8_t nonce[DK_NONCE_LEN];
    if (RAND_bytes(nonce, (int)sizeof(nonce)) != 1) {
        fprintf(stderr, "RAND_bytes failed\n");
        close(sock);
        return 1;
    }
    char qr_text[256];
    if (dk_pair_qr_build(local_ip, port, nonce, qr_text, sizeof(qr_text)) != 0) {
        fprintf(stderr, "cannot build pairing QR payload\n");
        close(sock);
        return 1;
    }
    printf("Scan this QR code with the DeskKnock app (Pair with Linux):\n\n");
    if (print_pair_qr(qr_text) != 0) {
        fprintf(stderr, "QR rendering failed\n");
        close(sock);
        return 1;
    }
    printf("\nLinux pairing endpoint: %s:%u (waiting up to %d s)...\n"
           "If the phone cannot reach this address, check that the host "
           "firewall allows inbound UDP to this port and/or rerun with "
           "--pair-ip <LAN IP> [--pair-port PORT].\n",
           local_ip, (unsigned)port, timeout_s);
    fflush(stdout);

    char phone_ip[64] = { 0 };
    char pub_b64[2048] = { 0 };
    uint16_t phone_port = DK_DEFAULT_PORT;
    uint64_t deadline = ui_mono_ms() + (uint64_t)timeout_s * 1000ULL;
    for (;;) {
        uint64_t now = ui_mono_ms();
        if (now >= deadline)
            break;
        uint64_t remain = deadline - now;
        struct pollfd pfd = { .fd = sock, .events = POLLIN, .revents = 0 };
        int pr = poll(&pfd, 1, remain > 1000 ? 1000 : (int)remain);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            break;
        }
        if (pr == 0)
            continue;
        char pkt[DK_MAX_PACKET + 1];
        struct sockaddr_in peer;
        socklen_t plen = sizeof(peer);
        ssize_t n = recvfrom(sock, pkt, sizeof(pkt) - 1, 0,
                             (struct sockaddr *)&peer, &plen);
        if (n <= 0)
            continue;
        pkt[n] = '\0';
        char cand_pub[2048] = { 0 };
        uint16_t cand_port = DK_DEFAULT_PORT;
        char perr[256] = { 0 };
        if (dk_pair_response_verify(pkt, (size_t)n, nonce, cand_pub,
                                    sizeof(cand_pub), &cand_port, perr,
                                    sizeof(perr)) != 0) {
            fprintf(stderr, "ignoring pairing packet: %s\n", perr);
            continue;
        }
        char ipbuf[INET_ADDRSTRLEN];
        if (peer.sin_family != AF_INET ||
            !inet_ntop(AF_INET, &peer.sin_addr, ipbuf, sizeof(ipbuf))) {
            fprintf(stderr, "ignoring pairing packet with bad source\n");
            continue;
        }
        snprintf(phone_ip, sizeof(phone_ip), "%s", ipbuf);
        snprintf(pub_b64, sizeof(pub_b64), "%s", cand_pub);
        phone_port = cand_port ? cand_port : DK_DEFAULT_PORT;
        break;
    }
    close(sock);
    if (!pub_b64[0]) {
        fprintf(stderr,
                "pairing timed out (no valid phone response received on %s:%u)\n"
                "Check that the phone can reach %s:%u (host firewall / Wi-Fi "
                "client isolation) and that --pair-ip is the LAN address.\n",
                local_ip, (unsigned)port, local_ip, (unsigned)port);
        return 1;
    }

    dk_config_t cfg;
    if (load_existing_config(conf_path, &cfg) != 0)
        dk_config_init(&cfg);
    snprintf(cfg.phone_ip, sizeof(cfg.phone_ip), "%s", phone_ip);
    cfg.phone_port = phone_port;
    cfg.public_key_file[0] = '\0';
    snprintf(cfg.public_key_b64, sizeof(cfg.public_key_b64), "%s", pub_b64);
    char verr[256] = { 0 };
    if (dk_config_validate(&cfg, verr, sizeof(verr)) != 0 ||
        validate_pubkey(&cfg, verr, sizeof(verr)) != 0) {
        fprintf(stderr, "paired key/config invalid: %s\n", verr);
        return 1;
    }
    char fp[64] = { 0 };
    config_key_fingerprint(&cfg, fp, sizeof(fp));
    printf("\nPaired with phone %s (UDP port %u)\nPublic key:\n  %s\n"
           "Fingerprint:\n  %s\n",
           phone_ip, (unsigned)phone_port, pub_b64, fp);
    int write_it = yes;
    if (!write_it && isatty(STDIN_FILENO)) {
        char q[PATH_MAX + 128];
        snprintf(q, sizeof(q),
                 "Write phone_ip, phone_port, and public_key_b64 to %s?",
                 conf_path);
        if (prompt_yesno(q, 1) == 1)
            write_it = 1;
    }
    if (write_it) {
        struct stat cst;
        if (stat(conf_path, &cst) == 0) {
            backup_info_t binfo;
            char berr[256] = { 0 };
            if (create_backup(backup_root, NULL, conf_path, &binfo, berr,
                              sizeof(berr)) != 0) {
                fprintf(stderr, "config backup failed: %s\n", berr);
                return 1;
            }
            printf("Backed up existing config to %s\n", binfo.dir);
        }
        sbuf_t text = { 0 };
        write_config_text(&cfg, &text);
        char werr[256] = { 0 };
        uid_t uid = geteuid() == 0 ? 0 : geteuid();
        gid_t gid = geteuid() == 0 ? 0 : getegid();
        if (write_atomic(conf_path, text.data ? text.data : "", text.len,
                         0640, uid, gid, werr, sizeof(werr)) != 0) {
            fprintf(stderr, "writing %s failed: %s\n", conf_path, werr);
            sb_free(&text);
            return 1;
        }
        sb_free(&text);
        printf("Wrote %s (mode 0640)\n", conf_path);
    } else {
        printf("\nNot written. Add these lines to %s:\n"
               "phone_ip = %s\nphone_port = %u\npublic_key_b64 = %s\n",
               conf_path, phone_ip, (unsigned)phone_port, pub_b64);
    }
    return 0;
#endif
}

int main(int argc, char **argv)
{
    setlocale(LC_ALL, "");
    int mode_status = 0, mode_test = 0, mode_try = 0, mode_pair = 0;
    int mode_restore = 0, mode_discover = 0;
    int yes = 0, dry_run = 0, skip_test = 0, force = 0, debug = 0;
    int no_discover = 0;
    int pair_timeout = 120;
    uint16_t pair_port = DK_DEFAULT_PAIR_PORT;
    const char *pair_ip = NULL;
    const char *conf_path = DK_DEFAULT_CONF;
    const char *pam_opt = NULL;
    const char *backup_root = SETUP_DEFAULT_BACKUP_DIR;
    override_t ov[32];
    char ov_keys[32][32];
    size_t nov = 0;

    for (int i = 1; i < argc; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--help") == 0 || strcmp(a, "-h") == 0 ||
            strcmp(a, "help") == 0) {
            usage(stdout);
            return 0;
        } else if (strcmp(a, "--status") == 0 || strcmp(a, "status") == 0) {
            mode_status = 1;
        } else if (strcmp(a, "--test") == 0 || strcmp(a, "test") == 0) {
            mode_test = 1;
        } else if (strcmp(a, "--try") == 0 || strcmp(a, "try") == 0) {
            mode_try = 1;
        } else if (strcmp(a, "--pair") == 0 || strcmp(a, "pair") == 0) {
            mode_pair = 1;
        } else if (strcmp(a, "--pair-ip") == 0 && i + 1 < argc) {
            pair_ip = argv[++i];
        } else if (strcmp(a, "--pair-port") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long v = strtoul(argv[++i], &end, 10);
            if (!end || *end || v == 0 || v > 65535) {
                fprintf(stderr, "invalid --pair-port (1..65535)\n");
                return 2;
            }
            pair_port = (uint16_t)v;
        } else if (strcmp(a, "--pair-timeout") == 0 && i + 1 < argc) {
            char *end = NULL;
            long v = strtol(argv[++i], &end, 10);
            if (!end || *end || v < 1 || v > 3600) {
                fprintf(stderr, "invalid --pair-timeout (1..3600 seconds)\n");
                return 2;
            }
            pair_timeout = (int)v;
        } else if (strcmp(a, "--restore") == 0 || strcmp(a, "restore") == 0) {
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
        } else if (strcmp(a, "--require-local-console") == 0) {
            if (nov >= sizeof(ov) / sizeof(ov[0])) {
                fprintf(stderr, "too many overrides\n");
                return 2;
            }
            snprintf(ov_keys[nov], sizeof(ov_keys[nov]), "require_local_console");
            ov[nov].key = ov_keys[nov];
            ov[nov].value = "true";
            nov++;
        } else if (strcmp(a, "--no-tui") == 0) {
            g_ui.no_tui = 1;
        } else if (strcmp(a, "--discover") == 0 || strcmp(a, "discover") == 0) {
            mode_discover = 1;
        } else if (strcmp(a, "--no-discover") == 0) {
            no_discover = 1;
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
                    strcmp(a, "--key-code") == 0 ||
                    strcmp(a, "--prompt") == 0 ||
                    strcmp(a, "--allowed-users") == 0 ||
                    strcmp(a, "--allowed-services") == 0)) {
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

    if (mode_status + mode_test + mode_try + mode_pair +
            (int)mode_restore + mode_discover > 1) {
        fprintf(stderr,
                "Use only one of status, test, try, pair, restore, discover\n");
        return 2;
    }
    if (mode_discover)
        return do_discover();
    if (mode_pair)
        return do_pair(conf_path, backup_root, pair_ip, pair_port,
                       pair_timeout, yes);
    if (mode_restore) {
        char err[512] = { 0 };
        if (restore_backup_dir(backup_root, conf_path, pam_opt, err,
                               sizeof(err)) != 0) {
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
    if (mode_try)
        return do_try(conf_path, ov, nov, debug);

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
    ui_set_step(1, "Preflight");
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
        ui_set_step(2, "Phone");
        char buf[2048];
        int have_phone = 0;
        if (g_ui.active && !no_discover) {
            int dr = tui_discover_phone(&cfg);
            if (dr < 0)
                return 1;
            if (dr == 0)
                have_phone = 1;
        }
        if (!have_phone) {
            for (;;) {
                if (ui_input("Phone address", "Phone LAN IP", cfg.phone_ip,
                             "Numeric IPv4 or IPv6 address of the phone.",
                             buf, 64) != 0)
                    return 1;
                if (valid_numeric_ip(buf)) {
                    snprintf(cfg.phone_ip, sizeof(cfg.phone_ip), "%.*s", (int)sizeof(cfg.phone_ip) - 1, buf);
                    break;
                }
                ui_error_msg("Enter a numeric IPv4 or IPv6 address.");
            }
        }

        ui_set_step(3, "Key");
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

        ui_set_step(4, "Options");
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
                { "prompt", "prompt", "" },
                { "allowed_users", "allowed_users", "" },
                { "allowed_services", "allowed_services", "" },
            };
            for (size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++) {
                char cur[256];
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
                case 9: snprintf(cur, sizeof(cur), "%u", (unsigned)cfg.key_code); break;
                case 10: snprintf(cur, sizeof(cur), "%s", cfg.prompt); break;
                case 11: snprintf(cur, sizeof(cur), "%s", cfg.allowed_users); break;
                default: snprintf(cur, sizeof(cur), "%s", cfg.allowed_services); break;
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
            int lc = prompt_yesno("Require local console (reject remote PAM_RHOST)?",
                                  cfg.require_local_console);
            if (lc >= 0)
                cfg.require_local_console = lc;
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

    ui_set_step(4, "Summary");
    sbuf_t summary = { 0 };
    sb_appendf(&summary, "Phone:   %s:%u\n", cfg.phone_ip,
               (unsigned)cfg.phone_port);
    sb_appendf(&summary, "Key:     %s\n",
               cfg.public_key_b64[0] ? "inline public_key_b64"
                                     : cfg.public_key_file);
    sb_appendf(&summary, "Prompt:  %s\n", cfg.prompt);
    char key_fp[64] = { 0 };
    if (config_key_fingerprint(&cfg, key_fp, sizeof(key_fp)) == 0)
        sb_appendf(&summary, "Key fingerprint (compare with the phone app):\n  %s\n",
                   key_fp);
    sb_appendf(&summary,
               "Tuning:  window=%u ms tolerance=%u ms extra=%u min=%u max=%u key=%u\n",
               (unsigned)cfg.window_ms, (unsigned)cfg.tolerance_ms,
               (unsigned)cfg.max_extra_taps, (unsigned)cfg.min_taps,
               (unsigned)cfg.max_taps, (unsigned)cfg.key_code);
    sb_appendf(&summary,
               "Scope:   users=%s services=%s local_console_only=%s\n",
               scope_display(cfg.allowed_users),
               scope_display(cfg.allowed_services),
               cfg.require_local_console ? "true" : "false");
    if (g_ui.active) {
        ui_show_info("Summary", summary.data ? summary.data : "",
                     "Enter: continue", 0);
    } else {
        printf("\n=== Summary ===\n%s", summary.data ? summary.data : "");
    }
    sb_free(&summary);

    ui_set_step(5, "Live test");
    if (!skip_test) {
        if (yes) {
            ui_set_test_attempt(1);
            if (ui_run_live_test(&cfg, 0) != 0) {
                ui_error_msg("Live test failed.");
                return 1;
            }
        } else {
            int do_t = ui_yesno("Live tap test", "Run live tap test now?", 1);
            if (do_t < 0)
                return 1;
            int attempt = 1;
            while (do_t) {
                ui_set_test_attempt(attempt);
                int rc = ui_run_live_test(&cfg, 0);
                attempt++;
                if (rc == 0) {
                    const char *items[] = {
                        "Test again (practice)",
                        "Continue to PAM setup",
                        "Adjust tolerance_ms",
                        "Cancel",
                    };
                    int sel = ui_menu("Live test passed — keep practicing?",
                                      "What would you like to do next?",
                                      items, 4, 0);
                    if (sel < 0)
                        sel = 3;
                    if (sel == 0)
                        continue;
                    if (sel == 1)
                        break;
                    if (sel == 2) {
                        char def[32];
                        char buf[32];
                        snprintf(def, sizeof(def), "%u",
                                 (unsigned)cfg.tolerance_ms);
                        if (ui_input("Tolerance", "tolerance_ms", def,
                                     "Inclusive maximum difference per tap interval (0..1000 ms).",
                                     buf, sizeof(buf)) == 0 &&
                            dk_config_set_option(&cfg, "tolerance_ms", buf,
                                                 oerr, sizeof(oerr)) != 0)
                            ui_error_msg("Invalid tolerance: %s", oerr);
                        continue;
                    }
                    ui_show_info("Cancelled", "Nothing written.\n",
                                 "Enter: exit", 0);
                    return 1;
                } else {
                    const char *items[] = {
                        "Retry test",
                        "Adjust tolerance_ms",
                        "Continue without a passing test",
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
                            dk_config_set_option(&cfg, "tolerance_ms", buf,
                                                 oerr, sizeof(oerr)) != 0)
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
    }

    if (!pam_found) {
        ui_error_msg("No PAM auth target detected. Re-run with --pam-auth FILE.");
        return 1;
    }
    if (!module_ok && !force) {
        ui_error_msg("pam_deskknock.so is not installed; run 'sudo make install' "
                     "or pass --force.");
        return 1;
    }

    pam_plan_t plan;
    if (build_pam_plan(pam_path, conf_path, &plan, err, sizeof(err)) != 0) {
        ui_error_msg("PAM planning error: %s", err);
        return 1;
    }

    ui_set_step(6, "PAM");
    sbuf_t plan_text = { 0 };
    sb_appendf(&plan_text, "Target: %s%s\n", plan.target_path,
               strcmp(plan.target_path, plan.display_path) != 0
                   ? " (resolved symlink)" : "");
    if (plan.already_configured) {
        sb_appendf(&plan_text, "pam_deskknock.so is already present; no PAM change needed.\n");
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
        restore_backup_dir(backup_root, conf_path, pam_opt, rerr,
                           sizeof(rerr));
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
            if (restore_backup_dir(backup_root, conf_path, pam_opt, rerr,
                                   sizeof(rerr)) == 0)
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

    ui_set_step(7, "Done");
    sbuf_t done = { 0 };
    sb_appendf(&done, "Config: %s (mode 0640)\n", conf_path);
    sb_appendf(&done, "PAM: %s\n",
               wrote_pam ? plan.target_path : "(no change needed)");
    sb_appendf(&done, "Backup: %s\n\n", binfo.dir);
    sb_appendf(&done,
               "Rollback: sudo deskknock-setup restore --backup-dir %s "
               "--conf %s --pam-auth %s\n"
               "Test: run 'sudo -k -v' and tap the key, or lock the screen.\n",
               backup_root, binfo.config_path, plan.target_path);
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
