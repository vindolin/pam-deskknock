/* pam_deskknock — PAM authentication via keyboard/phone seismic co-presence. */
#include "deskknock/capture.h"
#include "deskknock/config.h"
#include "deskknock/log.h"
#include "deskknock/session.h"

#include <security/pam_appl.h>
#include <security/pam_modules.h>
#include <security/pam_ext.h>

#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#define PAM_DESKKNOCK_EXPORT __attribute__((visibility("default")))

static void pam_log_handler(int level, const char *msg)
{
    int prio = LOG_DEBUG;
    switch (level) {
    case DK_LOG_DEBUG: prio = LOG_DEBUG; break;
    case DK_LOG_INFO: prio = LOG_INFO; break;
    case DK_LOG_WARN: prio = LOG_WARNING; break;
    case DK_LOG_ERR: prio = LOG_ERR; break;
    }
    syslog(LOG_AUTHPRIV | prio, "%s", msg);
}

typedef struct {
    pam_handle_t *pamh;
    int enabled;
    int have_last;
    int ansi;
    int frames;
    uint32_t last_ms;
} pam_countdown_t;

#define PAM_PROGRESS_BAR_WIDTH 20

static void pam_countdown_cb(void *user, uint32_t elapsed_ms,
                             uint32_t window_ms)
{
    pam_countdown_t *cd = user;
    if (!cd->enabled)
        return;
    uint32_t elapsed = elapsed_ms > window_ms ? window_ms : elapsed_ms;
    if (cd->have_last && elapsed == cd->last_ms)
        return;
    cd->have_last = 1;
    cd->last_ms = elapsed;

    uint32_t filled = window_ms
        ? (uint32_t)(((uint64_t)elapsed * PAM_PROGRESS_BAR_WIDTH +
                      window_ms - 1) / window_ms)
        : PAM_PROGRESS_BAR_WIDTH;
    if (filled > PAM_PROGRESS_BAR_WIDTH)
        filled = PAM_PROGRESS_BAR_WIDTH;
    char bar[PAM_PROGRESS_BAR_WIDTH + 1];
    for (uint32_t i = 0; i < PAM_PROGRESS_BAR_WIDTH; i++)
        bar[i] = i < filled ? '#' : '-';
    bar[PAM_PROGRESS_BAR_WIDTH] = '\0';
    uint32_t pct = window_ms
        ? (uint32_t)(((uint64_t)elapsed * 100 + window_ms - 1) / window_ms)
        : 100;
    if (pct > 100)
        pct = 100;
    char msg[128];
    const char *prefix = "";
    if (cd->ansi && cd->frames > 0)
        prefix = "\r\033[1A\033[2K";
    snprintf(msg, sizeof(msg), "%s[%s] %u%%", prefix, bar, (unsigned)pct);
    cd->frames++;
    if (pam_info(cd->pamh, "%s", msg) != PAM_SUCCESS)
        cd->enabled = 0;
}

static int split_arg(const char *arg, const char **key, size_t *key_len,
                     const char **val)
{
    const char *eq = strchr(arg, '=');
    if (!eq)
        return 0;
    *key = arg;
    *key_len = (size_t)(eq - arg);
    *val = eq + 1;
    return 1;
}

PAM_DESKKNOCK_EXPORT int pam_sm_authenticate(pam_handle_t *pamh, int flags,
                                            int argc, const char **argv)
{
    (void)flags;
    openlog("pam_deskknock", LOG_PID, LOG_AUTHPRIV);
    dk_log_set_handler(pam_log_handler);

    const char *conf_path = DK_DEFAULT_CONF;
    int arg_debug = 0;
    int rc = PAM_IGNORE;

    for (int i = 0; i < argc; i++) {
        if (!argv[i])
            continue;
        if (strcmp(argv[i], "debug") == 0) {
            arg_debug = 1;
            continue;
        }
        const char *key = NULL, *val = NULL;
        size_t klen = 0;
        if (!split_arg(argv[i], &key, &klen, &val))
            continue;
        if (klen == 4 && memcmp(key, "conf", 4) == 0)
            conf_path = val;
    }

    dk_log_set_debug(arg_debug);

    dk_config_t cfg;
    dk_config_init(&cfg);
    char err[256] = { 0 };
    if (dk_config_load_file(&cfg, conf_path, err, sizeof(err)) != 0) {
        dk_log(DK_LOG_ERR, "cannot load config %s: %s", conf_path, err);
        goto out;
    }

    /* Re-parse argv for overrides now that config is loaded. */
    for (int i = 0; i < argc; i++) {
        if (!argv[i] || strcmp(argv[i], "debug") == 0)
            continue;
        const char *key = NULL, *val = NULL;
        size_t klen = 0;
        if (!split_arg(argv[i], &key, &klen, &val))
            continue;
        if (klen == 4 && memcmp(key, "conf", 4) == 0)
            continue;
        char kbuf[64];
        if (klen >= sizeof(kbuf)) {
            dk_log(DK_LOG_ERR, "PAM argument key too long");
            goto out;
        }
        memcpy(kbuf, key, klen);
        kbuf[klen] = '\0';
        char oerr[128] = { 0 };
        if (dk_config_set_option(&cfg, kbuf, val, oerr, sizeof(oerr)) != 0) {
            dk_log(DK_LOG_ERR, "invalid PAM option %s: %s", argv[i], oerr);
            goto out;
        }
    }
    if (arg_debug)
        cfg.debug = 1;
    dk_log_set_debug(cfg.debug);
    if (dk_config_validate(&cfg, err, sizeof(err)) != 0) {
        dk_log(DK_LOG_ERR, "invalid configuration: %s", err);
        goto out;
    }

    dk_capture_t *cap = dk_capture_create(cfg.key_code);
    if (!cap) {
        dk_log(DK_LOG_ERR, "out of memory");
        goto out;
    }
    int ndev = dk_capture_open_devices(cap, cfg.debug);
    if (ndev < 0) {
        dk_log(DK_LOG_ERR, "failed to set up input capture");
        dk_capture_free(cap);
        goto out;
    }
    if (ndev == 0) {
        dk_log(DK_LOG_WARN,
               "no /dev/input/event* device supports key_code %u; "
               "is the user in the 'input' group?",
               cfg.key_code);
        dk_capture_free(cap);
        goto out;
    }

    /* Show a visible prompt in the PAM conversation while taps are captured.
     * Some display managers/lockscreens ignore PAM_TEXT_INFO, but terminals
     * (sudo, login, su, TTY) display it. */
    pam_countdown_t countdown = {
        .pamh = pamh,
        .enabled = 1,
        .have_last = 0,
        .ansi = isatty(STDIN_FILENO) || isatty(STDOUT_FILENO) ||
                isatty(STDERR_FILENO),
        .frames = 0,
        .last_ms = 0,
    };
    if (pam_info(pamh, "Knock, Knock Who's There?") != PAM_SUCCESS) {
        dk_log(DK_LOG_DEBUG, "pam_info(\"Knock, Knock Who's There?\") was not delivered");
        countdown.enabled = 0;
    }

    dk_session_result_t res;
    if (dk_session_run_ex(&cfg, cap, &res, cfg.debug, pam_countdown_cb,
                          &countdown) != 0) {
        dk_capture_free(cap);
        goto out;
    }
    if (res.status == DK_OK) {
        rc = PAM_SUCCESS;
    } else {
        dk_log(DK_LOG_INFO, "authentication failed: %s (%s)",
               dk_status_str(res.status), res.detail);
        rc = dk_status_is_proof_failure(res.status) ? PAM_AUTH_ERR : PAM_IGNORE;
    }
    dk_capture_free(cap);

out:
    dk_log_set_handler(NULL);
    closelog();
    return rc;
}

PAM_DESKKNOCK_EXPORT int pam_sm_setcred(pam_handle_t *pamh, int flags, int argc,
                                       const char **argv)
{
    (void)pamh;
    (void)flags;
    (void)argc;
    (void)argv;
    return PAM_SUCCESS;
}
