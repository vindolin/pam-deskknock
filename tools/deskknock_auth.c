/* Standalone one-shot authentication attempt for diagnostics and testing.
 * Uses the same capture/session code as the PAM module, but prints the result
 * to stderr/stdout instead of returning a PAM status. */
#include "deskknock/capture.h"
#include "deskknock/config.h"
#include "deskknock/log.h"
#include "deskknock/session.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void usage(FILE *f)
{
    fprintf(f,
            "Usage: deskknock-auth [--conf FILE] [--debug] [key=value ...]\n"
            "\n"
            "Runs one challenge/capture/verify exchange against the configured\n"
            "phone and prints the tap deltas and verdict. The process needs read\n"
            "access to /dev/input/event* (root or the 'input' group).\n"
            "\n"
            "  --conf FILE   Config file (default %s)\n"
            "  --debug       Verbose logging to stderr\n"
            "  key=value     Override any config option (e.g. phone_ip=1.2.3.4)\n"
            "\n"
            "Exit status: 0 authenticated, 1 authentication failed, 2 setup error.\n",
            DK_DEFAULT_CONF);
}

static void print_deltas(const char *label, const uint32_t *d, size_t n)
{
    printf("%s [", label);
    for (size_t i = 0; i < n; i++)
        printf("%s%u", i ? "," : "", d[i]);
    printf("]");
}

int main(int argc, char **argv)
{
    const char *conf_path = DK_DEFAULT_CONF;
    int debug = 0;
    char **overrides = calloc((size_t)argc + 1, sizeof(char *));
    size_t noverrides = 0;
    if (!overrides) {
        fprintf(stderr, "out of memory\n");
        return 2;
    }

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--conf") == 0 && i + 1 < argc) {
            conf_path = argv[++i];
        } else if (strcmp(argv[i], "--debug") == 0) {
            debug = 1;
        } else if (strcmp(argv[i], "-h") == 0 ||
                   strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            free(overrides);
            return 0;
        } else if (strchr(argv[i], '=')) {
            overrides[noverrides++] = argv[i];
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            usage(stderr);
            free(overrides);
            return 2;
        }
    }

    dk_config_t cfg;
    dk_config_init(&cfg);
    char err[256] = { 0 };
    if (dk_config_load_file(&cfg, conf_path, err, sizeof(err)) != 0) {
        fprintf(stderr, "config error (%s): %s\n", conf_path, err);
        free(overrides);
        return 2;
    }
    for (size_t i = 0; i < noverrides; i++) {
        char *eq = strchr(overrides[i], '=');
        *eq = '\0';
        char oerr[128] = { 0 };
        if (dk_config_set_option(&cfg, overrides[i], eq + 1, oerr,
                                 sizeof(oerr)) != 0) {
            fprintf(stderr, "option error %s: %s\n", overrides[i], oerr);
            free(overrides);
            return 2;
        }
    }
    if (debug)
        cfg.debug = 1;
    if (dk_config_validate(&cfg, err, sizeof(err)) != 0) {
        fprintf(stderr, "config error: %s\n", err);
        free(overrides);
        return 2;
    }
    dk_log_set_debug(cfg.debug);
    dk_log_set_handler(NULL);

    dk_capture_t *cap = dk_capture_create(cfg.key_code);
    if (!cap) {
        fprintf(stderr, "out of memory\n");
        free(overrides);
        return 2;
    }
    int ndev = dk_capture_open_devices(cap, cfg.debug);
    if (ndev <= 0) {
        fprintf(stderr,
                "no usable /dev/input/event* devices for key_code %u "
                "(need root or 'input' group read access)\n",
                cfg.key_code);
        dk_capture_free(cap);
        free(overrides);
        return 2;
    }
    printf("watching %d input device(s), key_code=%u; phone=%s:%u\n", ndev,
           cfg.key_code, cfg.phone_ip, cfg.phone_port);
    fflush(stdout);

    dk_session_result_t res;
    if (dk_session_run(&cfg, cap, &res, cfg.debug) != 0) {
        fprintf(stderr, "internal error\n");
        dk_capture_free(cap);
        free(overrides);
        return 2;
    }
    print_deltas("linux_deltas_ms", res.linux_deltas, res.linux_count);
    printf(" phone_deltas_ms ");
    print_deltas("", res.phone_deltas, res.phone_count);
    printf("\n");

    int rc;
    if (res.status == DK_OK) {
        printf("OK: %s\n", res.detail);
        rc = 0;
    } else {
        printf("FAIL: %s: %s\n", dk_status_str(res.status), res.detail);
        rc = 1;
    }
    dk_capture_free(cap);
    free(overrides);
    return rc;
}
