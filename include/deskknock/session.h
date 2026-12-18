#ifndef DESKKNOCK_SESSION_H
#define DESKKNOCK_SESSION_H

#include "deskknock/capture.h"
#include "deskknock/config.h"
#include "deskknock/deskknock.h"

#include <stddef.h>
#include <stdint.h>

typedef enum {
    DK_OK = 0,
    DK_FAIL_CONFIG,
    DK_FAIL_KEY,
    DK_FAIL_RNG,
    DK_FAIL_NETWORK,
    DK_FAIL_TIMEOUT,
    DK_FAIL_MALFORMED,
    DK_FAIL_NONCE,
    DK_FAIL_SIGNATURE,
    DK_FAIL_TOO_FEW_TAPS,
    DK_FAIL_TAP_COUNT,
    DK_FAIL_TAP_MISMATCH,
    DK_FAIL_REMOTE,
    DK_FAIL_ABORTED,
    DK_FAIL_UNEXPECTED_KEY,
    DK_FAIL_INTERNAL
} dk_status_t;

typedef struct {
    dk_status_t status;
    uint32_t linux_deltas[DK_MAX_TAPS];
    size_t linux_count;
    uint32_t phone_deltas[DK_MAX_TAPS];
    size_t phone_count;
    uint32_t worst_diff_ms;
    char detail[256];
} dk_session_result_t;

const char *dk_status_str(dk_status_t status);
/* 1 if the failure should be reported as PAM_AUTH_ERR (a validly signed
 * response failed tap verification), 0 if it should be PAM_IGNORE (module
 * unavailable, timeout, or unauthenticated/forged network packets). */
int dk_status_is_proof_failure(dk_status_t status);

/* Run one full challenge/capture/verify exchange using cfg and the fds in cap.
 * The capture must not be reused concurrently. Returns 0 if res->status was
 * filled, -1 only on invalid arguments. */
int dk_session_run(const dk_config_t *cfg, dk_capture_t *cap,
                   dk_session_result_t *res, int debug);

typedef void (*dk_progress_fn)(void *user, uint32_t elapsed_ms,
                               uint32_t window_ms);
/* Same as dk_session_run, with an optional progress callback invoked at
 * elapsed 0, at each whole second boundary inside the capture window, and
 * once with elapsed == window_ms when the capture window ends. */
int dk_session_run_ex(const dk_config_t *cfg, dk_capture_t *cap,
                      dk_session_result_t *res, int debug,
                      dk_progress_fn progress, void *user);

#endif
