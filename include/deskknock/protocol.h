#ifndef DESKKNOCK_PROTOCOL_H
#define DESKKNOCK_PROTOCOL_H

#include "deskknock/deskknock.h"

#include <stddef.h>
#include <stdint.h>

typedef struct {
    uint8_t nonce[DK_NONCE_LEN];
    uint32_t window_ms;
} dk_challenge_t;

typedef struct {
    uint8_t nonce[DK_NONCE_LEN];
    uint32_t deltas_ms[DK_MAX_TAPS];
    size_t tap_count;
    uint8_t signature[DK_MAX_SIG_LEN];
    size_t signature_len;
} dk_response_t;

typedef struct {
    uint8_t nonce[DK_NONCE_LEN];
    char code[32];
} dk_error_t;

typedef enum {
    DK_MATCH_OK = 0,
    DK_MATCH_TOO_FEW,
    DK_MATCH_COUNT,
    DK_MATCH_INTERVAL,
    DK_MATCH_INVALID
} dk_match_status_t;

/* All encode functions write a NUL-terminated JSON packet and set *outlen to
 * the byte length excluding the NUL. They return 0 on success, -1 on error. */
int dk_challenge_encode(const dk_challenge_t *ch, char *buf, size_t cap,
                        size_t *outlen);
int dk_challenge_decode(const char *buf, size_t len, dk_challenge_t *out);

int dk_response_encode(const dk_response_t *resp, char *buf, size_t cap,
                       size_t *outlen);
int dk_response_decode(const char *buf, size_t len, dk_response_t *out);

int dk_error_encode(const uint8_t nonce[DK_NONCE_LEN], const char *code,
                    char *buf, size_t cap, size_t *outlen);
int dk_error_decode(const char *buf, size_t len, dk_error_t *out);

/* Canonical binary payload signed by the phone:
 *   "pam_deskknock/v1\n" || nonce[32] || uint8 tap_count || uint32_be deltas[n]
 */
int dk_signed_payload(const uint8_t nonce[DK_NONCE_LEN],
                      const uint32_t *deltas_ms, size_t count, uint8_t *buf,
                      size_t cap, size_t *outlen);

/* Compare relative tap intervals (deltas are relative to the first tap, which
 * must be 0). Counts must match, count >= min_taps, and every interval must
 * differ by at most tolerance_ms (inclusive). */
dk_match_status_t dk_match_taps(const uint32_t *linux_deltas, size_t linux_count,
                                const uint32_t *phone_deltas, size_t phone_count,
                                uint32_t min_taps, uint32_t tolerance_ms,
                                uint32_t *worst_diff_ms);

/* Like dk_match_taps, but the phone response may contain up to max_extra
 * extra events (e.g. ringing peaks). It searches for an ordered subset of
 * phone events of exactly linux_count entries whose relative intervals match
 * every Linux interval within tolerance_ms. When phone_count == linux_count
 * this is identical to dk_match_taps. */
dk_match_status_t dk_match_taps_allow_extra(
    const uint32_t *linux_deltas, size_t linux_count,
    const uint32_t *phone_deltas, size_t phone_count, uint32_t min_taps,
    uint32_t tolerance_ms, uint32_t max_extra, uint32_t *worst_diff_ms);

#endif
