/* pam_deskknock — shared protocol constants. */
#ifndef PAM_DESKKNOCK_H
#define PAM_DESKKNOCK_H

#include <stddef.h>
#include <stdint.h>

#define DK_VERSION 1
#define DK_NONCE_LEN 32
#define DK_DEFAULT_PORT 47653
#define DK_MAX_PACKET 1400
#define DK_MAX_TAPS 16
#define DK_MIN_TAPS 4
#define DK_DEFAULT_WINDOW_MS 3500
#define DK_DEFAULT_TOLERANCE_MS 15
#define DK_DEFAULT_RESPONSE_GRACE_MS 1500
#define DK_DEFAULT_RETRANSMIT_MS 400
#define DK_DEFAULT_RETRIES 2
#define DK_DEFAULT_MAX_EXTRA_TAPS 2
#define DK_MAX_EXTRA_TAPS 4
#define DK_MAX_DELTA_MS 600000u

/* Linux KEY_RIGHTCTRL (linux/input-event-codes.h). */
#define DK_DEFAULT_KEY_CODE 97

#define DK_DEFAULT_CONF "/etc/pam_deskknock.conf"

/* Domain separator prepended to every signed payload. */
#define DK_SIGN_DOMAIN "pam_deskknock/v1\n"
#define DK_SIGN_DOMAIN_LEN (sizeof(DK_SIGN_DOMAIN) - 1U)

/* ECDSA P-256 DER signatures are at most 72 bytes; keep headroom. */
#define DK_MAX_SIG_LEN 128

#endif /* PAM_DESKKNOCK_H */
