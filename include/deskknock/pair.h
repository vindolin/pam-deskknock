#ifndef DESKKNOCK_PAIR_H
#define DESKKNOCK_PAIR_H

#include "deskknock/deskknock.h"

#include <stddef.h>
#include <stdint.h>

/* Pairing protocol v1:
 *   QR payload: "DKPAIR1|<linux-ip>|<udp-port>|<base64 nonce>"
 *   Signed bytes: "deskknock-pair/v1\n" || nonce[32] || SPKI DER
 *   Phone reply JSON: {"v":1,"type":"pair","nonce":..,"pub":..,"port":..,"sig":..}
 */
#define DK_DEFAULT_PAIR_PORT 47654
#define DK_PAIR_QR_TAG "DKPAIR1"
#define DK_PAIR_DOMAIN "deskknock-pair/v1\n"
#define DK_PAIR_DOMAIN_LEN (sizeof(DK_PAIR_DOMAIN) - 1U)

int dk_pair_qr_build(const char *ip, uint16_t port,
                     const uint8_t nonce[DK_NONCE_LEN], char *out,
                     size_t cap);
int dk_pair_payload(const uint8_t nonce[DK_NONCE_LEN],
                    const uint8_t *pub_der, size_t pub_der_len, uint8_t *buf,
                    size_t cap, size_t *outlen);
int dk_pair_response_verify(const char *buf, size_t len,
                            const uint8_t expect_nonce[DK_NONCE_LEN],
                            char *pub_b64_out, size_t pub_cap,
                            uint16_t *phone_port_out, char *err,
                            size_t errlen);

#endif
