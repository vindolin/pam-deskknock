#include "test_util.h"
#include "deskknock/base64.h"
#include "deskknock/crypto.h"
#include "deskknock/pair.h"
#include "deskknock/protocol.h"

#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>

static int build_response(EVP_PKEY *key, const uint8_t nonce[DK_NONCE_LEN],
                          const uint8_t *pub_der, size_t pub_der_len,
                          uint16_t port, char *out, size_t cap, size_t *outlen)
{
    char pub_b64[2048];
    if (dk_b64_encode(pub_der, pub_der_len, pub_b64, sizeof(pub_b64)) != 0)
        return -1;
    uint8_t payload[3072];
    size_t plen = 0;
    if (dk_pair_payload(nonce, pub_der, pub_der_len, payload, sizeof(payload),
                        &plen) != 0)
        return -1;
    uint8_t sig[DK_MAX_SIG_LEN];
    size_t siglen = 0;
    char err[128] = { 0 };
    if (dk_ecdsa_sign(key, payload, plen, sig, sizeof(sig), &siglen, err,
                      sizeof(err)) != 0)
        return -1;
    char nonce_b64[64];
    char sig_b64[256];
    if (dk_b64_encode(nonce, DK_NONCE_LEN, nonce_b64, sizeof(nonce_b64)) != 0 ||
        dk_b64_encode(sig, siglen, sig_b64, sizeof(sig_b64)) != 0)
        return -1;
    int n = snprintf(out, cap,
                     "{\"v\":1,\"type\":\"pair\",\"nonce\":\"%s\","
                     "\"pub\":\"%s\",\"port\":%u,\"sig\":\"%s\"}",
                     nonce_b64, pub_b64, (unsigned)port, sig_b64);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    *outlen = (size_t)n;
    return 0;
}

int main(void)
{
    char err[256] = { 0 };
    EVP_PKEY *key = NULL, *alt = NULL;
    CHECK(dk_generate_p256(&key, err, sizeof(err)) == 0);
    CHECK(dk_generate_p256(&alt, err, sizeof(err)) == 0);
    if (!key || !alt)
        return 1;
    char pub_b64[2048];
    CHECK(dk_spki_der_b64(key, pub_b64, sizeof(pub_b64), err, sizeof(err)) == 0);
    uint8_t pub_der[2048];
    size_t pub_der_len = 0;
    CHECK(dk_b64_decode(pub_b64, strlen(pub_b64), pub_der, sizeof(pub_der),
                        &pub_der_len) == 0);

    uint8_t nonce[DK_NONCE_LEN];
    for (size_t i = 0; i < sizeof(nonce); i++)
        nonce[i] = (uint8_t)(i * 3 + 1);
    char qr[512];
    CHECK(dk_pair_qr_build("192.168.178.20", 41234, nonce, qr, sizeof(qr)) == 0);
    CHECK(strncmp(qr, "DKPAIR1|192.168.178.20|41234|", 29) == 0);
    CHECK(dk_pair_qr_build("bad ip", 41234, nonce, qr, sizeof(qr)) != 0);
    CHECK(dk_pair_qr_build("192.168.1.1", 0, nonce, qr, sizeof(qr)) != 0);

    char pkt[DK_MAX_PACKET];
    size_t pkt_len = 0;
    CHECK(build_response(key, nonce, pub_der, pub_der_len, 47653, pkt,
                         sizeof(pkt), &pkt_len) == 0);
    char out_pub[2048] = { 0 };
    uint16_t out_port = 0;
    CHECK(dk_pair_response_verify(pkt, pkt_len, nonce, out_pub, sizeof(out_pub),
                                  &out_port, err, sizeof(err)) == 0);
    CHECK_STR_EQ(out_pub, pub_b64);
    CHECK_UINT_EQ(out_port, 47653);

    /* Wrong nonce, wrong signature, and wrong key must fail. */
    uint8_t bad_nonce[DK_NONCE_LEN];
    memcpy(bad_nonce, nonce, sizeof(bad_nonce));
    bad_nonce[0] ^= 1;
    CHECK(dk_pair_response_verify(pkt, pkt_len, bad_nonce, out_pub,
                                  sizeof(out_pub), &out_port, err,
                                  sizeof(err)) != 0);

    size_t corrupt = pkt_len - 5;
    pkt[corrupt] = (pkt[corrupt] == 'A') ? 'B' : 'A';
    CHECK(dk_pair_response_verify(pkt, pkt_len, nonce, out_pub, sizeof(out_pub),
                                  &out_port, err, sizeof(err)) != 0);
    pkt[corrupt] = (pkt[corrupt] == 'B') ? 'A' : 'B';

    CHECK(build_response(alt, nonce, pub_der, pub_der_len, 47653, pkt,
                         sizeof(pkt), &pkt_len) == 0);
    CHECK(dk_pair_response_verify(pkt, pkt_len, nonce, out_pub, sizeof(out_pub),
                                  &out_port, err, sizeof(err)) != 0);

    EVP_PKEY_free(key);
    EVP_PKEY_free(alt);
    return TEST_SUMMARY();
}
