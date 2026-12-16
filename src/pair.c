#include "deskknock/pair.h"

#include "deskknock/base64.h"
#include "deskknock/crypto.h"
#include "deskknock/json.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void pair_set_err(char *err, size_t errlen, const char *msg)
{
    if (err && errlen)
        snprintf(err, errlen, "%s", msg);
}

int dk_pair_qr_build(const char *ip, uint16_t port,
                     const uint8_t nonce[DK_NONCE_LEN], char *out,
                     size_t cap)
{
    if (!ip || !*ip || port == 0 || !nonce || !out || cap == 0)
        return -1;
    for (const char *p = ip; *p; p++) {
        unsigned char c = (unsigned char)*p;
        if (c <= 0x20 || c == '|' || c == 0x7f)
            return -1;
    }
    char nonce_b64[64];
    if (dk_b64_encode(nonce, DK_NONCE_LEN, nonce_b64, sizeof(nonce_b64)) != 0)
        return -1;
    int n = snprintf(out, cap, "%s|%s|%u|%s", DK_PAIR_QR_TAG, ip,
                     (unsigned)port, nonce_b64);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    return 0;
}

int dk_pair_payload(const uint8_t nonce[DK_NONCE_LEN],
                    const uint8_t *pub_der, size_t pub_der_len, uint8_t *buf,
                    size_t cap, size_t *outlen)
{
    if (!nonce || !pub_der || pub_der_len == 0 || !buf || !outlen)
        return -1;
    size_t need = DK_PAIR_DOMAIN_LEN + DK_NONCE_LEN + pub_der_len;
    if (cap < need)
        return -1;
    size_t off = 0;
    memcpy(buf + off, DK_PAIR_DOMAIN, DK_PAIR_DOMAIN_LEN);
    off += DK_PAIR_DOMAIN_LEN;
    memcpy(buf + off, nonce, DK_NONCE_LEN);
    off += DK_NONCE_LEN;
    memcpy(buf + off, pub_der, pub_der_len);
    off += pub_der_len;
    *outlen = off;
    return 0;
}

int dk_pair_response_verify(const char *buf, size_t len,
                            const uint8_t expect_nonce[DK_NONCE_LEN],
                            char *pub_b64_out, size_t pub_cap,
                            uint16_t *phone_port_out, char *err,
                            size_t errlen)
{
    if (!buf || !expect_nonce || len == 0 || len > DK_MAX_PACKET) {
        pair_set_err(err, errlen, "invalid pairing packet");
        return -1;
    }
    json_value_t *root = json_parse(buf, len);
    if (!root) {
        pair_set_err(err, errlen, "malformed pairing packet");
        return -1;
    }
    int rc = -1;
    uint8_t nonce[DK_NONCE_LEN];
    size_t nonce_len = 0;
    uint8_t pub_der[2048];
    size_t pub_der_len = 0;
    uint8_t sig[DK_MAX_SIG_LEN];
    size_t sig_len = 0;
    uint16_t port = DK_DEFAULT_PORT;
    EVP_PKEY *key = NULL;
    uint8_t payload[3072];
    size_t payload_len = 0;

    if (root->type != JSON_OBJECT) {
        pair_set_err(err, errlen, "pairing packet is not an object");
        goto done;
    }
    uint64_t v = 0;
    if (json_get_uint(json_obj_get(root, "v"), &v) != 0 || v != DK_VERSION) {
        pair_set_err(err, errlen, "unsupported pairing version");
        goto done;
    }
    size_t tlen = 0;
    const char *type = json_get_str(json_obj_get(root, "type"), &tlen);
    if (!type || tlen != 4 || memcmp(type, "pair", 4) != 0) {
        pair_set_err(err, errlen, "unexpected pairing packet type");
        goto done;
    }
    const char *nonce_s = json_get_str(json_obj_get(root, "nonce"), &tlen);
    if (!nonce_s ||
        dk_b64_decode(nonce_s, tlen, nonce, sizeof(nonce), &nonce_len) != 0 ||
        nonce_len != DK_NONCE_LEN) {
        pair_set_err(err, errlen, "invalid pairing nonce encoding");
        goto done;
    }
    if (CRYPTO_memcmp(nonce, expect_nonce, DK_NONCE_LEN) != 0) {
        pair_set_err(err, errlen, "pairing nonce mismatch");
        goto done;
    }
    const char *pub_s = json_get_str(json_obj_get(root, "pub"), &tlen);
    size_t pub_len = tlen;
    if (!pub_s || pub_len == 0 || pub_len >= 2000 ||
        dk_b64_decode(pub_s, pub_len, pub_der, sizeof(pub_der), &pub_der_len) != 0 ||
        pub_der_len == 0) {
        pair_set_err(err, errlen, "invalid public key encoding");
        goto done;
    }
    const json_value_t *port_v = json_obj_get(root, "port");
    if (port_v) {
        uint64_t p = 0;
        if (json_get_uint(port_v, &p) != 0 || p == 0 || p > 65535) {
            pair_set_err(err, errlen, "invalid phone port");
            goto done;
        }
        port = (uint16_t)p;
    }
    const char *sig_s = json_get_str(json_obj_get(root, "sig"), &tlen);
    if (!sig_s || tlen == 0 || tlen > 180 ||
        dk_b64_decode(sig_s, tlen, sig, sizeof(sig), &sig_len) != 0 ||
        sig_len == 0 || sig_len > DK_MAX_SIG_LEN) {
        pair_set_err(err, errlen, "invalid pairing signature encoding");
        goto done;
    }
    if (dk_pubkey_load_spki_b64(pub_s, &key, err, errlen) != 0)
        goto done;
    if (dk_pair_payload(nonce, pub_der, pub_der_len, payload, sizeof(payload),
                        &payload_len) != 0) {
        pair_set_err(err, errlen, "cannot build pairing payload");
        goto done;
    }
    if (dk_ecdsa_verify(key, payload, payload_len, sig, sig_len, err,
                        errlen) != 0)
        goto done;
    if (pub_b64_out && pub_cap) {
        if (pub_len + 1 > pub_cap) {
            pair_set_err(err, errlen, "public key output buffer too small");
            goto done;
        }
        memcpy(pub_b64_out, pub_s, pub_len);
        pub_b64_out[pub_len] = '\0';
    }
    if (phone_port_out)
        *phone_port_out = port;
    rc = 0;
done:
    EVP_PKEY_free(key);
    json_free(root);
    return rc;
}
