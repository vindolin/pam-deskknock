#include "test_util.h"
#include "deskknock/crypto.h"
#include "deskknock/base64.h"
#include "deskknock/protocol.h"

#include <openssl/ec.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static EVP_PKEY *make_p384(void)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    EVP_PKEY *key = NULL;
    if (!ctx)
        return NULL;
    int ok = EVP_PKEY_keygen_init(ctx) > 0 &&
             EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_secp384r1) > 0 &&
             EVP_PKEY_keygen(ctx, &key) > 0;
    EVP_PKEY_CTX_free(ctx);
    if (!ok) {
        EVP_PKEY_free(key);
        return NULL;
    }
    return key;
}

int main(void)
{
    char err[256] = { 0 };
    EVP_PKEY *k1 = NULL, *k2 = NULL;
    CHECK(dk_generate_p256(&k1, err, sizeof(err)) == 0);
    CHECK(dk_generate_p256(&k2, err, sizeof(err)) == 0);
    if (!k1 || !k2)
        return 1;

    const uint8_t msg[] = "pam_deskknock test message";
    uint8_t sig[DK_MAX_SIG_LEN];
    size_t siglen = 0;
    CHECK(dk_ecdsa_sign(k1, msg, sizeof(msg) - 1, sig, sizeof(sig), &siglen,
                        err, sizeof(err)) == 0);
    CHECK(siglen > 0 && siglen <= DK_MAX_SIG_LEN);
    CHECK(dk_ecdsa_verify(k1, msg, sizeof(msg) - 1, sig, siglen, err,
                          sizeof(err)) == 0);
    CHECK(dk_ecdsa_verify(k2, msg, sizeof(msg) - 1, sig, siglen, err,
                          sizeof(err)) != 0);

    uint8_t msg2[sizeof(msg)];
    memcpy(msg2, msg, sizeof(msg));
    msg2[3] ^= 1;
    CHECK(dk_ecdsa_verify(k1, msg2, sizeof(msg) - 1, sig, siglen, err,
                          sizeof(err)) != 0);

    uint8_t sig2[DK_MAX_SIG_LEN];
    memcpy(sig2, sig, siglen);
    sig2[siglen / 2] ^= 1;
    CHECK(dk_ecdsa_verify(k1, msg, sizeof(msg) - 1, sig2, siglen, err,
                          sizeof(err)) != 0);
    CHECK(dk_ecdsa_verify(k1, msg, sizeof(msg) - 1, sig2, 3, err,
                          sizeof(err)) != 0);

    /* SPKI base64 roundtrip and tamper rejection. */
    char b64[2048];
    CHECK(dk_spki_der_b64(k1, b64, sizeof(b64), err, sizeof(err)) == 0);
    EVP_PKEY *loaded = NULL;
    CHECK(dk_pubkey_load_spki_b64(b64, &loaded, err, sizeof(err)) == 0);
    CHECK(loaded != NULL);
    if (loaded) {
        CHECK(dk_ecdsa_verify(loaded, msg, sizeof(msg) - 1, sig, siglen, err,
                              sizeof(err)) == 0);
        EVP_PKEY_free(loaded);
    }
    CHECK(dk_spki_der_b64(k1, b64, 16, err, sizeof(err)) != 0);
    CHECK(dk_spki_der_b64(k1, b64, sizeof(b64), err, sizeof(err)) == 0);
    b64[8] = (b64[8] == 'A') ? 'B' : 'A';
    loaded = NULL;
    CHECK(dk_pubkey_load_spki_b64(b64, &loaded, err, sizeof(err)) != 0);
    CHECK(loaded == NULL);

    /* PEM file IO and private key permissions. */
    char priv_path[] = "/tmp/deskknock_priv_XXXXXX";
    int fd = mkstemp(priv_path);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    char pub_path[] = "/tmp/deskknock_pub_XXXXXX";
    fd = mkstemp(pub_path);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);

    CHECK(dk_write_private_pem(k1, priv_path, err, sizeof(err)) == 0);
    CHECK(dk_write_public_pem(k1, pub_path, err, sizeof(err)) == 0);
    struct stat st;
    CHECK(stat(priv_path, &st) == 0);
    CHECK_UINT_EQ(st.st_mode & 0777, 0600);
    EVP_PKEY *pemkey = NULL;
    CHECK(dk_pubkey_load_pem_file(pub_path, &pemkey, err, sizeof(err)) == 0);
    if (pemkey) {
        CHECK(dk_ecdsa_verify(pemkey, msg, sizeof(msg) - 1, sig, siglen, err,
                              sizeof(err)) == 0);
        EVP_PKEY_free(pemkey);
    }
    CHECK(dk_pubkey_load_pem_file(priv_path, &pemkey, err, sizeof(err)) != 0);
    CHECK(dk_pubkey_load_pem_file("/nonexistent", &pemkey, err,
                                  sizeof(err)) != 0);
    unlink(priv_path);
    unlink(pub_path);

    /* Untrusted public key files (writable or symlinked) are rejected. */
    char pub2[] = "/tmp/deskknock_pub2_XXXXXX";
    fd = mkstemp(pub2);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    CHECK(dk_write_public_pem(k1, pub2, err, sizeof(err)) == 0);
    CHECK(chmod(pub2, 0666) == 0);
    CHECK(dk_pubkey_load_pem_file(pub2, &pemkey, err, sizeof(err)) != 0);
    CHECK(chmod(pub2, 0644) == 0);
    char pub_link[] = "/tmp/deskknock_pub_link_XXXXXX";
    fd = mkstemp(pub_link);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    unlink(pub_link);
    CHECK(symlink(pub2, pub_link) == 0);
    CHECK(dk_pubkey_load_pem_file(pub_link, &pemkey, err, sizeof(err)) != 0);
    unlink(pub_link);
    unlink(pub2);

    /* Writing over a symlink must replace the link, not follow it. */
    char target_path[] = "/tmp/deskknock_target_XXXXXX";
    int tfd = mkstemp(target_path);
    CHECK(tfd >= 0);
    if (tfd >= 0)
        close(tfd);
    char link_path[] = "/tmp/deskknock_link_XXXXXX";
    int lfd = mkstemp(link_path);
    CHECK(lfd >= 0);
    if (lfd >= 0)
        close(lfd);
    unlink(link_path);
    CHECK(symlink(target_path, link_path) == 0);
    CHECK(dk_write_public_pem(k1, link_path, err, sizeof(err)) == 0);
    struct stat lst;
    CHECK(lstat(link_path, &lst) == 0);
    CHECK(S_ISREG(lst.st_mode) && !S_ISLNK(lst.st_mode));
    struct stat tst;
    CHECK(stat(target_path, &tst) == 0);
    CHECK_UINT_EQ(tst.st_size, 0);
    unlink(target_path);
    unlink(link_path);

    /* Non-P-256 keys must be rejected on every load path. */
    EVP_PKEY *p384 = make_p384();
    CHECK(p384 != NULL);
    if (p384) {
        char p384_b64[2048];
        CHECK(dk_spki_der_b64(p384, p384_b64, sizeof(p384_b64), err,
                              sizeof(err)) == 0);
        loaded = NULL;
        CHECK(dk_pubkey_load_spki_b64(p384_b64, &loaded, err,
                                      sizeof(err)) != 0);
        CHECK(loaded == NULL);
        char tmpl[] = "/tmp/deskknock_p384_XXXXXX";
        int pfd = mkstemp(tmpl);
        if (pfd >= 0)
            close(pfd);
        CHECK(dk_write_public_pem(p384, tmpl, err, sizeof(err)) == 0);
        CHECK(dk_pubkey_load_pem_file(tmpl, &loaded, err, sizeof(err)) != 0);
        unlink(tmpl);
        EVP_PKEY_free(p384);
    }

    /* Full response verification path. */
    dk_response_t resp;
    memset(&resp, 0, sizeof(resp));
    for (size_t i = 0; i < DK_NONCE_LEN; i++)
        resp.nonce[i] = (uint8_t)(i * 7);
    resp.deltas_ms[0] = 0;
    resp.deltas_ms[1] = 55;
    resp.deltas_ms[2] = 120;
    resp.deltas_ms[3] = 200;
    resp.tap_count = 4;
    uint8_t payload[128];
    size_t plen = 0;
    CHECK(dk_signed_payload(resp.nonce, resp.deltas_ms, resp.tap_count, payload,
                            sizeof(payload), &plen) == 0);
    CHECK(dk_ecdsa_sign(k1, payload, plen, resp.signature,
                        sizeof(resp.signature), &resp.signature_len, err,
                        sizeof(err)) == 0);
    CHECK(dk_ecdsa_verify_response(k1, &resp, err, sizeof(err)) == 0);
    resp.deltas_ms[2] = 121;
    CHECK(dk_ecdsa_verify_response(k1, &resp, err, sizeof(err)) != 0);
    resp.deltas_ms[2] = 120;
    resp.nonce[0] ^= 1;
    CHECK(dk_ecdsa_verify_response(k1, &resp, err, sizeof(err)) != 0);

    EVP_PKEY_free(k1);
    EVP_PKEY_free(k2);
    return TEST_SUMMARY();
}
