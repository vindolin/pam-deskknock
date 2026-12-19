#include "deskknock/crypto.h"

#include "deskknock/base64.h"

#include <errno.h>
#include <stdarg.h>
#include <fcntl.h>
#include <limits.h>
#include <openssl/bio.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static void set_err(char *err, size_t errlen, const char *fmt, ...)
    __attribute__((format(printf, 3, 4)));

static void set_err(char *err, size_t errlen, const char *fmt, ...)
{
    if (!err || errlen == 0)
        return;
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(err, errlen, fmt, ap);
    va_end(ap);
}

static void set_openssl_err(char *err, size_t errlen, const char *what)
{
    if (!err || errlen == 0) {
        ERR_clear_error();
        return;
    }
    unsigned long e = ERR_get_error();
    if (e == 0) {
        snprintf(err, errlen, "%s", what);
        return;
    }
    char ebuf[160];
    ERR_error_string_n(e, ebuf, sizeof(ebuf));
    snprintf(err, errlen, "%s: %s", what, ebuf);
    while (ERR_get_error() != 0) {
    }
}

static int check_p256(EVP_PKEY *key, char *err, size_t errlen)
{
    if (EVP_PKEY_is_a(key, "EC") != 1) {
        set_err(err, errlen, "public key is not an EC key");
        return -1;
    }
    char group[64];
    size_t glen = 0;
    if (EVP_PKEY_get_utf8_string_param(key, OSSL_PKEY_PARAM_GROUP_NAME, group,
                                       sizeof(group), &glen) != 1) {
        set_err(err, errlen, "cannot determine EC group");
        return -1;
    }
    if (strcmp(group, "prime256v1") != 0 && strcmp(group, "P-256") != 0 &&
        strcmp(group, "secp256r1") != 0) {
        set_err(err, errlen, "EC key must use P-256 (got %s)", group);
        return -1;
    }
    return 0;
}

int dk_pubkey_load_pem_file(const char *path, EVP_PKEY **out, char *err,
                            size_t errlen)
{
    if (!path || !out) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    *out = NULL;
    int fd = open(path, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) {
        set_err(err, errlen, "cannot open public key file %s: %s", path,
                strerror(errno));
        return -1;
    }
    struct stat st;
    if (fstat(fd, &st) != 0) {
        set_err(err, errlen, "cannot stat public key file %s: %s", path,
                strerror(errno));
        close(fd);
        return -1;
    }
    if (!S_ISREG(st.st_mode)) {
        set_err(err, errlen, "public key file %s is not a regular file", path);
        close(fd);
        return -1;
    }
    if (!((st.st_uid == 0) ||
          (geteuid() != 0 && st.st_uid == geteuid()))) {
        set_err(err, errlen,
                "public key file %s must be owned by root (or the invoking "
                "user when not running as root)", path);
        close(fd);
        return -1;
    }
    if ((st.st_mode & 0022) != 0) {
        set_err(err, errlen,
                "public key file %s must not be group/other-writable", path);
        close(fd);
        return -1;
    }
    BIO *bio = BIO_new_fd(fd, BIO_CLOSE);
    if (!bio) {
        set_err(err, errlen, "cannot open public key file %s", path);
        close(fd);
        return -1;
    }
    EVP_PKEY *key = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);
    if (!key) {
        set_openssl_err(err, errlen, "cannot parse public key PEM");
        return -1;
    }
    if (check_p256(key, err, errlen) != 0) {
        EVP_PKEY_free(key);
        return -1;
    }
    *out = key;
    return 0;
}

int dk_pubkey_load_spki_b64(const char *b64, EVP_PKEY **out, char *err,
                            size_t errlen)
{
    if (!b64 || !out) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    *out = NULL;
    uint8_t der[2048];
    size_t der_len = 0;
    if (dk_b64_decode(b64, strlen(b64), der, sizeof(der), &der_len) != 0 ||
        der_len == 0) {
        set_err(err, errlen, "invalid base64 public key");
        return -1;
    }
    const unsigned char *p = der;
    EVP_PKEY *key = d2i_PUBKEY(NULL, &p, (long)der_len);
    if (!key) {
        set_openssl_err(err, errlen, "cannot parse SPKI public key");
        return -1;
    }
    if (p != der + der_len) {
        set_err(err, errlen, "trailing data after public key");
        EVP_PKEY_free(key);
        return -1;
    }
    if (check_p256(key, err, errlen) != 0) {
        EVP_PKEY_free(key);
        return -1;
    }
    *out = key;
    return 0;
}

int dk_pubkey_load(const dk_config_t *cfg, EVP_PKEY **out, char *err,
                   size_t errlen)
{
    if (!cfg || !out) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    if (cfg->public_key_b64[0] != '\0')
        return dk_pubkey_load_spki_b64(cfg->public_key_b64, out, err, errlen);
    if (cfg->public_key_file[0] != '\0')
        return dk_pubkey_load_pem_file(cfg->public_key_file, out, err, errlen);
    set_err(err, errlen, "no public key configured");
    return -1;
}

int dk_ecdsa_sign(EVP_PKEY *key, const uint8_t *msg, size_t msg_len,
                  uint8_t *sig, size_t sig_cap, size_t *sig_len, char *err,
                  size_t errlen)
{
    if (!key || !msg || !sig || !sig_len) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        set_openssl_err(err, errlen, "EVP_MD_CTX_new failed");
        return -1;
    }
    size_t slen = sig_cap;
    int ok = EVP_DigestSignInit(ctx, NULL, EVP_sha256(), NULL, key) == 1 &&
             EVP_DigestSign(ctx, sig, &slen, msg, msg_len) == 1;
    if (!ok) {
        set_openssl_err(err, errlen, "ECDSA signing failed");
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    EVP_MD_CTX_free(ctx);
    *sig_len = slen;
    return 0;
}

int dk_ecdsa_verify(EVP_PKEY *key, const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len, char *err,
                    size_t errlen)
{
    if (!key || !msg || !sig || sig_len == 0) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    if (!ctx) {
        set_openssl_err(err, errlen, "EVP_MD_CTX_new failed");
        return -1;
    }
    int rc = EVP_DigestVerifyInit(ctx, NULL, EVP_sha256(), NULL, key);
    if (rc != 1) {
        set_openssl_err(err, errlen, "EVP_DigestVerifyInit failed");
        EVP_MD_CTX_free(ctx);
        return -1;
    }
    rc = EVP_DigestVerify(ctx, sig, sig_len, msg, msg_len);
    EVP_MD_CTX_free(ctx);
    if (rc == 1)
        return 0;
    if (rc == 0) {
        set_err(err, errlen, "signature verification failed");
        return -1;
    }
    set_openssl_err(err, errlen, "signature verification error");
    return -1;
}

int dk_ecdsa_verify_response(EVP_PKEY *key, const dk_response_t *resp,
                             char *err, size_t errlen)
{
    if (!key || !resp) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    uint8_t payload[128];
    size_t plen = 0;
    if (dk_signed_payload(resp->nonce, resp->deltas_ms, resp->tap_count, payload,
                          sizeof(payload), &plen) != 0) {
        set_err(err, errlen, "cannot encode signed payload");
        return -1;
    }
    return dk_ecdsa_verify(key, payload, plen, resp->signature,
                           resp->signature_len, err, errlen);
}

static int generate_ec_key(int nid, EVP_PKEY **out)
{
    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, NULL);
    if (!ctx)
        return -1;
    int ok = EVP_PKEY_keygen_init(ctx) > 0 &&
             EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, nid) > 0 &&
             EVP_PKEY_keygen(ctx, out) > 0;
    EVP_PKEY_CTX_free(ctx);
    return ok ? 0 : -1;
}

int dk_generate_p256(EVP_PKEY **out, char *err, size_t errlen)
{
    if (!out) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    *out = NULL;
    if (generate_ec_key(NID_X9_62_prime256v1, out) != 0 || !*out) {
        EVP_PKEY_free(*out);
        *out = NULL;
        set_openssl_err(err, errlen, "P-256 key generation failed");
        return -1;
    }
    if (check_p256(*out, err, errlen) != 0) {
        EVP_PKEY_free(*out);
        *out = NULL;
        return -1;
    }
    return 0;
}

static int write_mem_bio(int fd, BIO *bio, const char *what, char *err,
                         size_t errlen)
{
    char *data = NULL;
    long len = BIO_get_mem_data(bio, &data);
    if (len <= 0) {
        set_err(err, errlen, "cannot serialize %s", what);
        return -1;
    }
    size_t off = 0;
    while (off < (size_t)len) {
        ssize_t n = write(fd, data + off, (size_t)len - off);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            set_err(err, errlen, "write %s failed: %s", what, strerror(errno));
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

/* Write PEM data via a same-directory temp file and rename.  This never
 * follows a symlink at the destination (rename replaces the link itself) and
 * guarantees the final file has exactly the requested mode. */
static int write_pem_atomic(const char *path, BIO *bio, mode_t mode,
                            const char *what, char *err, size_t errlen)
{
    char tmpl[PATH_MAX];
    const char *slash = strrchr(path, '/');
    int n;
    if (slash) {
        n = snprintf(tmpl, sizeof(tmpl), "%.*s/.deskknock-key.tmp.XXXXXX",
                     (int)(slash - path), path);
    } else {
        n = snprintf(tmpl, sizeof(tmpl), ".deskknock-key.tmp.XXXXXX");
    }
    if (n < 0 || (size_t)n >= sizeof(tmpl)) {
        set_err(err, errlen, "path too long: %s", path);
        return -1;
    }
    int fd = mkstemp(tmpl);
    if (fd < 0) {
        set_err(err, errlen, "cannot create %s: %s", path, strerror(errno));
        return -1;
    }
    int rc = -1;
    if (fchmod(fd, mode) != 0) {
        set_err(err, errlen, "fchmod %s failed: %s", path, strerror(errno));
        goto out;
    }
    if (write_mem_bio(fd, bio, what, err, errlen) != 0)
        goto out;
    if (fsync(fd) != 0) {
        set_err(err, errlen, "fsync %s failed: %s", path, strerror(errno));
        goto out;
    }
    if (close(fd) != 0) {
        fd = -1;
        set_err(err, errlen, "close %s failed: %s", path, strerror(errno));
        goto out;
    }
    fd = -1;
    if (rename(tmpl, path) != 0) {
        set_err(err, errlen, "rename %s failed: %s", path, strerror(errno));
        goto out;
    }
    return 0;
out:
    if (fd >= 0)
        close(fd);
    unlink(tmpl);
    return rc;
}

int dk_write_private_pem(EVP_PKEY *key, const char *path, char *err,
                         size_t errlen)
{
    if (!key || !path) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        set_openssl_err(err, errlen, "BIO_new failed");
        return -1;
    }
    int ok = PEM_write_bio_PrivateKey(bio, key, NULL, NULL, 0, NULL, NULL) == 1;
    if (!ok) {
        set_openssl_err(err, errlen, "cannot serialize private key");
        BIO_free(bio);
        return -1;
    }
    int rc = write_pem_atomic(path, bio, 0600, "private key", err, errlen);
    BIO_free(bio);
    return rc;
}

int dk_write_public_pem(EVP_PKEY *key, const char *path, char *err,
                        size_t errlen)
{
    if (!key || !path) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) {
        set_openssl_err(err, errlen, "BIO_new failed");
        return -1;
    }
    int ok = PEM_write_bio_PUBKEY(bio, key) == 1;
    if (!ok) {
        set_openssl_err(err, errlen, "cannot serialize public key");
        BIO_free(bio);
        return -1;
    }
    int rc = write_pem_atomic(path, bio, 0644, "public key", err, errlen);
    BIO_free(bio);
    return rc;
}

int dk_spki_der_b64(EVP_PKEY *key, char *out, size_t cap, char *err,
                    size_t errlen)
{
    if (!key || !out) {
        set_err(err, errlen, "invalid arguments");
        return -1;
    }
    int len = i2d_PUBKEY(key, NULL);
    if (len <= 0) {
        set_openssl_err(err, errlen, "cannot encode public key");
        return -1;
    }
    unsigned char *der = malloc((size_t)len);
    if (!der) {
        set_err(err, errlen, "out of memory");
        return -1;
    }
    unsigned char *p = der;
    if (i2d_PUBKEY(key, &p) != len) {
        set_openssl_err(err, errlen, "cannot encode public key");
        free(der);
        return -1;
    }
    size_t need = dk_b64_encoded_len((size_t)len);
    if (cap < need + 1 ||
        dk_b64_encode(der, (size_t)len, out, cap) != 0) {
        set_err(err, errlen, "output buffer too small for public key");
        free(der);
        return -1;
    }
    free(der);
    return 0;
}
