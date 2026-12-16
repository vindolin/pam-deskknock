#ifndef DESKKNOCK_CRYPTO_H
#define DESKKNOCK_CRYPTO_H

#include "deskknock/config.h"
#include "deskknock/protocol.h"

#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>

int dk_pubkey_load(const dk_config_t *cfg, EVP_PKEY **out, char *err,
                   size_t errlen);
int dk_pubkey_load_pem_file(const char *path, EVP_PKEY **out, char *err,
                            size_t errlen);
int dk_pubkey_load_spki_b64(const char *b64, EVP_PKEY **out, char *err,
                            size_t errlen);

int dk_ecdsa_sign(EVP_PKEY *key, const uint8_t *msg, size_t msg_len,
                  uint8_t *sig, size_t sig_cap, size_t *sig_len, char *err,
                  size_t errlen);
int dk_ecdsa_verify(EVP_PKEY *key, const uint8_t *msg, size_t msg_len,
                    const uint8_t *sig, size_t sig_len, char *err,
                    size_t errlen);
int dk_ecdsa_verify_response(EVP_PKEY *key, const dk_response_t *resp,
                             char *err, size_t errlen);

/* Helpers for tools and tests. */
int dk_generate_p256(EVP_PKEY **out, char *err, size_t errlen);
int dk_write_private_pem(EVP_PKEY *key, const char *path, char *err,
                         size_t errlen);
int dk_write_public_pem(EVP_PKEY *key, const char *path, char *err,
                        size_t errlen);
int dk_spki_der_b64(EVP_PKEY *key, char *out, size_t cap, char *err,
                    size_t errlen);

#endif
