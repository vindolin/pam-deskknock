#ifndef DESKKNOCK_BASE64_H
#define DESKKNOCK_BASE64_H

#include <stddef.h>
#include <stdint.h>

size_t dk_b64_encoded_len(size_t raw_len);
int dk_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap);
/* Strict decode: length must be a multiple of 4, no whitespace, canonical padding.
 * Returns 0 on success, -1 on malformed input or if out_cap is too small. */
int dk_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap,
                  size_t *out_len);

#endif
