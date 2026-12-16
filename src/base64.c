#include "deskknock/base64.h"

static const char b64_alpha[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

size_t dk_b64_encoded_len(size_t raw_len)
{
    return ((raw_len + 2) / 3) * 4;
}

int dk_b64_encode(const uint8_t *in, size_t in_len, char *out, size_t out_cap)
{
    size_t need = dk_b64_encoded_len(in_len);
    if (out_cap < need + 1)
        return -1;

    size_t i = 0, o = 0;
    while (i + 3 <= in_len) {
        uint32_t v = ((uint32_t)in[i] << 16) | ((uint32_t)in[i + 1] << 8) |
                     (uint32_t)in[i + 2];
        out[o++] = b64_alpha[(v >> 18) & 0x3f];
        out[o++] = b64_alpha[(v >> 12) & 0x3f];
        out[o++] = b64_alpha[(v >> 6) & 0x3f];
        out[o++] = b64_alpha[v & 0x3f];
        i += 3;
    }
    if (i < in_len) {
        uint32_t v = (uint32_t)in[i] << 16;
        if (i + 1 < in_len)
            v |= (uint32_t)in[i + 1] << 8;
        out[o++] = b64_alpha[(v >> 18) & 0x3f];
        out[o++] = b64_alpha[(v >> 12) & 0x3f];
        out[o++] = (i + 1 < in_len) ? b64_alpha[(v >> 6) & 0x3f] : '=';
        out[o++] = '=';
    }
    out[o] = '\0';
    return 0;
}

static int b64_val(unsigned char c)
{
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

int dk_b64_decode(const char *in, size_t in_len, uint8_t *out, size_t out_cap,
                  size_t *out_len)
{
    if (in_len % 4 != 0)
        return -1;
    if (in_len == 0) {
        if (out_len)
            *out_len = 0;
        return 0;
    }

    size_t o = 0;
    for (size_t i = 0; i < in_len; i += 4) {
        unsigned char c0 = (unsigned char)in[i];
        unsigned char c1 = (unsigned char)in[i + 1];
        unsigned char c2 = (unsigned char)in[i + 2];
        unsigned char c3 = (unsigned char)in[i + 3];
        int pad = 0;

        if (c2 == '=' && c3 == '=') {
            pad = 2;
        } else if (c3 == '=') {
            pad = 1;
        } else if (c2 == '=' || c3 == '=') {
            return -1;
        }
        if (pad != 0 && i + 4 != in_len)
            return -1;

        int v0 = b64_val(c0);
        int v1 = b64_val(c1);
        int v2 = (pad >= 2) ? 0 : b64_val(c2);
        int v3 = (pad >= 1) ? 0 : b64_val(c3);
        if (v0 < 0 || v1 < 0 || v2 < 0 || v3 < 0)
            return -1;

        uint32_t v = ((uint32_t)v0 << 18) | ((uint32_t)v1 << 12) |
                     ((uint32_t)v2 << 6) | (uint32_t)v3;

        if (o + 3 - (size_t)pad > out_cap)
            return -1;
        out[o++] = (uint8_t)(v >> 16);
        if (pad < 2)
            out[o++] = (uint8_t)(v >> 8);
        if (pad < 1)
            out[o++] = (uint8_t)v;

        /* Reject non-canonical trailing bits. */
        if (pad == 1 && (v2 & 0x3) != 0)
            return -1;
        if (pad == 2 && (v1 & 0xf) != 0)
            return -1;
    }
    if (out_len)
        *out_len = o;
    return 0;
}
