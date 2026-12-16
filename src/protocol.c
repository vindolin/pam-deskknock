#include "deskknock/protocol.h"

#include "deskknock/base64.h"
#include "deskknock/json.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int get_uint_field(const json_value_t *obj, const char *key, uint64_t *out)
{
    return json_get_uint(json_obj_get(obj, key), out);
}

static int get_nonce_field(const json_value_t *obj, uint8_t nonce[DK_NONCE_LEN])
{
    size_t slen = 0;
    const char *s = json_get_str(json_obj_get(obj, "nonce"), &slen);
    if (!s)
        return -1;
    size_t dlen = 0;
    if (dk_b64_decode(s, slen, nonce, DK_NONCE_LEN, &dlen) != 0)
        return -1;
    return dlen == DK_NONCE_LEN ? 0 : -1;
}

static int packet_type_is(const json_value_t *root, const char *want)
{
    size_t len = 0;
    const char *t = json_get_str(json_obj_get(root, "type"), &len);
    return t && strlen(want) == len && memcmp(t, want, len) == 0;
}

static int packet_version_ok(const json_value_t *root)
{
    uint64_t v = 0;
    return get_uint_field(root, "v", &v) == 0 && v == DK_VERSION;
}

int dk_challenge_encode(const dk_challenge_t *ch, char *buf, size_t cap,
                        size_t *outlen)
{
    if (!ch || !buf || !outlen)
        return -1;
    char nonce_b64[64];
    if (dk_b64_encode(ch->nonce, DK_NONCE_LEN, nonce_b64, sizeof(nonce_b64)) != 0)
        return -1;
    int n = snprintf(buf, cap,
                     "{\"v\":%d,\"type\":\"challenge\",\"nonce\":\"%s\","
                     "\"window_ms\":%" PRIu32 "}",
                     DK_VERSION, nonce_b64, ch->window_ms);
    if (n < 0 || (size_t)n >= cap || (size_t)n > DK_MAX_PACKET)
        return -1;
    *outlen = (size_t)n;
    return 0;
}

int dk_challenge_decode(const char *buf, size_t len, dk_challenge_t *out)
{
    if (!buf || !out || len == 0 || len > DK_MAX_PACKET)
        return -1;
    json_value_t *root = json_parse(buf, len);
    if (!root)
        return -1;
    int rc = -1;
    uint64_t window = 0;

    if (root->type != JSON_OBJECT || !packet_version_ok(root) ||
        !packet_type_is(root, "challenge"))
        goto done;
    if (get_nonce_field(root, out->nonce) != 0)
        goto done;
    if (get_uint_field(root, "window_ms", &window) != 0)
        goto done;
    if (window == 0 || window > DK_MAX_DELTA_MS)
        goto done;
    out->window_ms = (uint32_t)window;
    rc = 0;
done:
    json_free(root);
    return rc;
}

int dk_response_encode(const dk_response_t *resp, char *buf, size_t cap,
                       size_t *outlen)
{
    if (!resp || !buf || !outlen)
        return -1;
    if (resp->tap_count == 0 || resp->tap_count > DK_MAX_TAPS)
        return -1;
    if (resp->signature_len == 0 || resp->signature_len > DK_MAX_SIG_LEN)
        return -1;

    char nonce_b64[64];
    char sig_b64[200];
    if (dk_b64_encode(resp->nonce, DK_NONCE_LEN, nonce_b64, sizeof(nonce_b64)) != 0)
        return -1;
    if (dk_b64_encode(resp->signature, resp->signature_len, sig_b64,
                      sizeof(sig_b64)) != 0)
        return -1;

    int n = snprintf(buf, cap,
                     "{\"v\":%d,\"type\":\"response\",\"nonce\":\"%s\","
                     "\"deltas_ms\":[",
                     DK_VERSION, nonce_b64);
    if (n < 0 || (size_t)n >= cap)
        return -1;
    size_t off = (size_t)n;

    for (size_t i = 0; i < resp->tap_count; i++) {
        n = snprintf(buf + off, cap - off, "%s%" PRIu32,
                     i == 0 ? "" : ",", resp->deltas_ms[i]);
        if (n < 0 || (size_t)n >= cap - off)
            return -1;
        off += (size_t)n;
    }
    n = snprintf(buf + off, cap - off, "],\"sig\":\"%s\"}", sig_b64);
    if (n < 0 || (size_t)n >= cap - off)
        return -1;
    off += (size_t)n;
    if (off > DK_MAX_PACKET)
        return -1;
    *outlen = off;
    return 0;
}

int dk_response_decode(const char *buf, size_t len, dk_response_t *out)
{
    if (!buf || !out || len == 0 || len > DK_MAX_PACKET)
        return -1;
    json_value_t *root = json_parse(buf, len);
    if (!root)
        return -1;

    int rc = -1;
    memset(out, 0, sizeof(*out));
    if (root->type != JSON_OBJECT || !packet_version_ok(root) ||
        !packet_type_is(root, "response"))
        goto done;
    if (get_nonce_field(root, out->nonce) != 0)
        goto done;

    const json_value_t *arr = json_obj_get(root, "deltas_ms");
    if (!arr || arr->type != JSON_ARRAY || arr->u.arr.len == 0 ||
        arr->u.arr.len > DK_MAX_TAPS)
        goto done;
    for (size_t i = 0; i < arr->u.arr.len; i++) {
        uint64_t d = 0;
        if (json_get_uint(arr->u.arr.items[i], &d) != 0 || d > DK_MAX_DELTA_MS)
            goto done;
        uint32_t du = (uint32_t)d;
        if (i == 0) {
            if (du != 0)
                goto done;
        } else {
            if (du <= out->deltas_ms[i - 1])
                goto done;
        }
        out->deltas_ms[i] = du;
        out->tap_count = i + 1;
    }

    size_t slen = 0;
    const char *s = json_get_str(json_obj_get(root, "sig"), &slen);
    if (!s || slen == 0 || slen > 180)
        goto done;
    size_t siglen = 0;
    if (dk_b64_decode(s, slen, out->signature, sizeof(out->signature), &siglen) != 0)
        goto done;
    if (siglen == 0 || siglen > DK_MAX_SIG_LEN)
        goto done;
    out->signature_len = siglen;
    rc = 0;

done:
    json_free(root);
    return rc;
}

static int valid_error_code(const char *code)
{
    size_t n = strlen(code);
    if (n == 0 || n > 31)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = code[i];
        if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_'))
            return 0;
    }
    return 1;
}

int dk_error_encode(const uint8_t nonce[DK_NONCE_LEN], const char *code,
                    char *buf, size_t cap, size_t *outlen)
{
    if (!nonce || !code || !buf || !outlen || !valid_error_code(code))
        return -1;
    char nonce_b64[64];
    if (dk_b64_encode(nonce, DK_NONCE_LEN, nonce_b64, sizeof(nonce_b64)) != 0)
        return -1;
    int n = snprintf(buf, cap,
                     "{\"v\":%d,\"type\":\"error\",\"nonce\":\"%s\","
                     "\"error\":\"%s\"}",
                     DK_VERSION, nonce_b64, code);
    if (n < 0 || (size_t)n >= cap || (size_t)n > DK_MAX_PACKET)
        return -1;
    *outlen = (size_t)n;
    return 0;
}

int dk_error_decode(const char *buf, size_t len, dk_error_t *out)
{
    if (!buf || !out || len == 0 || len > DK_MAX_PACKET)
        return -1;
    json_value_t *root = json_parse(buf, len);
    if (!root)
        return -1;
    int rc = -1;
    size_t clen = 0;

    if (root->type != JSON_OBJECT || !packet_version_ok(root) ||
        !packet_type_is(root, "error"))
        goto done;
    if (get_nonce_field(root, out->nonce) != 0)
        goto done;
    const char *code = json_get_str(json_obj_get(root, "error"), &clen);
    if (!code || clen >= sizeof(out->code) || !valid_error_code(code))
        goto done;
    memcpy(out->code, code, clen + 1);
    rc = 0;
done:
    json_free(root);
    return rc;
}

int dk_signed_payload(const uint8_t nonce[DK_NONCE_LEN],
                      const uint32_t *deltas_ms, size_t count, uint8_t *buf,
                      size_t cap, size_t *outlen)
{
    if (!nonce || !deltas_ms || !buf || !outlen || count == 0 ||
        count > DK_MAX_TAPS)
        return -1;
    size_t need = DK_SIGN_DOMAIN_LEN + DK_NONCE_LEN + 1 + count * 4;
    if (cap < need)
        return -1;

    size_t off = 0;
    memcpy(buf + off, DK_SIGN_DOMAIN, DK_SIGN_DOMAIN_LEN);
    off += DK_SIGN_DOMAIN_LEN;
    memcpy(buf + off, nonce, DK_NONCE_LEN);
    off += DK_NONCE_LEN;
    buf[off++] = (uint8_t)count;
    for (size_t i = 0; i < count; i++) {
        uint32_t d = deltas_ms[i];
        buf[off++] = (uint8_t)(d >> 24);
        buf[off++] = (uint8_t)(d >> 16);
        buf[off++] = (uint8_t)(d >> 8);
        buf[off++] = (uint8_t)d;
    }
    *outlen = off;
    return 0;
}

dk_match_status_t dk_match_taps(const uint32_t *linux_deltas, size_t linux_count,
                                const uint32_t *phone_deltas, size_t phone_count,
                                uint32_t min_taps, uint32_t tolerance_ms,
                                uint32_t *worst_diff_ms)
{
    if (worst_diff_ms)
        *worst_diff_ms = 0;
    if (!linux_deltas || !phone_deltas)
        return DK_MATCH_INVALID;
    if (linux_count == 0 || phone_count == 0 ||
        linux_count > DK_MAX_TAPS || phone_count > DK_MAX_TAPS)
        return DK_MATCH_INVALID;
    if (linux_deltas[0] != 0 || phone_deltas[0] != 0)
        return DK_MATCH_INVALID;
    for (size_t i = 1; i < linux_count; i++) {
        if (linux_deltas[i] <= linux_deltas[i - 1])
            return DK_MATCH_INVALID;
    }
    for (size_t i = 1; i < phone_count; i++) {
        if (phone_deltas[i] <= phone_deltas[i - 1])
            return DK_MATCH_INVALID;
    }
    if (linux_count != phone_count)
        return DK_MATCH_COUNT;
    if (linux_count < min_taps)
        return DK_MATCH_TOO_FEW;

    uint32_t worst = 0;
    for (size_t i = 1; i < linux_count; i++) {
        uint32_t li = linux_deltas[i] - linux_deltas[i - 1];
        uint32_t pi = phone_deltas[i] - phone_deltas[i - 1];
        uint32_t diff = li >= pi ? li - pi : pi - li;
        if (diff > worst)
            worst = diff;
        if (diff > tolerance_ms) {
            if (worst_diff_ms)
                *worst_diff_ms = worst;
            return DK_MATCH_INTERVAL;
        }
    }
    if (worst_diff_ms)
        *worst_diff_ms = worst;
    return DK_MATCH_OK;
}

static int seq_valid(const uint32_t *d, size_t n)
{
    if (!d || n == 0 || n > DK_MAX_TAPS || d[0] != 0)
        return 0;
    for (size_t i = 1; i < n; i++) {
        if (d[i] <= d[i - 1])
            return 0;
    }
    return 1;
}

typedef struct {
    const uint32_t *ld;
    const uint32_t *pd;
    size_t linux_count;
    size_t phone_count;
    int found;
    uint32_t best;
} extra_search_t;

static void extra_search(extra_search_t *ctx, size_t li, size_t prev_pi,
                         uint32_t current_worst)
{
    if (ctx->found && current_worst >= ctx->best)
        return;
    if (li == ctx->linux_count) {
        ctx->found = 1;
        ctx->best = current_worst;
        return;
    }
    uint32_t want = ctx->ld[li] - ctx->ld[li - 1];
    size_t remaining = ctx->linux_count - li;
    for (size_t pi = prev_pi + 1; pi + remaining <= ctx->phone_count; pi++) {
        uint32_t got = ctx->pd[pi] - ctx->pd[prev_pi];
        uint32_t diff = got >= want ? got - want : want - got;
        uint32_t nw = current_worst > diff ? current_worst : diff;
        if (ctx->found && nw >= ctx->best)
            continue;
        extra_search(ctx, li + 1, pi, nw);
    }
}

dk_match_status_t dk_match_taps_allow_extra(
    const uint32_t *linux_deltas, size_t linux_count,
    const uint32_t *phone_deltas, size_t phone_count, uint32_t min_taps,
    uint32_t tolerance_ms, uint32_t max_extra, uint32_t *worst_diff_ms)
{
    if (worst_diff_ms)
        *worst_diff_ms = 0;
    if (!seq_valid(linux_deltas, linux_count) ||
        !seq_valid(phone_deltas, phone_count))
        return DK_MATCH_INVALID;
    if (linux_count < min_taps)
        return DK_MATCH_TOO_FEW;
    if (phone_count < linux_count ||
        phone_count - linux_count > (size_t)max_extra)
        return DK_MATCH_COUNT;
    if (phone_count == linux_count)
        return dk_match_taps(linux_deltas, linux_count, phone_deltas,
                             phone_count, min_taps, tolerance_ms,
                             worst_diff_ms);

    extra_search_t ctx = {
        .ld = linux_deltas,
        .pd = phone_deltas,
        .linux_count = linux_count,
        .phone_count = phone_count,
        .found = 0,
        .best = UINT32_MAX,
    };
    for (size_t first = 0; first + linux_count <= phone_count; first++)
        extra_search(&ctx, 1, first, 0);
    if (!ctx.found)
        return DK_MATCH_INVALID;
    if (worst_diff_ms)
        *worst_diff_ms = ctx.best;
    return ctx.best <= tolerance_ms ? DK_MATCH_OK : DK_MATCH_INTERVAL;
}
