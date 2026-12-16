#include "test_util.h"
#include "deskknock/protocol.h"
#include "deskknock/base64.h"

#include <stdio.h>
#include <string.h>

static void test_challenge(void)
{
    dk_challenge_t ch;
    for (size_t i = 0; i < DK_NONCE_LEN; i++)
        ch.nonce[i] = (uint8_t)i;
    ch.window_ms = 3500;
    char buf[512];
    size_t len = 0;
    CHECK(dk_challenge_encode(&ch, buf, sizeof(buf), &len) == 0);
    CHECK(len > 0 && len <= DK_MAX_PACKET && strlen(buf) == len);
    CHECK(strstr(buf, "\"v\":1") != NULL);
    CHECK(strstr(buf, "\"type\":\"challenge\"") != NULL);
    CHECK(strstr(buf, "\"window_ms\":3500") != NULL);

    dk_challenge_t out;
    memset(&out, 0, sizeof(out));
    CHECK(dk_challenge_decode(buf, len, &out) == 0);
    CHECK(memcmp(out.nonce, ch.nonce, DK_NONCE_LEN) == 0);
    CHECK_UINT_EQ(out.window_ms, 3500);

    /* Small output buffer must fail cleanly. */
    char small[32];
    CHECK(dk_challenge_encode(&ch, small, sizeof(small), &len) != 0);

    const char *ok_nonce =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    char bad[256];
    snprintf(bad, sizeof(bad),
             "{\"v\":2,\"type\":\"challenge\",\"nonce\":\"%s\","
             "\"window_ms\":1}", ok_nonce);
    CHECK(dk_challenge_decode(bad, strlen(bad), &out) != 0);
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"response\",\"nonce\":\"%s\","
             "\"window_ms\":1}", ok_nonce);
    CHECK(dk_challenge_decode(bad, strlen(bad), &out) != 0);
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"challenge\",\"nonce\":\"AAAA\","
             "\"window_ms\":1}");
    CHECK(dk_challenge_decode(bad, strlen(bad), &out) != 0);
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"challenge\",\"nonce\":\"%s\","
             "\"window_ms\":0}", ok_nonce);
    CHECK(dk_challenge_decode(bad, strlen(bad), &out) != 0);
}

static void test_response(void)
{
    dk_response_t r;
    memset(&r, 0, sizeof(r));
    for (size_t i = 0; i < DK_NONCE_LEN; i++)
        r.nonce[i] = (uint8_t)(255 - i);
    r.deltas_ms[0] = 0;
    r.deltas_ms[1] = 60;
    r.deltas_ms[2] = 125;
    r.deltas_ms[3] = 190;
    r.tap_count = 4;
    for (size_t i = 0; i < 70; i++)
        r.signature[i] = (uint8_t)(i * 3);
    r.signature_len = 70;

    char buf[512];
    size_t len = 0;
    CHECK(dk_response_encode(&r, buf, sizeof(buf), &len) == 0);
    CHECK(len <= DK_MAX_PACKET && strlen(buf) == len);
    dk_response_t out;
    CHECK(dk_response_decode(buf, len, &out) == 0);
    CHECK(memcmp(out.nonce, r.nonce, DK_NONCE_LEN) == 0);
    CHECK_UINT_EQ(out.tap_count, 4);
    CHECK(memcmp(out.deltas_ms, r.deltas_ms, 4 * sizeof(uint32_t)) == 0);
    CHECK_UINT_EQ(out.signature_len, 70);
    CHECK(memcmp(out.signature, r.signature, 70) == 0);

    /* Max size still fits in an MTU. */
    for (size_t i = 0; i < DK_MAX_TAPS; i++)
        r.deltas_ms[i] = (uint32_t)(i * 1000);
    r.tap_count = DK_MAX_TAPS;
    r.signature_len = DK_MAX_SIG_LEN;
    CHECK(dk_response_encode(&r, buf, sizeof(buf), &len) == 0);
    CHECK(len < 1000);

    /* Malformed variants. */
    const char *nonce = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    char bad[512];
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"response\",\"nonce\":\"%s\","
             "\"deltas_ms\":[0,50,40],\"sig\":\"AAAA\"}", nonce);
    CHECK(dk_response_decode(bad, strlen(bad), &out) != 0);
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"response\",\"nonce\":\"%s\","
             "\"deltas_ms\":[5,50,90],\"sig\":\"AAAA\"}", nonce);
    CHECK(dk_response_decode(bad, strlen(bad), &out) != 0);
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"response\",\"nonce\":\"%s\","
             "\"deltas_ms\":[0,50,90],\"sig\":\"\"}", nonce);
    CHECK(dk_response_decode(bad, strlen(bad), &out) != 0);
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"response\",\"nonce\":\"%s\","
             "\"deltas_ms\":[],\"sig\":\"AAAA\"}", nonce);
    CHECK(dk_response_decode(bad, strlen(bad), &out) != 0);
}

static void test_error(void)
{
    uint8_t nonce[DK_NONCE_LEN] = { 1, 2, 3 };
    char buf[256];
    size_t len = 0;
    CHECK(dk_error_encode(nonce, "too_few_taps", buf, sizeof(buf), &len) == 0);
    dk_error_t e;
    CHECK(dk_error_decode(buf, len, &e) == 0);
    CHECK(memcmp(e.nonce, nonce, DK_NONCE_LEN) == 0);
    CHECK_STR_EQ(e.code, "too_few_taps");
    CHECK(dk_error_encode(nonce, "Bad-Code", buf, sizeof(buf), &len) != 0);
    CHECK(dk_error_encode(nonce, "", buf, sizeof(buf), &len) != 0);
    dk_error_t e2;
    char bad[256];
    snprintf(bad, sizeof(bad),
             "{\"v\":1,\"type\":\"error\",\"nonce\":\""
             "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\","
             "\"error\":\"x y\"}");
    CHECK(dk_error_decode(bad, strlen(bad), &e2) != 0);
}

static void test_signed_payload(void)
{
    uint8_t nonce[DK_NONCE_LEN];
    for (size_t i = 0; i < DK_NONCE_LEN; i++)
        nonce[i] = (uint8_t)(0xa0 + i);
    uint32_t deltas[3] = { 0, 0x01020304u, 1234 };
    uint8_t buf[128];
    size_t len = 0;
    CHECK(dk_signed_payload(nonce, deltas, 3, buf, sizeof(buf), &len) == 0);
    const size_t dlen = DK_SIGN_DOMAIN_LEN;
    CHECK_UINT_EQ(dlen, 17);
    CHECK_UINT_EQ(len, dlen + 32 + 1 + 12);
    CHECK(memcmp(buf, DK_SIGN_DOMAIN, dlen) == 0);
    CHECK(memcmp(buf, "pam_deskknock/v1\n", 17) == 0);
    CHECK(memcmp(buf + dlen, nonce, 32) == 0);
    CHECK_UINT_EQ(buf[dlen + 32], 3);
    CHECK(buf[dlen + 33] == 0 && buf[dlen + 34] == 0 &&
          buf[dlen + 35] == 0 && buf[dlen + 36] == 0);
    CHECK(buf[dlen + 37] == 0x01 && buf[dlen + 38] == 0x02 &&
          buf[dlen + 39] == 0x03 && buf[dlen + 40] == 0x04);
    CHECK(buf[dlen + 41] == 0 && buf[dlen + 42] == 0 &&
          buf[dlen + 43] == 0x04 && buf[dlen + 44] == 0xd2);
    CHECK(dk_signed_payload(nonce, deltas, 0, buf, sizeof(buf), &len) != 0);
    CHECK(dk_signed_payload(nonce, deltas, 3, buf, 61, &len) != 0);
}

static void test_match(void)
{
    uint32_t l[5] = { 0, 100, 210, 330, 460 };
    uint32_t p[5] = { 0, 100, 210, 330, 460 };
    uint32_t worst = 999;
    CHECK(dk_match_taps(l, 5, p, 5, 4, 15, &worst) == DK_MATCH_OK);
    CHECK_UINT_EQ(worst, 0);

    /* Boundary: each interval exactly +15 ms. */
    uint32_t p15[5] = { 0, 115, 240, 375, 520 };
    CHECK(dk_match_taps(l, 5, p15, 5, 4, 15, &worst) == DK_MATCH_OK);
    CHECK_UINT_EQ(worst, 15);
    uint32_t p16[5] = { 0, 116, 241, 376, 521 };
    CHECK(dk_match_taps(l, 5, p16, 5, 4, 15, &worst) == DK_MATCH_INTERVAL);
    CHECK_UINT_EQ(worst, 16);

    /* Negative differences and later interval mismatch. */
    uint32_t pn[5] = { 0, 85, 195, 315, 445 };
    CHECK(dk_match_taps(l, 5, pn, 5, 4, 15, &worst) == DK_MATCH_OK);
    uint32_t pm[5] = { 0, 100, 210, 350, 480 };
    CHECK(dk_match_taps(l, 5, pm, 5, 4, 15, &worst) == DK_MATCH_INTERVAL);
    CHECK_UINT_EQ(worst, 20);

    CHECK(dk_match_taps(l, 3, p, 3, 4, 15, &worst) == DK_MATCH_TOO_FEW);
    CHECK(dk_match_taps(l, 4, p, 5, 4, 15, &worst) == DK_MATCH_COUNT);
    uint32_t nz[2] = { 1, 100 };
    uint32_t nzp[2] = { 1, 100 };
    CHECK(dk_match_taps(nz, 2, nzp, 2, 1, 15, &worst) == DK_MATCH_INVALID);
    uint32_t dec[4] = { 0, 100, 100, 200 };
    uint32_t decp[4] = { 0, 100, 100, 200 };
    CHECK(dk_match_taps(dec, 4, decp, 4, 4, 15, &worst) == DK_MATCH_INVALID);
    CHECK(dk_match_taps(NULL, 4, p, 4, 4, 15, &worst) == DK_MATCH_INVALID);
    uint32_t four_l[4] = { 0, 80, 170, 260 };
    uint32_t four_p[4] = { 0, 80, 170, 260 };
    CHECK(dk_match_taps(four_l, 4, four_p, 4, 4, 15, NULL) == DK_MATCH_OK);
}

static void test_allow_extra(void)
{
    uint32_t l[4] = { 0, 60, 130, 210 };
    uint32_t worst = 999;

    /* Exact match path. */
    CHECK(dk_match_taps_allow_extra(l, 4, l, 4, 4, 15, 2, &worst) ==
          DK_MATCH_OK);
    CHECK_UINT_EQ(worst, 0);

    /* One extra phone event before the real taps; subset indices 1..4. */
    uint32_t p_lead[5] = { 0, 50, 110, 180, 260 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_lead, 5, 4, 15, 2, &worst) ==
          DK_MATCH_OK);
    CHECK_UINT_EQ(worst, 0);

    /* Extra event interleaved between real taps. */
    uint32_t p_mid[5] = { 0, 60, 90, 130, 210 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_mid, 5, 4, 15, 2, &worst) ==
          DK_MATCH_OK);

    /* Two extra events allowed, three rejected. */
    uint32_t p_two[6] = { 0, 10, 60, 130, 210, 260 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_two, 6, 4, 15, 2, &worst) ==
          DK_MATCH_OK);
    uint32_t p_three[7] = { 0, 10, 20, 60, 130, 210, 260 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_three, 7, 4, 15, 2, &worst) ==
          DK_MATCH_COUNT);
    CHECK(dk_match_taps_allow_extra(l, 4, p_lead, 5, 4, 15, 0, &worst) ==
          DK_MATCH_COUNT);

    /* Extra event but no interval-matching subset. */
    uint32_t p_bad[5] = { 0, 50, 100, 150, 200 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_bad, 5, 4, 15, 2, &worst) ==
          DK_MATCH_INTERVAL);

    /* Fewer phone taps than Linux, or fewer than min_taps on Linux. */
    uint32_t p_short[3] = { 0, 60, 130 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_short, 3, 4, 15, 2, &worst) ==
          DK_MATCH_COUNT);
    uint32_t l_three[3] = { 0, 60, 130 };
    uint32_t p_four[4] = { 0, 60, 130, 210 };
    CHECK(dk_match_taps_allow_extra(l_three, 3, p_four, 4, 4, 15, 2,
                                    &worst) == DK_MATCH_TOO_FEW);

    /* Boundary tolerance and invalid sequences. */
    uint32_t p_tol[5] = { 0, 45, 120, 205, 300 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_tol, 5, 4, 15, 2, &worst) ==
          DK_MATCH_OK);
    uint32_t p_over[5] = { 0, 44, 120, 205, 300 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_over, 5, 4, 15, 2, &worst) ==
          DK_MATCH_INTERVAL);
    uint32_t p_nz[4] = { 1, 60, 130, 210 };
    CHECK(dk_match_taps_allow_extra(l, 4, p_nz, 4, 4, 15, 2, &worst) ==
          DK_MATCH_INVALID);
}

int main(void)
{
    test_challenge();
    test_response();
    test_error();
    test_signed_payload();
    test_match();
    test_allow_extra();
    return TEST_SUMMARY();
}
