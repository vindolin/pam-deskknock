#include "test_util.h"
#include "deskknock/base64.h"

#include <stdlib.h>
#include <string.h>

int main(void)
{
    char out[256];
    CHECK(dk_b64_encode((const uint8_t *)"", 0, out, sizeof(out)) == 0);
    CHECK_STR_EQ(out, "");
    CHECK(dk_b64_encode((const uint8_t *)"f", 1, out, sizeof(out)) == 0);
    CHECK_STR_EQ(out, "Zg==");
    CHECK(dk_b64_encode((const uint8_t *)"fo", 2, out, sizeof(out)) == 0);
    CHECK_STR_EQ(out, "Zm8=");
    CHECK(dk_b64_encode((const uint8_t *)"foo", 3, out, sizeof(out)) == 0);
    CHECK_STR_EQ(out, "Zm9v");
    CHECK(dk_b64_encode((const uint8_t *)"hello", 5, out, sizeof(out)) == 0);
    CHECK_STR_EQ(out, "aGVsbG8=");
    char tiny[4];
    CHECK(dk_b64_encode((const uint8_t *)"hello", 5, tiny, sizeof(tiny)) != 0);

    uint8_t raw[64], dec[64];
    for (int i = 0; i < 64; i++)
        raw[i] = (uint8_t)(i * 37 + 11);
    for (size_t len = 0; len <= 64; len++) {
        CHECK(dk_b64_encode(raw, len, out, sizeof(out)) == 0);
        size_t dlen = 999;
        CHECK(dk_b64_decode(out, strlen(out), dec, sizeof(dec), &dlen) == 0);
        CHECK_UINT_EQ(dlen, len);
        CHECK(memcmp(raw, dec, len) == 0);
    }

    size_t dlen = 0;
    CHECK(dk_b64_decode("Zg==", 4, dec, sizeof(dec), &dlen) == 0 && dlen == 1);
    CHECK(dk_b64_decode("Zg", 2, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("Z===", 4, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("====", 4, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("Zg=a", 4, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("Z g=", 4, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("Zh==", 4, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("Zm9=", 4, dec, sizeof(dec), &dlen) != 0);
    CHECK(dk_b64_decode("Zm9v!", 5, dec, sizeof(dec), &dlen) != 0);
    char two[2];
    CHECK(dk_b64_decode("Zm9v", 4, (uint8_t *)two, sizeof(two), &dlen) != 0);
    CHECK(dk_b64_decode("", 0, dec, sizeof(dec), &dlen) == 0 && dlen == 0);
    return TEST_SUMMARY();
}
