#ifndef TEST_UTIL_H
#define TEST_UTIL_H

#include <stdio.h>
#include <string.h>

static int g_checks;
static int g_failures;

#define CHECK(cond)                                                          \
    do {                                                                     \
        g_checks++;                                                          \
        if (!(cond)) {                                                       \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);  \
        }                                                                    \
    } while (0)

#define CHECK_STR_EQ(a, b)                                                   \
    do {                                                                     \
        g_checks++;                                                          \
        if (strcmp((a), (b)) != 0) {                                         \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: '%s' != '%s'\n", __FILE__,          \
                    __LINE__, (a), (b));                                     \
        }                                                                    \
    } while (0)

#define CHECK_UINT_EQ(a, b)                                                  \
    do {                                                                     \
        unsigned long long _a = (unsigned long long)(a);                     \
        unsigned long long _b = (unsigned long long)(b);                     \
        g_checks++;                                                          \
        if (_a != _b) {                                                      \
            g_failures++;                                                    \
            fprintf(stderr, "FAIL %s:%d: %llu != %llu\n", __FILE__, __LINE__, \
                    _a, _b);                                                 \
        }                                                                    \
    } while (0)

#define TEST_SUMMARY()                                                       \
    (printf("%s: %d checks, %d failures\n", __FILE__, g_checks, g_failures), \
     g_failures ? 1 : 0)

#endif
