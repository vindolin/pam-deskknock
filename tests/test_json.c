#include "test_util.h"
#include "deskknock/json.h"

#include <stdlib.h>
#include <string.h>

static void test_valid(void)
{
    const char *s = " { \"v\" : 1 , \"b\":true, \"n\":null, \"s\":\"hi\\n\\u00e9\","
                    " \"arr\":[0, 42, 3.5], \"obj\":{\"k\":\"v\"} } ";
    json_value_t *root = json_parse(s, strlen(s));
    CHECK(root != NULL);
    if (!root)
        return;
    CHECK(root->type == JSON_OBJECT);
    uint64_t u = 99;
    CHECK(json_get_uint(json_obj_get(root, "v"), &u) == 0);
    CHECK_UINT_EQ(u, 1);
    const json_value_t *b = json_obj_get(root, "b");
    CHECK(b && b->type == JSON_BOOL && b->u.boolean == 1);
    const json_value_t *n = json_obj_get(root, "n");
    CHECK(n && n->type == JSON_NULL);
    size_t slen = 0;
    const char *str = json_get_str(json_obj_get(root, "s"), &slen);
    CHECK(str != NULL);
    if (str) {
        CHECK_UINT_EQ(slen, 5); /* h i \n é(2 bytes) */
        CHECK(memcmp(str, "hi\n\xc3\xa9", 5) == 0);
    }
    const json_value_t *arr = json_obj_get(root, "arr");
    CHECK(arr && arr->type == JSON_ARRAY && arr->u.arr.len == 3);
    if (arr && arr->u.arr.len == 3) {
        CHECK(json_get_uint(arr->u.arr.items[0], &u) == 0 && u == 0);
        CHECK(json_get_uint(arr->u.arr.items[1], &u) == 0 && u == 42);
        CHECK(json_get_uint(arr->u.arr.items[2], &u) != 0); /* float */
    }
    const json_value_t *obj = json_obj_get(root, "obj");
    CHECK(obj && obj->type == JSON_OBJECT);
    CHECK_STR_EQ(json_get_str(json_obj_get(obj, "k"), NULL), "v");
    json_free(root);

    /* Escaped solidus and surrogate pair (U+1F600). */
    const char *s2 = "{\"x\":\"\\/\\ud83d\\ude00\"}";
    root = json_parse(s2, strlen(s2));
    CHECK(root != NULL);
    if (root) {
        const char *x = json_get_str(json_obj_get(root, "x"), &slen);
        CHECK(x != NULL);
        if (x) {
            CHECK_UINT_EQ(slen, 5);
            CHECK(memcmp(x, "/\xf0\x9f\x98\x80", 5) == 0);
        }
        json_free(root);
    }

    /* Empty containers and negative/float numbers. */
    const char *s3 = "{\"a\":[],\"o\":{},\"neg\":-5,\"f\":1e3}";
    root = json_parse(s3, strlen(s3));
    CHECK(root != NULL);
    if (root) {
        const json_value_t *a = json_obj_get(root, "a");
        CHECK(a && a->type == JSON_ARRAY && a->u.arr.len == 0);
        CHECK(json_get_uint(json_obj_get(root, "neg"), &u) != 0);
        CHECK(json_get_uint(json_obj_get(root, "f"), &u) != 0);
        json_free(root);
    }
}

static void test_invalid(void)
{
    const char *bad[] = {
        "",
        "{",
        "{}x",
        "{\"a\":1,}",
        "{\"a\":1,\"a\":2}",
        "{\"a\":01}",
        "{\"a\":+1}",
        "{\"a\":\"\\q\"}",
        "{\"a\":\"\\ud800\"}",
        "{\"a\":\"\\udc00\"}",
        "{\"a\":\"\\u0000\"}",
        "{\"a\":\"raw\nnewline\"}",
        "{\"a\":tru}",
        "[1,2,]",
        "[[[[[[[[[[1]]]]]]]]]]",
        "{\"a\":1}   \n garbage",
    };
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
        CHECK(json_parse(bad[i], strlen(bad[i])) == NULL);

    /* Non-NUL-terminated buffer must not be overread. */
    CHECK(json_parse("{\"a\":1}", 6) == NULL);
    json_value_t *v = json_parse(" {\"a\":1} ", 9);
    CHECK(v != NULL);
    json_free(v);
}

int main(void)
{
    test_valid();
    test_invalid();
    return TEST_SUMMARY();
}
