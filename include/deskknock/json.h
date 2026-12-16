#ifndef DESKKNOCK_JSON_H
#define DESKKNOCK_JSON_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    JSON_NULL = 0,
    JSON_BOOL,
    JSON_NUMBER,
    JSON_STRING,
    JSON_ARRAY,
    JSON_OBJECT
} json_type_t;

typedef struct json_value json_value_t;

struct json_value {
    json_type_t type;
    union {
        int boolean;
        struct {
            int is_int;
            uint64_t u;
            double d;
        } num;
        char *str;
        struct {
            json_value_t **items;
            size_t len;
        } arr;
        struct {
            char **keys;
            json_value_t **vals;
            size_t len;
        } obj;
    } u;
};

/* Strict RFC 8259 parser with depth/item/string limits. Returns NULL on error. */
json_value_t *json_parse(const char *buf, size_t len);
void json_free(json_value_t *v);

const json_value_t *json_obj_get(const json_value_t *obj, const char *key);
const char *json_get_str(const json_value_t *v, size_t *len);
int json_get_uint(const json_value_t *v, uint64_t *out);

#endif
