#include "deskknock/json.h"

#include <ctype.h>
#include <errno.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define JSON_MAX_DEPTH 8
#define JSON_MAX_ITEMS 64
#define JSON_MAX_NUM_CHARS 63

typedef struct {
    const char *p;
    const char *end;
    int depth;
} jparser_t;

static void jskip_ws(jparser_t *ps)
{
    while (ps->p < ps->end &&
           (*ps->p == ' ' || *ps->p == '\t' || *ps->p == '\n' || *ps->p == '\r'))
        ps->p++;
}

static int jpeek(jparser_t *ps, char *c)
{
    if (ps->p >= ps->end)
        return -1;
    *c = *ps->p;
    return 0;
}

static int jexpect(jparser_t *ps, char c)
{
    if (ps->p >= ps->end || *ps->p != c)
        return -1;
    ps->p++;
    return 0;
}

static json_value_t *jparse_value(jparser_t *ps);

static int hexval(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int jread_hex4(jparser_t *ps, uint32_t *out)
{
    if ((size_t)(ps->end - ps->p) < 4)
        return -1;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        int h = hexval(ps->p[i]);
        if (h < 0)
            return -1;
        v = (v << 4) | (uint32_t)h;
    }
    ps->p += 4;
    *out = v;
    return 0;
}

static size_t utf8_put(uint32_t cp, char *out)
{
    if (cp <= 0x7f) {
        out[0] = (char)cp;
        return 1;
    }
    if (cp <= 0x7ff) {
        out[0] = (char)(0xc0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3f));
        return 2;
    }
    if (cp <= 0xffff) {
        out[0] = (char)(0xe0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3f));
        out[2] = (char)(0x80 | (cp & 0x3f));
        return 3;
    }
    out[0] = (char)(0xf0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3f));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3f));
    out[3] = (char)(0x80 | (cp & 0x3f));
    return 4;
}

static char *jparse_string_raw(jparser_t *ps)
{
    if (jexpect(ps, '"') != 0)
        return NULL;
    size_t cap = (size_t)(ps->end - ps->p) + 1;
    char *out = malloc(cap);
    if (!out)
        return NULL;
    size_t o = 0;

    for (;;) {
        if (ps->p >= ps->end)
            goto fail;
        unsigned char c = (unsigned char)*ps->p++;
        if (c == '"')
            break;
        if (c < 0x20)
            goto fail;
        if (c != '\\') {
            out[o++] = (char)c;
            continue;
        }
        if (ps->p >= ps->end)
            goto fail;
        char esc = *ps->p++;
        switch (esc) {
        case '"': out[o++] = '"'; break;
        case '\\': out[o++] = '\\'; break;
        case '/': out[o++] = '/'; break;
        case 'b': out[o++] = '\b'; break;
        case 'f': out[o++] = '\f'; break;
        case 'n': out[o++] = '\n'; break;
        case 'r': out[o++] = '\r'; break;
        case 't': out[o++] = '\t'; break;
        case 'u': {
            uint32_t cp;
            if (jread_hex4(ps, &cp) != 0)
                goto fail;
            if (cp >= 0xd800 && cp <= 0xdbff) {
                uint32_t lo;
                if (ps->end - ps->p < 6 || ps->p[0] != '\\' || ps->p[1] != 'u')
                    goto fail;
                ps->p += 2;
                if (jread_hex4(ps, &lo) != 0)
                    goto fail;
                if (lo < 0xdc00 || lo > 0xdfff)
                    goto fail;
                cp = 0x10000 + ((cp - 0xd800) << 10) + (lo - 0xdc00);
            } else if (cp >= 0xdc00 && cp <= 0xdfff) {
                goto fail;
            }
            if (cp == 0 || o + 4 >= cap)
                goto fail;
            o += utf8_put(cp, out + o);
            break;
        }
        default:
            goto fail;
        }
        if (o + 4 >= cap)
            goto fail;
    }
    out[o] = '\0';
    return out;

fail:
    free(out);
    return NULL;
}

static json_value_t *jparse_string(jparser_t *ps)
{
    char *s = jparse_string_raw(ps);
    if (!s)
        return NULL;
    json_value_t *v = calloc(1, sizeof(*v));
    if (!v) {
        free(s);
        return NULL;
    }
    v->type = JSON_STRING;
    v->u.str = s;
    return v;
}

static json_value_t *jparse_number(jparser_t *ps)
{
    const char *start = ps->p;
    int is_int = 1;

    if (ps->p < ps->end && *ps->p == '-')
        ps->p++;
    if (ps->p >= ps->end)
        return NULL;
    if (*ps->p == '0') {
        ps->p++;
        if (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            return NULL; /* leading zero */
    } else if (*ps->p >= '1' && *ps->p <= '9') {
        while (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            ps->p++;
    } else {
        return NULL;
    }
    if (ps->p < ps->end && *ps->p == '.') {
        is_int = 0;
        ps->p++;
        if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p))
            return NULL;
        while (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            ps->p++;
    }
    if (ps->p < ps->end && (*ps->p == 'e' || *ps->p == 'E')) {
        is_int = 0;
        ps->p++;
        if (ps->p < ps->end && (*ps->p == '+' || *ps->p == '-'))
            ps->p++;
        if (ps->p >= ps->end || !isdigit((unsigned char)*ps->p))
            return NULL;
        while (ps->p < ps->end && isdigit((unsigned char)*ps->p))
            ps->p++;
    }

    size_t n = (size_t)(ps->p - start);
    if (n == 0 || n > JSON_MAX_NUM_CHARS)
        return NULL;
    char tmp[JSON_MAX_NUM_CHARS + 1];
    memcpy(tmp, start, n);
    tmp[n] = '\0';

    errno = 0;
    char *endp = NULL;
    double d = strtod(tmp, &endp);
    if (errno != 0 || !endp || *endp != '\0' || !isfinite(d))
        return NULL;

    json_value_t *v = calloc(1, sizeof(*v));
    if (!v)
        return NULL;
    v->type = JSON_NUMBER;
    v->u.num.d = d;
    v->u.num.is_int = 0;
    if (is_int && tmp[0] != '-') {
        errno = 0;
        unsigned long long uv = strtoull(tmp, &endp, 10);
        if (errno == 0 && endp && *endp == '\0') {
            v->u.num.is_int = 1;
            v->u.num.u = (uint64_t)uv;
        }
    }
    return v;
}

static json_value_t *jparse_array(jparser_t *ps)
{
    if (ps->depth >= JSON_MAX_DEPTH)
        return NULL;
    if (jexpect(ps, '[') != 0)
        return NULL;
    ps->depth++;

    json_value_t *v = calloc(1, sizeof(*v));
    if (!v)
        goto fail;
    v->type = JSON_ARRAY;

    jskip_ws(ps);
    char c;
    if (jpeek(ps, &c) == 0 && c == ']') {
        ps->p++;
        ps->depth--;
        return v;
    }
    for (;;) {
        if (v->u.arr.len >= JSON_MAX_ITEMS)
            goto fail;
        json_value_t *item = jparse_value(ps);
        if (!item)
            goto fail;
        json_value_t **ni = realloc(v->u.arr.items,
                                    (v->u.arr.len + 1) * sizeof(*ni));
        if (!ni) {
            json_free(item);
            goto fail;
        }
        v->u.arr.items = ni;
        v->u.arr.items[v->u.arr.len++] = item;
        jskip_ws(ps);
        if (jpeek(ps, &c) != 0)
            goto fail;
        if (c == ',') {
            ps->p++;
            jskip_ws(ps);
            continue;
        }
        if (c == ']') {
            ps->p++;
            break;
        }
        goto fail;
    }
    ps->depth--;
    return v;

fail:
    json_free(v);
    return NULL;
}

static json_value_t *jparse_object(jparser_t *ps)
{
    if (ps->depth >= JSON_MAX_DEPTH)
        return NULL;
    if (jexpect(ps, '{') != 0)
        return NULL;
    ps->depth++;

    json_value_t *v = calloc(1, sizeof(*v));
    if (!v)
        goto fail;
    v->type = JSON_OBJECT;

    jskip_ws(ps);
    char c;
    if (jpeek(ps, &c) == 0 && c == '}') {
        ps->p++;
        ps->depth--;
        return v;
    }
    for (;;) {
        if (v->u.obj.len >= JSON_MAX_ITEMS)
            goto fail;
        jskip_ws(ps);
        char *key = jparse_string_raw(ps);
        if (!key)
            goto fail;
        for (size_t i = 0; i < v->u.obj.len; i++) {
            if (strcmp(v->u.obj.keys[i], key) == 0) {
                free(key);
                goto fail; /* reject duplicate keys */
            }
        }
        jskip_ws(ps);
        if (jexpect(ps, ':') != 0) {
            free(key);
            goto fail;
        }
        json_value_t *val = jparse_value(ps);
        if (!val) {
            free(key);
            goto fail;
        }
        char **nk = realloc(v->u.obj.keys, (v->u.obj.len + 1) * sizeof(*nk));
        if (!nk) {
            free(key);
            json_free(val);
            goto fail;
        }
        v->u.obj.keys = nk;
        json_value_t **nv = realloc(v->u.obj.vals,
                                    (v->u.obj.len + 1) * sizeof(*nv));
        if (!nv) {
            free(key);
            json_free(val);
            goto fail;
        }
        v->u.obj.vals = nv;
        v->u.obj.keys[v->u.obj.len] = key;
        v->u.obj.vals[v->u.obj.len] = val;
        v->u.obj.len++;

        jskip_ws(ps);
        if (jpeek(ps, &c) != 0)
            goto fail;
        if (c == ',') {
            ps->p++;
            continue;
        }
        if (c == '}') {
            ps->p++;
            break;
        }
        goto fail;
    }
    ps->depth--;
    return v;

fail:
    json_free(v);
    return NULL;
}

static json_value_t *jparse_value(jparser_t *ps)
{
    jskip_ws(ps);
    char c;
    if (jpeek(ps, &c) != 0)
        return NULL;
    switch (c) {
    case '{':
        return jparse_object(ps);
    case '[':
        return jparse_array(ps);
    case '"':
        return jparse_string(ps);
    case 't':
        if ((size_t)(ps->end - ps->p) >= 4 && memcmp(ps->p, "true", 4) == 0) {
            ps->p += 4;
            json_value_t *v = calloc(1, sizeof(*v));
            if (!v) return NULL;
            v->type = JSON_BOOL;
            v->u.boolean = 1;
            return v;
        }
        return NULL;
    case 'f':
        if ((size_t)(ps->end - ps->p) >= 5 && memcmp(ps->p, "false", 5) == 0) {
            ps->p += 5;
            json_value_t *v = calloc(1, sizeof(*v));
            if (!v) return NULL;
            v->type = JSON_BOOL;
            v->u.boolean = 0;
            return v;
        }
        return NULL;
    case 'n':
        if ((size_t)(ps->end - ps->p) >= 4 && memcmp(ps->p, "null", 4) == 0) {
            ps->p += 4;
            json_value_t *v = calloc(1, sizeof(*v));
            if (!v) return NULL;
            v->type = JSON_NULL;
            return v;
        }
        return NULL;
    default:
        if (c == '-' || (c >= '0' && c <= '9'))
            return jparse_number(ps);
        return NULL;
    }
}

json_value_t *json_parse(const char *buf, size_t len)
{
    if (!buf)
        return NULL;
    jparser_t ps = { .p = buf, .end = buf + len, .depth = 0 };
    json_value_t *v = jparse_value(&ps);
    if (!v)
        return NULL;
    jskip_ws(&ps);
    if (ps.p != ps.end) {
        json_free(v);
        return NULL;
    }
    return v;
}

void json_free(json_value_t *v)
{
    if (!v)
        return;
    switch (v->type) {
    case JSON_STRING:
        free(v->u.str);
        break;
    case JSON_ARRAY:
        for (size_t i = 0; i < v->u.arr.len; i++)
            json_free(v->u.arr.items[i]);
        free(v->u.arr.items);
        break;
    case JSON_OBJECT:
        for (size_t i = 0; i < v->u.obj.len; i++) {
            free(v->u.obj.keys[i]);
            json_free(v->u.obj.vals[i]);
        }
        free(v->u.obj.keys);
        free(v->u.obj.vals);
        break;
    default:
        break;
    }
    free(v);
}

const json_value_t *json_obj_get(const json_value_t *obj, const char *key)
{
    if (!obj || obj->type != JSON_OBJECT || !key)
        return NULL;
    for (size_t i = 0; i < obj->u.obj.len; i++) {
        if (strcmp(obj->u.obj.keys[i], key) == 0)
            return obj->u.obj.vals[i];
    }
    return NULL;
}

const char *json_get_str(const json_value_t *v, size_t *len)
{
    if (!v || v->type != JSON_STRING)
        return NULL;
    if (len)
        *len = strlen(v->u.str);
    return v->u.str;
}

int json_get_uint(const json_value_t *v, uint64_t *out)
{
    if (!v || v->type != JSON_NUMBER || !v->u.num.is_int || !out)
        return -1;
    *out = v->u.num.u;
    return 0;
}
