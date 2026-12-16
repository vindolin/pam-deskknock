#include "deskknock/log.h"

#include <stdarg.h>
#include <stdio.h>

static dk_log_fn g_handler;
static int g_debug;

void dk_log_set_handler(dk_log_fn fn)
{
    g_handler = fn;
}

void dk_log_set_debug(int enabled)
{
    g_debug = enabled ? 1 : 0;
}

static const char *level_name(int level)
{
    switch (level) {
    case DK_LOG_DEBUG: return "debug";
    case DK_LOG_INFO: return "info";
    case DK_LOG_WARN: return "warn";
    default: return "error";
    }
}

void dk_log(int level, const char *fmt, ...)
{
    if (level == DK_LOG_DEBUG && !g_debug)
        return;
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(buf, sizeof(buf), fmt, ap);
    va_end(ap);

    if (g_handler) {
        g_handler(level, buf);
    } else {
        fprintf(stderr, "deskknock[%s]: %s\n", level_name(level), buf);
    }
}
