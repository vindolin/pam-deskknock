#ifndef DESKKNOCK_LOG_H
#define DESKKNOCK_LOG_H

#define DK_LOG_DEBUG 0
#define DK_LOG_INFO 1
#define DK_LOG_WARN 2
#define DK_LOG_ERR 3

typedef void (*dk_log_fn)(int level, const char *msg);

void dk_log_set_handler(dk_log_fn fn);
void dk_log_set_debug(int enabled);
void dk_log(int level, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

#endif
