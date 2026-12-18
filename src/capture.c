#include "deskknock/capture.h"

#include "deskknock/log.h"

#include <errno.h>
#include <inttypes.h>
#include <fcntl.h>
#include <linux/input.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <time.h>
#include <unistd.h>

typedef struct {
    int fd;
    int owned;
} cap_fd_t;

struct dk_capture {
    uint32_t key_code;
    cap_fd_t *fds;
    size_t nfds;
    size_t cap_fds;

    uint32_t deltas[DK_MAX_TAPS];
    size_t count;
    uint64_t first_ts_us;
    int overflow;
    int abort_requested;
    int first_key_seen;
    int first_key_code;
    int unexpected_key;
};

dk_capture_t *dk_capture_create(uint32_t key_code)
{
    dk_capture_t *cap = calloc(1, sizeof(*cap));
    if (!cap)
        return NULL;
    cap->key_code = key_code;
    return cap;
}

void dk_capture_free(dk_capture_t *cap)
{
    if (!cap)
        return;
    for (size_t i = 0; i < cap->nfds; i++) {
        if (cap->fds[i].owned && cap->fds[i].fd >= 0)
            close(cap->fds[i].fd);
    }
    free(cap->fds);
    free(cap);
}

int dk_capture_add_fd(dk_capture_t *cap, int fd, int owned)
{
    if (!cap || fd < 0)
        return -1;
    if (cap->nfds == cap->cap_fds) {
        size_t ncap = cap->cap_fds ? cap->cap_fds * 2 : 8;
        cap_fd_t *nf = realloc(cap->fds, ncap * sizeof(*nf));
        if (!nf)
            return -1;
        cap->fds = nf;
        cap->cap_fds = ncap;
    }
    cap->fds[cap->nfds].fd = fd;
    cap->fds[cap->nfds].owned = owned ? 1 : 0;
    cap->nfds++;
    return 0;
}

int dk_capture_open_devices(dk_capture_t *cap, int debug)
{
    if (!cap)
        return -1;
    if (cap->key_code > KEY_MAX)
        return 0;

    int added = 0;
    for (int i = 0; i < 64; i++) {
        char path[64];
        snprintf(path, sizeof(path), "/dev/input/event%d", i);
        int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0)
            continue;

        unsigned long evbits = 0;
        if (ioctl(fd, EVIOCGBIT(0, sizeof(evbits)), &evbits) < 0 ||
            !(evbits & (1UL << EV_KEY))) {
            close(fd);
            continue;
        }
        uint8_t keybits[(KEY_MAX + 8) / 8];
        memset(keybits, 0, sizeof(keybits));
        if (ioctl(fd, EVIOCGBIT(EV_KEY, sizeof(keybits)), keybits) < 0) {
            close(fd);
            continue;
        }
        if (!(keybits[cap->key_code / 8] &
              (1u << (cap->key_code % 8)))) {
            close(fd);
            continue;
        }

        /* Prefer CLOCK_MONOTONIC kernel timestamps so NTP steps cannot skew
         * intervals. Fall back silently if unsupported. */
        int clk = CLOCK_MONOTONIC;
        if (ioctl(fd, EVIOCSCLOCKID, &clk) != 0)
            dk_log(DK_LOG_DEBUG, "EVIOCSCLOCKID failed on %s: %s", path,
                   strerror(errno));

        if (dk_capture_add_fd(cap, fd, 1) != 0) {
            close(fd);
            return -1;
        }
        added++;
        if (debug)
            dk_log(DK_LOG_DEBUG, "watching %s for key code %u", path,
                   cap->key_code);
    }
    return added;
}

size_t dk_capture_nfds(const dk_capture_t *cap)
{
    return cap ? cap->nfds : 0;
}

int dk_capture_fd(const dk_capture_t *cap, size_t idx)
{
    if (!cap || idx >= cap->nfds)
        return -1;
    return cap->fds[idx].fd;
}

void dk_capture_reset(dk_capture_t *cap)
{
    if (!cap)
        return;
    cap->count = 0;
    cap->first_ts_us = 0;
    cap->overflow = 0;
    cap->abort_requested = 0;
    cap->first_key_seen = 0;
    cap->first_key_code = 0;
    cap->unexpected_key = 0;
    memset(cap->deltas, 0, sizeof(cap->deltas));
}

static uint64_t event_ts_us(const struct input_event *ev, uint64_t now_ms)
{
    int64_t sec = (int64_t)ev->time.tv_sec;
    int64_t usec = (int64_t)ev->time.tv_usec;
    if (sec == 0 && usec == 0)
        return now_ms * 1000ULL;
    if (sec < 0 || usec < 0)
        return now_ms * 1000ULL;
    return (uint64_t)sec * 1000000ULL + (uint64_t)usec;
}

static void record_tap(dk_capture_t *cap, uint64_t ts_us)
{
    if (cap->overflow)
        return;
    if (cap->count == 0) {
        cap->first_ts_us = ts_us;
        cap->deltas[0] = 0;
        cap->count = 1;
        return;
    }
    if (ts_us < cap->first_ts_us)
        return; /* out of order across devices */
    uint64_t diff_us = ts_us - cap->first_ts_us;
    uint64_t delta = (diff_us + 500ULL) / 1000ULL;
    if (delta > DK_MAX_DELTA_MS)
        return;
    if (delta <= cap->deltas[cap->count - 1])
        return; /* duplicate timestamp or same press from another device */
    if (cap->count >= DK_MAX_TAPS) {
        cap->overflow = 1;
        return;
    }
    cap->deltas[cap->count++] = (uint32_t)delta;
}

void dk_capture_handle_fd(dk_capture_t *cap, int fd, uint64_t now_ms)
{
    if (!cap || fd < 0)
        return;
    for (;;) {
        struct input_event evs[64];
        ssize_t n = read(fd, evs, sizeof(evs));
        if (n < 0) {
            if (errno == EINTR)
                continue;
            break; /* EAGAIN or fatal */
        }
        if (n == 0)
            break;
        size_t cnt = (size_t)n / sizeof(evs[0]);
        for (size_t i = 0; i < cnt; i++) {
            if (evs[i].type == EV_KEY && evs[i].value == 1) {
                if (!cap->first_key_seen) {
                    cap->first_key_seen = 1;
                    cap->first_key_code = evs[i].code;
                    if (evs[i].code != cap->key_code &&
                        evs[i].code != KEY_ESC) {
                        cap->unexpected_key = 1;
                    }
                }
                if (evs[i].code == KEY_ESC && cap->key_code != KEY_ESC) {
                    cap->abort_requested = 1;
                } else if (evs[i].code == cap->key_code) {
                    record_tap(cap, event_ts_us(&evs[i], now_ms));
                    dk_log(DK_LOG_DEBUG,
                           "captured tap %zu at %" PRIu32 " ms",
                           cap->count,
                           cap->count ? cap->deltas[cap->count - 1] : 0);
                }
            }
        }
        if ((size_t)n % sizeof(evs[0]) != 0 || (size_t)n < sizeof(evs))
            break;
    }
}

const uint32_t *dk_capture_deltas(const dk_capture_t *cap)
{
    return cap ? cap->deltas : NULL;
}

size_t dk_capture_count(const dk_capture_t *cap)
{
    return cap ? cap->count : 0;
}

int dk_capture_overflowed(const dk_capture_t *cap)
{
    return cap ? cap->overflow : 0;
}

int dk_capture_aborted(const dk_capture_t *cap)
{
    return cap ? cap->abort_requested : 0;
}

int dk_capture_unexpected_key(const dk_capture_t *cap)
{
    return cap ? cap->unexpected_key : 0;
}
