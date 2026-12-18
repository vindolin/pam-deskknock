#include "test_util.h"
#include "deskknock/capture.h"

#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <string.h>
#include <unistd.h>

static struct input_event ev_key(uint16_t code, int32_t value, uint64_t ts_us)
{
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_KEY;
    ev.code = code;
    ev.value = value;
    ev.time.tv_sec = (time_t)(ts_us / 1000000ULL);
    ev.time.tv_usec = (suseconds_t)(ts_us % 1000000ULL);
    return ev;
}

static void write_all(int fd, const void *buf, size_t len)
{
    const char *p = buf;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            return;
        }
        p += n;
        len -= (size_t)n;
    }
}

static void make_pipe(int fds[2])
{
    CHECK(pipe(fds) == 0);
    int fl = fcntl(fds[0], F_GETFL);
    CHECK(fl >= 0);
    if (fl >= 0)
        CHECK(fcntl(fds[0], F_SETFL, fl | O_NONBLOCK) == 0);
}

static void test_timestamps_and_filtering(void)
{
    int fds[2];
    make_pipe(fds);
    dk_capture_t *cap = dk_capture_create(DK_DEFAULT_KEY_CODE);
    CHECK(cap != NULL);
    CHECK(dk_capture_add_fd(cap, fds[0], 0) == 0);

    const uint64_t base = 1000000ULL * 1000ULL + 123456ULL;
    struct input_event evs[16];
    size_t n = 0;
    evs[n++] = ev_key(97, 1, base);
    evs[n++] = ev_key(97, 0, base + 10000);       /* release */
    evs[n++] = ev_key(97, 2, base + 20000);       /* repeat */
    evs[n++] = ev_key(98, 1, base + 30000);       /* other key */
    memset(&evs[n], 0, sizeof(evs[n]));
    evs[n].type = EV_MSC;
    evs[n].time.tv_sec = (time_t)((base + 40000) / 1000000ULL);
    evs[n].time.tv_usec = (suseconds_t)((base + 40000) % 1000000ULL);
    n++;
    evs[n++] = ev_key(97, 1, base + 50000);       /* delta 50 */
    evs[n++] = ev_key(97, 1, base + 150700);      /* delta 151 (rounded) */
    evs[n++] = ev_key(97, 1, base + 150700);      /* duplicate ts */
    evs[n++] = ev_key(97, 1, base + 200300);      /* delta 200 (rounded) */
    write_all(fds[1], evs, n * sizeof(evs[0]));

    dk_capture_handle_fd(cap, fds[0], 999999);
    CHECK_UINT_EQ(dk_capture_count(cap), 4);
    const uint32_t *d = dk_capture_deltas(cap);
    CHECK_UINT_EQ(d[0], 0);
    CHECK_UINT_EQ(d[1], 50);
    CHECK_UINT_EQ(d[2], 151);
    CHECK_UINT_EQ(d[3], 200);
    CHECK(dk_capture_overflowed(cap) == 0);

    dk_capture_reset(cap);
    CHECK_UINT_EQ(dk_capture_count(cap), 0);
    dk_capture_free(cap);
    close(fds[0]);
    close(fds[1]);
}

static void test_abort_esc(void)
{
    int p[2];
    CHECK(pipe(p) == 0);
    int fl = fcntl(p[0], F_GETFL);
    CHECK(fl >= 0);
    if (fl >= 0)
        CHECK(fcntl(p[0], F_SETFL, fl | O_NONBLOCK) == 0);
    dk_capture_t *cap = dk_capture_create(DK_DEFAULT_KEY_CODE);
    CHECK(cap != NULL);
    CHECK(dk_capture_add_fd(cap, p[0], 0) == 0);
    uint64_t base = 1000000ULL;
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_KEY;
    ev.code = KEY_ESC;
    ev.value = 1;
    ev.time.tv_sec = (time_t)(base / 1000000ULL);
    ev.time.tv_usec = (suseconds_t)(base % 1000000ULL);
    CHECK(write(p[1], &ev, sizeof(ev)) == (ssize_t)sizeof(ev));
    CHECK(dk_capture_aborted(cap) == 0);
    dk_capture_handle_fd(cap, p[0], 1000);
    CHECK(dk_capture_aborted(cap) == 1);
    CHECK_UINT_EQ(dk_capture_count(cap), 0);
    dk_capture_reset(cap);
    CHECK(dk_capture_aborted(cap) == 0);
    dk_capture_free(cap);
    close(p[0]);
    close(p[1]);
}

static void test_unexpected_first_key(void)
{
    int p[2];
    CHECK(pipe(p) == 0);
    int fl = fcntl(p[0], F_GETFL);
    CHECK(fl >= 0);
    if (fl >= 0)
        CHECK(fcntl(p[0], F_SETFL, fl | O_NONBLOCK) == 0);
    dk_capture_t *cap = dk_capture_create(DK_DEFAULT_KEY_CODE);
    CHECK(cap != NULL);
    CHECK(dk_capture_add_fd(cap, p[0], 0) == 0);
    struct input_event ev;
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_KEY;
    ev.code = KEY_A;
    ev.value = 1;
    ev.time.tv_sec = 1000;
    CHECK(write(p[1], &ev, sizeof(ev)) == (ssize_t)sizeof(ev));
    CHECK(dk_capture_unexpected_key(cap) == 0);
    dk_capture_handle_fd(cap, p[0], 1000);
    CHECK(dk_capture_unexpected_key(cap) == 1);
    CHECK_UINT_EQ(dk_capture_count(cap), 0);
    dk_capture_reset(cap);
    CHECK(dk_capture_unexpected_key(cap) == 0);

    /* Configured key first, then another key: not an unexpected first key. */
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_KEY;
    ev.code = DK_DEFAULT_KEY_CODE;
    ev.value = 1;
    ev.time.tv_sec = 1000;
    CHECK(write(p[1], &ev, sizeof(ev)) == (ssize_t)sizeof(ev));
    memset(&ev, 0, sizeof(ev));
    ev.type = EV_KEY;
    ev.code = KEY_A;
    ev.value = 1;
    ev.time.tv_sec = 1000;
    ev.time.tv_usec = 50000;
    CHECK(write(p[1], &ev, sizeof(ev)) == (ssize_t)sizeof(ev));
    dk_capture_handle_fd(cap, p[0], 1000);
    CHECK(dk_capture_unexpected_key(cap) == 0);
    CHECK_UINT_EQ(dk_capture_count(cap), 1);
    dk_capture_free(cap);
    close(p[0]);
    close(p[1]);
}

static void test_overflow(void)
{
    int fds[2];
    make_pipe(fds);
    dk_capture_t *cap = dk_capture_create(97);
    CHECK(dk_capture_add_fd(cap, fds[0], 0) == 0);
    const uint64_t base = 5000000000ULL;
    for (int i = 0; i < 20; i++) {
        struct input_event ev = ev_key(97, 1, base + (uint64_t)i * 10000ULL);
        write_all(fds[1], &ev, sizeof(ev));
    }
    dk_capture_handle_fd(cap, fds[0], 0);
    CHECK_UINT_EQ(dk_capture_count(cap), DK_MAX_TAPS);
    CHECK(dk_capture_overflowed(cap) == 1);
    const uint32_t *d = dk_capture_deltas(cap);
    CHECK_UINT_EQ(d[DK_MAX_TAPS - 1], (DK_MAX_TAPS - 1) * 10);
    dk_capture_free(cap);
    close(fds[0]);
    close(fds[1]);
}

static void test_zero_timestamp_fallback(void)
{
    int fds[2];
    make_pipe(fds);
    dk_capture_t *cap = dk_capture_create(97);
    CHECK(dk_capture_add_fd(cap, fds[0], 0) == 0);
    struct input_event ev = ev_key(97, 1, 0);
    write_all(fds[1], &ev, sizeof(ev));
    dk_capture_handle_fd(cap, fds[0], 5000);
    write_all(fds[1], &ev, sizeof(ev));
    dk_capture_handle_fd(cap, fds[0], 5040);
    CHECK_UINT_EQ(dk_capture_count(cap), 2);
    const uint32_t *d = dk_capture_deltas(cap);
    CHECK_UINT_EQ(d[1], 40);
    dk_capture_free(cap);
    close(fds[0]);
    close(fds[1]);
}

static void test_open_devices(void)
{
    dk_capture_t *cap = dk_capture_create(97);
    CHECK(cap != NULL);
    int n = dk_capture_open_devices(cap, 0);
    CHECK(n >= 0);
    CHECK_UINT_EQ(dk_capture_nfds(cap), (size_t)n);
    dk_capture_free(cap);
}

int main(void)
{
    test_timestamps_and_filtering();
    test_overflow();
    test_abort_esc();
    test_unexpected_first_key();
    test_zero_timestamp_fallback();
    test_open_devices();
    return TEST_SUMMARY();
}
