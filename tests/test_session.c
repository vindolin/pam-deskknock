#include "test_util.h"
#include "deskknock/capture.h"
#include "deskknock/config.h"
#include "deskknock/crypto.h"
#include "deskknock/log.h"
#include "deskknock/protocol.h"
#include "deskknock/session.h"

#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <netinet/in.h>
#include <openssl/evp.h>
#include <poll.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

enum phone_mode {
    MODE_RESPOND = 0,
    MODE_NONE,
    MODE_MALFORMED,
    MODE_ERROR_TOO_FEW,
    MODE_BAD_SIG,
    MODE_ERROR_THEN_RESPOND,
    MODE_WRONG_NONCE,
    MODE_WRONG_KEY,
    MODE_RETRY_ONCE,
    MODE_PORT_CLOSED
};

typedef struct {
    int sock;
    EVP_PKEY *key;
    EVP_PKEY *alt_key;
    uint32_t deltas[DK_MAX_TAPS];
    size_t count;
    enum phone_mode mode;
    int delay_ms;
    int challenges_seen;
    int responded;
} fake_phone_t;

typedef struct {
    dk_config_t cfg;
    dk_capture_t *cap;
    int pipe_r;
    int pipe_w;
    int phone_sock;
    fake_phone_t phone;
    pthread_t thread;
    int thread_started;
    dk_session_result_t res;
} harness_t;

static EVP_PKEY *g_key;
static EVP_PKEY *g_alt_key;
static char g_pub_b64[2048];
static uint32_t g_max_taps = 8;
static int g_inject_esc = 0;
static int g_first_key_code = 0;

static void silent_log(int level, const char *msg)
{
    (void)level;
    (void)msg;
}

static uint64_t mono_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL +
           (uint64_t)ts.tv_nsec / 1000ULL;
}

static void sleep_ms(int ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static int make_udp_socket(uint16_t *port)
{
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0)
        return -1;
    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    socklen_t alen = sizeof(a);
    if (getsockname(fd, (struct sockaddr *)&a, &alen) != 0) {
        close(fd);
        return -1;
    }
    *port = ntohs(a.sin_port);
    return fd;
}

static void *phone_main(void *arg)
{
    fake_phone_t *p = arg;
    for (int attempts = 0; attempts < 4; attempts++) {
        struct pollfd pfd = { .fd = p->sock, .events = POLLIN };
        int pr = poll(&pfd, 1, 1500);
        if (pr <= 0)
            break;
        char buf[2048];
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(p->sock, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n <= 0)
            continue;
        if ((size_t)n > DK_MAX_PACKET)
            continue;
        dk_challenge_t ch;
        if (dk_challenge_decode(buf, (size_t)n, &ch) != 0)
            continue;
        p->challenges_seen++;
        if (p->mode == MODE_RETRY_ONCE && p->challenges_seen == 1)
            continue; /* drop first challenge, answer retransmission */
        if (p->delay_ms > 0)
            sleep_ms(p->delay_ms);

        if (p->mode == MODE_MALFORMED) {
            const char *m = "{\"v\":1,\"type\":\"respon";
            sendto(p->sock, m, strlen(m), 0, (struct sockaddr *)&peer,
                   peer_len);
            p->responded = 1;
            break;
        }
        if (p->mode == MODE_ERROR_TOO_FEW ||
            p->mode == MODE_ERROR_THEN_RESPOND) {
            char out[256];
            size_t olen = 0;
            if (dk_error_encode(ch.nonce, "too_few_taps", out, sizeof(out),
                                &olen) == 0)
                sendto(p->sock, out, olen, 0, (struct sockaddr *)&peer,
                       peer_len);
            if (p->mode == MODE_ERROR_TOO_FEW) {
                p->responded = 1;
                break;
            }
        }

        dk_response_t r;
        memset(&r, 0, sizeof(r));
        memcpy(r.nonce, ch.nonce, DK_NONCE_LEN);
        r.tap_count = p->count;
        memcpy(r.deltas_ms, p->deltas, p->count * sizeof(r.deltas_ms[0]));

        uint8_t payload[128];
        size_t plen = 0;
        if (dk_signed_payload(r.nonce, r.deltas_ms, r.tap_count, payload,
                              sizeof(payload), &plen) != 0)
            break;
        EVP_PKEY *sk = (p->mode == MODE_WRONG_KEY && p->alt_key)
                           ? p->alt_key
                           : p->key;
        char err[128] = { 0 };
        if (dk_ecdsa_sign(sk, payload, plen, r.signature, sizeof(r.signature),
                          &r.signature_len, err, sizeof(err)) != 0)
            break;
        if (p->mode == MODE_BAD_SIG && r.signature_len > 0)
            r.signature[r.signature_len - 1] ^= 0x01;
        if (p->mode == MODE_WRONG_NONCE)
            r.nonce[0] ^= 0x01;

        char out[DK_MAX_PACKET + 1];
        size_t olen = 0;
        if (dk_response_encode(&r, out, sizeof(out), &olen) != 0)
            break;
        sendto(p->sock, out, olen, 0, (struct sockaddr *)&peer, peer_len);
        p->responded = 1;
        break;
    }
    return NULL;
}

static void write_linux_taps(int fd, const uint32_t *deltas, size_t count)
{
    uint64_t base = mono_us();
    for (size_t i = 0; i < count; i++) {
        struct input_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = EV_KEY;
        ev.code = DK_DEFAULT_KEY_CODE;
        ev.value = 1;
        uint64_t ts = base + (uint64_t)deltas[i] * 1000ULL;
        ev.time.tv_sec = (time_t)(ts / 1000000ULL);
        ev.time.tv_usec = (suseconds_t)(ts % 1000000ULL);
        ssize_t n = write(fd, &ev, sizeof(ev));
        CHECK(n == (ssize_t)sizeof(ev));
    }
}

static dk_session_result_t run_case(const uint32_t *ld, size_t ln,
                                    const uint32_t *pd, size_t pn,
                                    enum phone_mode mode, uint32_t window_ms,
                                    uint32_t grace_ms, uint32_t tolerance_ms,
                                    uint32_t retries, uint32_t retransmit_ms,
                                    uint64_t *elapsed_ms, int *challenges_seen,
                                    int *responded)
{
    harness_t h;
    memset(&h, 0, sizeof(h));
    dk_config_init(&h.cfg);
    snprintf(h.cfg.phone_ip, sizeof(h.cfg.phone_ip), "127.0.0.1");
    uint16_t port = 0;
    h.phone_sock = make_udp_socket(&port);
    CHECK(h.phone_sock >= 0);
    if (mode == MODE_PORT_CLOSED) {
        close(h.phone_sock);
        h.phone_sock = -1;
    }
    h.cfg.phone_port = port;
    snprintf(h.cfg.public_key_b64, sizeof(h.cfg.public_key_b64), "%s",
             g_pub_b64);
    h.cfg.window_ms = window_ms;
    h.cfg.response_grace_ms = grace_ms;
    h.cfg.tolerance_ms = tolerance_ms;
    h.cfg.min_taps = 4;
    h.cfg.max_taps = g_max_taps;
    h.cfg.retries = retries;
    h.cfg.retransmit_ms = retransmit_ms;
    h.cfg.debug = 0;

    int p[2];
    CHECK(pipe(p) == 0);
    h.pipe_r = p[0];
    h.pipe_w = p[1];
    int fl = fcntl(h.pipe_r, F_GETFL);
    CHECK(fl >= 0);
    if (fl >= 0)
        CHECK(fcntl(h.pipe_r, F_SETFL, fl | O_NONBLOCK) == 0);
    h.cap = dk_capture_create(DK_DEFAULT_KEY_CODE);
    CHECK(h.cap != NULL);
    CHECK(dk_capture_add_fd(h.cap, h.pipe_r, 0) == 0);
    if (g_first_key_code) {
        struct input_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = EV_KEY;
        ev.code = (unsigned short)g_first_key_code;
        ev.value = 1;
        uint64_t ts0 = mono_us() - 50000;
        ev.time.tv_sec = (time_t)(ts0 / 1000000ULL);
        ev.time.tv_usec = (suseconds_t)(ts0 % 1000000ULL);
        CHECK(write(h.pipe_w, &ev, sizeof(ev)) == (ssize_t)sizeof(ev));
    }
    write_linux_taps(h.pipe_w, ld, ln);
    if (g_inject_esc) {
        struct input_event ev;
        memset(&ev, 0, sizeof(ev));
        ev.type = EV_KEY;
        ev.code = KEY_ESC;
        ev.value = 1;
        uint64_t ts = mono_us();
        ev.time.tv_sec = (time_t)(ts / 1000000ULL);
        ev.time.tv_usec = (suseconds_t)(ts % 1000000ULL);
        CHECK(write(h.pipe_w, &ev, sizeof(ev)) == (ssize_t)sizeof(ev));
    }
    /* Close the write end so the capture fd also reports POLLHUP after its
     * queued events are drained; this verifies dead-fd handling. */
    close(h.pipe_w);
    h.pipe_w = -1;

    h.phone.sock = h.phone_sock;
    h.phone.key = g_key;
    h.phone.alt_key = g_alt_key;
    h.phone.count = pn;
    if (pn > 0)
        memcpy(h.phone.deltas, pd, pn * sizeof(pd[0]));
    h.phone.mode = mode;
    h.phone.delay_ms = 5;
    if (mode != MODE_NONE && mode != MODE_PORT_CLOSED) {
        CHECK(pthread_create(&h.thread, NULL, phone_main, &h.phone) == 0);
        h.thread_started = 1;
    }

    uint64_t t0 = mono_us();
    CHECK(dk_session_run(&h.cfg, h.cap, &h.res, 0) == 0);
    if (elapsed_ms)
        *elapsed_ms = (mono_us() - t0) / 1000ULL;

    if (h.thread_started)
        pthread_join(h.thread, NULL);
    if (challenges_seen)
        *challenges_seen = h.phone.challenges_seen;
    if (responded)
        *responded = h.phone.responded;

    dk_capture_free(h.cap);
    close(h.pipe_r);
    if (h.pipe_w >= 0)
        close(h.pipe_w);
    if (h.phone_sock >= 0)
        close(h.phone_sock);
    return h.res;
}

static const uint32_t L4[4] = { 0, 60, 130, 210 };

static void test_success(void)
{
    int seen = 0, responded = 0;
    dk_session_result_t r = run_case(L4, 4, L4, 4, MODE_RESPOND, 200, 400,
                                     15, 1, 25, NULL, &seen, &responded);
    CHECK(r.status == DK_OK);
    CHECK_UINT_EQ(r.linux_count, 4);
    CHECK_UINT_EQ(r.phone_count, 4);
    CHECK_UINT_EQ(r.worst_diff_ms, 0);
    CHECK(seen >= 1);
    CHECK(responded == 1);

    /* Exactly +15 ms on every interval must pass. */
    const uint32_t p15[4] = { 0, 75, 160, 255 };
    r = run_case(L4, 4, p15, 4, MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_OK);
    CHECK_UINT_EQ(r.worst_diff_ms, 15);
}

static void test_mismatches(void)
{
    /* 16 ms off on first interval: must fail. */
    const uint32_t p16[4] = { 0, 76, 162, 248 };
    dk_session_result_t r = run_case(L4, 4, p16, 4, MODE_RESPOND, 200, 400, 15,
                                     0, 25, NULL, NULL, NULL);
    CHECK(r.status == DK_FAIL_TAP_MISMATCH);
    CHECK_UINT_EQ(r.worst_diff_ms, 16);

    /* Only the third interval is 20 ms off. */
    const uint32_t p_tail[4] = { 0, 60, 130, 230 };
    r = run_case(L4, 4, p_tail, 4, MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_FAIL_TAP_MISMATCH);
    CHECK_UINT_EQ(r.worst_diff_ms, 20);

    /* Valid signature but different tap count. */
    const uint32_t p5[5] = { 0, 40, 80, 120, 160 };
    r = run_case(L4, 4, p5, 5, MODE_RESPOND, 200, 400, 15, 0, 25, NULL, NULL,
                 NULL);
    CHECK(r.status == DK_FAIL_TAP_MISMATCH);
    CHECK_UINT_EQ(r.phone_count, 5);
    CHECK_UINT_EQ(r.linux_count, 4);

    /* Too many extra phone events beyond max_extra_taps (default 2). */
    const uint32_t p7[7] = { 0, 10, 20, 30, 40, 50, 60 };
    r = run_case(L4, 4, p7, 7, MODE_RESPOND, 200, 400, 15, 0, 25, NULL, NULL,
                 NULL);
    CHECK(r.status == DK_FAIL_TAP_COUNT);
    CHECK_UINT_EQ(r.phone_count, 7);

    /* Phone reported 4 taps while Linux heard none. */
    r = run_case(NULL, 0, L4, 4, MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_FAIL_TOO_FEW_TAPS);
    CHECK_UINT_EQ(r.linux_count, 0);

    /* Fewer than 4 taps on both sides. */
    const uint32_t three[3] = { 0, 60, 130 };
    r = run_case(three, 3, three, 3, MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_FAIL_TOO_FEW_TAPS);

    /* More than max_taps (8) but counts equal. */
    uint32_t nine[9];
    for (int i = 0; i < 9; i++)
        nine[i] = (uint32_t)i * 30;
    r = run_case(nine, 9, nine, 9, MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_FAIL_TAP_COUNT);

}

static void test_extra_phone_taps(void)
{
    /* Phone had one extra leading event; the remaining taps match Linux. */
    const uint32_t p_lead[5] = { 0, 180, 240, 310, 390 };
    dk_session_result_t r = run_case(L4, 4, p_lead, 5, MODE_RESPOND, 200, 400,
                                     15, 0, 25, NULL, NULL, NULL);
    CHECK(r.status == DK_OK);
    CHECK_UINT_EQ(r.linux_count, 4);
    CHECK_UINT_EQ(r.phone_count, 5);
    CHECK_UINT_EQ(r.worst_diff_ms, 0);

    /* Extra event interleaved between matching taps. */
    const uint32_t p_mid[5] = { 0, 60, 95, 130, 210 };
    r = run_case(L4, 4, p_mid, 5, MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_OK);
}

static void test_abort_esc(void)
{
    g_inject_esc = 1;
    uint64_t elapsed = 0;
    dk_session_result_t r = run_case(L4, 4, L4, 4, MODE_NONE, 2000, 2000,
                                     15, 0, 25, &elapsed, NULL, NULL);
    g_inject_esc = 0;
    CHECK(r.status == DK_FAIL_ABORTED);
    CHECK(dk_status_is_proof_failure(r.status) == 0);
    CHECK(elapsed < 500);
}

static void test_unexpected_first_key(void)
{
    g_first_key_code = KEY_A;
    uint64_t elapsed = 0;
    dk_session_result_t r = run_case(L4, 4, L4, 4, MODE_NONE, 2000, 2000,
                                     15, 0, 25, &elapsed, NULL, NULL);
    g_first_key_code = 0;
    CHECK(r.status == DK_FAIL_UNEXPECTED_KEY);
    CHECK(dk_status_is_proof_failure(r.status) == 0);
    CHECK(elapsed < 500);
}

static void test_capture_overflow(void)
{
    uint32_t linux_taps[17];
    for (int i = 0; i < 17; i++)
        linux_taps[i] = (uint32_t)i * 50;
    uint32_t phone_taps[16];
    memcpy(phone_taps, linux_taps, sizeof(phone_taps));

    /* 17 Linux taps overflow the 16-tap capture buffer.  Even with
     * max_taps = 16 the attempt must fail instead of matching the truncated
     * first 16 taps. */
    g_max_taps = 16;
    dk_session_result_t r = run_case(linux_taps, 17, phone_taps, 16,
                                     MODE_RESPOND, 200, 400, 15, 0, 25, NULL,
                                     NULL, NULL);
    g_max_taps = 8;
    CHECK_UINT_EQ(r.linux_count, 16);
    CHECK(r.status == DK_FAIL_TAP_COUNT);
}

static void test_crypto_failures(void)
{
    dk_session_result_t r = run_case(L4, 4, L4, 4, MODE_BAD_SIG, 200, 400, 15,
                                     0, 25, NULL, NULL, NULL);
    CHECK(r.status == DK_FAIL_SIGNATURE);

    r = run_case(L4, 4, L4, 4, MODE_WRONG_KEY, 200, 400, 15, 0, 25, NULL,
                 NULL, NULL);
    CHECK(r.status == DK_FAIL_SIGNATURE);

    int responded = 0;
    uint64_t elapsed = 0;
    r = run_case(L4, 4, L4, 4, MODE_WRONG_NONCE, 80, 100, 15, 0, 25, &elapsed,
                 NULL, &responded);
    CHECK(r.status == DK_FAIL_TIMEOUT);
    CHECK(responded == 1);
    CHECK(elapsed >= 150);
}

static void test_timeout_and_errors(void)
{
    uint64_t elapsed = 0;
    int seen = 0, responded = 0;
    dk_session_result_t r = run_case(L4, 4, L4, 4, MODE_NONE, 80, 60, 15, 2,
                                     25, &elapsed, &seen, &responded);
    CHECK(r.status == DK_FAIL_TIMEOUT);
    CHECK(elapsed >= 120);
    CHECK(elapsed < 1500);
    CHECK(responded == 0);

    /* Closed UDP port produces ICMP port-unreachable (POLLERR) on the
     * connected socket; the session must clear it and still wait quietly. */
    r = run_case(L4, 4, L4, 4, MODE_PORT_CLOSED, 80, 60, 15, 1, 25, &elapsed,
                 NULL, &responded);
    CHECK(r.status == DK_FAIL_TIMEOUT);
    CHECK(elapsed >= 120);
    CHECK(elapsed < 1500);

    r = run_case(L4, 4, L4, 4, MODE_MALFORMED, 80, 100, 15, 0, 25, &elapsed,
                 NULL, &responded);
    CHECK(r.status == DK_FAIL_MALFORMED);
    CHECK(responded == 1);

    /* Unsigned remote error packets must not be classified as a proof
     * failure (they are injectable by a LAN attacker). */
    r = run_case(L4, 4, L4, 4, MODE_ERROR_TOO_FEW, 80, 100, 15, 0, 25,
                 &elapsed, NULL, &responded);
    CHECK(r.status == DK_FAIL_REMOTE);
    CHECK(responded == 1);
    CHECK(dk_status_is_proof_failure(r.status) == 0);
    CHECK(elapsed >= 150); /* waits until the deadline instead of aborting */

    /* A spoofed error must not preempt the real signed response. */
    r = run_case(L4, 4, L4, 4, MODE_ERROR_THEN_RESPOND, 80, 400, 15, 0, 25,
                 &elapsed, NULL, &responded);
    CHECK(r.status == DK_OK);
    CHECK(responded == 1);

    /* Forged/malformed packets are ignored, not proof failures. */
    r = run_case(L4, 4, L4, 4, MODE_BAD_SIG, 80, 100, 15, 0, 25, &elapsed,
                 NULL, &responded);
    CHECK(r.status == DK_FAIL_SIGNATURE);
    CHECK(dk_status_is_proof_failure(r.status) == 0);
    CHECK(elapsed >= 150);
    r = run_case(L4, 4, L4, 4, MODE_MALFORMED, 80, 100, 15, 0, 25, &elapsed,
                 NULL, &responded);
    CHECK(r.status == DK_FAIL_MALFORMED);
    CHECK(dk_status_is_proof_failure(r.status) == 0);
    CHECK(elapsed >= 150);

    /* Authenticated tap mismatches remain proof failures. */
    CHECK(dk_status_is_proof_failure(DK_FAIL_TOO_FEW_TAPS) == 1);
    CHECK(dk_status_is_proof_failure(DK_FAIL_TAP_COUNT) == 1);
    CHECK(dk_status_is_proof_failure(DK_FAIL_TAP_MISMATCH) == 1);

    r = run_case(L4, 4, L4, 4, MODE_RETRY_ONCE, 180, 400, 15, 2, 40, &elapsed,
                 &seen, &responded);
    CHECK(r.status == DK_OK);
    CHECK(seen >= 2);
    CHECK(responded == 1);
}

int main(void)
{
    dk_log_set_handler(silent_log);
    char err[256] = { 0 };
    CHECK(dk_generate_p256(&g_key, err, sizeof(err)) == 0);
    CHECK(dk_generate_p256(&g_alt_key, err, sizeof(err)) == 0);
    if (!g_key || !g_alt_key) {
        fprintf(stderr, "key generation failed: %s\n", err);
        return 1;
    }
    CHECK(dk_spki_der_b64(g_key, g_pub_b64, sizeof(g_pub_b64), err,
                          sizeof(err)) == 0);

    test_success();
    test_mismatches();
    test_extra_phone_taps();
    test_capture_overflow();
    test_abort_esc();
    test_unexpected_first_key();
    test_crypto_failures();
    test_timeout_and_errors();

    EVP_PKEY_free(g_key);
    EVP_PKEY_free(g_alt_key);
    return TEST_SUMMARY();
}
