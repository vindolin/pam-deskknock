#include "deskknock/session.h"

#include "deskknock/log.h"
#include "deskknock/protocol.h"
#include "deskknock/crypto.h"

#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <poll.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

const char *dk_status_str(dk_status_t status)
{
    switch (status) {
    case DK_OK: return "ok";
    case DK_FAIL_CONFIG: return "config_error";
    case DK_FAIL_KEY: return "key_error";
    case DK_FAIL_RNG: return "rng_error";
    case DK_FAIL_NETWORK: return "network_error";
    case DK_FAIL_TIMEOUT: return "timeout";
    case DK_FAIL_MALFORMED: return "malformed_packet";
    case DK_FAIL_NONCE: return "nonce_mismatch";
    case DK_FAIL_SIGNATURE: return "bad_signature";
    case DK_FAIL_TOO_FEW_TAPS: return "too_few_taps";
    case DK_FAIL_TAP_COUNT: return "tap_count_mismatch";
    case DK_FAIL_TAP_MISMATCH: return "tap_mismatch";
    case DK_FAIL_REMOTE: return "remote_error";
    case DK_FAIL_ABORTED: return "aborted";
    case DK_FAIL_UNEXPECTED_KEY: return "unexpected_key";
    case DK_FAIL_INTERNAL: return "internal_error";
    }
    return "unknown";
}

int dk_status_is_proof_failure(dk_status_t status)
{
    /* Only failures derived from a validly signed response prove that the
     * tap proof was wrong.  Malformed packets, bad/forged signatures and
     * remote error packets are unauthenticated (any LAN peer can inject
     * them), so they must fall through like a timeout instead of forcing
     * PAM_AUTH_ERR / lockouts. */
    switch (status) {
    case DK_FAIL_TOO_FEW_TAPS:
    case DK_FAIL_TAP_COUNT:
    case DK_FAIL_TAP_MISMATCH:
        return 1;
    default:
        return 0;
    }
}

static uint64_t mono_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)ts.tv_nsec / 1000000ULL;
}

static void set_detail(dk_session_result_t *res, const char *fmt, ...)
    __attribute__((format(printf, 2, 3)));

static void set_detail(dk_session_result_t *res, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    vsnprintf(res->detail, sizeof(res->detail), fmt, ap);
    va_end(ap);
}

static int send_challenge(int sock, const dk_challenge_t *ch,
                          const char *what)
{
    char pkt[512];
    size_t plen = 0;
    if (dk_challenge_encode(ch, pkt, sizeof(pkt), &plen) != 0) {
        dk_log(DK_LOG_ERR, "failed to encode challenge");
        return -1;
    }
    ssize_t n = send(sock, pkt, plen, 0);
    if (n < 0 || (size_t)n != plen) {
        dk_log(DK_LOG_DEBUG, "send challenge (%s) failed: %s", what,
               n < 0 ? strerror(errno) : "short write");
        return -1;
    }
    dk_log(DK_LOG_DEBUG, "sent challenge (%s), %zu bytes", what, plen);
    return 0;
}

static int open_udp_socket(const dk_config_t *cfg, int *sock_out,
                           char *err, size_t errlen)
{
    struct sockaddr_storage sa;
    memset(&sa, 0, sizeof(sa));
    socklen_t salen = 0;
    int family = AF_INET;

    struct sockaddr_in *sin = (struct sockaddr_in *)&sa;
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&sa;
    if (inet_pton(AF_INET, cfg->phone_ip, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons(cfg->phone_port);
        salen = sizeof(*sin);
        family = AF_INET;
    } else if (inet_pton(AF_INET6, cfg->phone_ip, &sin6->sin6_addr) == 1) {
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons(cfg->phone_port);
        salen = sizeof(*sin6);
        family = AF_INET6;
    } else {
        snprintf(err, errlen, "invalid phone_ip");
        return -1;
    }

    int sock = socket(family, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (sock < 0) {
        snprintf(err, errlen, "socket: %s", strerror(errno));
        return -1;
    }
    if (connect(sock, (struct sockaddr *)&sa, salen) != 0) {
        snprintf(err, errlen, "connect: %s", strerror(errno));
        close(sock);
        return -1;
    }
    *sock_out = sock;
    return 0;
}

int dk_session_run_ex(const dk_config_t *cfg, dk_capture_t *cap,
                      dk_session_result_t *res, int debug,
                      dk_progress_fn progress, void *user)
{
    if (!cfg || !cap || !res)
        return -1;
    memset(res, 0, sizeof(*res));
    dk_log_set_debug(debug || cfg->debug);

    EVP_PKEY *pubkey = NULL;
    int sock = -1;
    char err[256] = { 0 };

    if (dk_pubkey_load(cfg, &pubkey, err, sizeof(err)) != 0) {
        res->status = DK_FAIL_KEY;
        set_detail(res, "%s", err);
        dk_log(DK_LOG_ERR, "public key error: %s", err);
        return 0;
    }

    if (open_udp_socket(cfg, &sock, err, sizeof(err)) != 0) {
        res->status = DK_FAIL_NETWORK;
        set_detail(res, "%s", err);
        dk_log(DK_LOG_ERR, "network error: %s", err);
        EVP_PKEY_free(pubkey);
        return 0;
    }

    dk_challenge_t ch;
    memset(&ch, 0, sizeof(ch));
    ch.window_ms = cfg->window_ms;
    if (RAND_bytes(ch.nonce, (int)sizeof(ch.nonce)) != 1) {
        res->status = DK_FAIL_RNG;
        set_detail(res, "RAND_bytes failed");
        dk_log(DK_LOG_ERR, "RAND_bytes failed");
        EVP_PKEY_free(pubkey);
        close(sock);
        return 0;
    }

    dk_capture_t *cap_mut = cap;
    dk_capture_reset(cap_mut);

    uint64_t start = mono_ms();
    uint64_t capture_end = start + cfg->window_ms;
    uint64_t deadline = capture_end + cfg->response_grace_ms;
    uint64_t next_retry = UINT64_MAX;
    uint32_t retries_sent = 0;
    if (cfg->retries > 0 && cfg->retransmit_ms > 0) {
        next_retry = start + cfg->retransmit_ms;
        if (next_retry >= capture_end)
            next_retry = UINT64_MAX;
    }

    if (send_challenge(sock, &ch, "initial") != 0) {
        res->status = DK_FAIL_NETWORK;
        set_detail(res, "cannot send challenge");
        EVP_PKEY_free(pubkey);
        close(sock);
        return 0;
    }
    dk_log(DK_LOG_DEBUG, "challenge sent to %s:%u, window %u ms",
           cfg->phone_ip, cfg->phone_port, cfg->window_ms);

    uint32_t last_progress_sec = 0;
    int progress_end_sent = 0;
    if (progress)
        progress(user, 0, cfg->window_ms);

    int got_response = 0;
    int aborted = 0;
    int unexpected_key = 0;
    int got_remote_error = 0;
    char remote_error[32] = { 0 };
    int last_malformed = 0;
    int last_bad_sig = 0;
    dk_response_t resp;
    memset(&resp, 0, sizeof(resp));
    size_t last_cap_count = 0;

    size_t nfds = dk_capture_nfds(cap);
    struct pollfd *pfds = calloc(nfds + 1, sizeof(*pfds));
    uint8_t *fd_dead = calloc(nfds ? nfds : 1, 1);
    if (!pfds || !fd_dead) {
        free(pfds);
        free(fd_dead);
        res->status = DK_FAIL_INTERNAL;
        set_detail(res, "out of memory");
        EVP_PKEY_free(pubkey);
        close(sock);
        return 0;
    }

    for (;;) {
        uint64_t now = mono_ms();
        if (now >= capture_end && next_retry != UINT64_MAX)
            next_retry = UINT64_MAX;

        /* Fire any due retransmission before sleeping. */
        if (next_retry != UINT64_MAX && now >= next_retry &&
            now < capture_end && retries_sent < cfg->retries) {
            send_challenge(sock, &ch, "retransmit");
            retries_sent++;
            uint64_t nr = start +
                (uint64_t)(retries_sent + 1) * (uint64_t)cfg->retransmit_ms;
            next_retry = (retries_sent < cfg->retries && nr < capture_end)
                             ? nr
                             : UINT64_MAX;
        }

        /* Build poll set. Capture fds are dropped once the window closes. */
        size_t np = 0;
        for (size_t i = 0; i < nfds; i++) {
            int active = (now <= capture_end) && !fd_dead[i];
            pfds[np].fd = active ? dk_capture_fd(cap, i) : -1;
            pfds[np].events = active ? POLLIN : 0;
            pfds[np].revents = 0;
            np++;
        }
        pfds[np].fd = sock;
        pfds[np].events = POLLIN;
        pfds[np].revents = 0;
        np++;

        uint64_t wake = deadline;
        if (capture_end < wake)
            wake = capture_end;
        if (next_retry < wake)
            wake = next_retry;
        if (progress) {
            uint64_t next_tick = start + (uint64_t)(last_progress_sec + 1) * 1000ULL;
            if (next_tick <= capture_end && next_tick < wake)
                wake = next_tick;
        }
        int timeout_ms;
        if (wake <= now)
            timeout_ms = 0;
        else {
            uint64_t diff = wake - now;
            timeout_ms = diff > (uint64_t)INT_MAX ? INT_MAX : (int)diff;
        }

        int pr = poll(pfds, np, timeout_ms);
        if (pr < 0) {
            if (errno == EINTR)
                continue;
            res->status = DK_FAIL_NETWORK;
            set_detail(res, "poll: %s", strerror(errno));
            break;
        }

        now = mono_ms();
        if (progress) {
            for (;;) {
                uint64_t next_tick = start + (uint64_t)(last_progress_sec + 1) * 1000ULL;
                if (next_tick > now || next_tick > capture_end)
                    break;
                last_progress_sec++;
                progress(user, last_progress_sec * 1000u, cfg->window_ms);
            }
        }
        if (pr > 0) {
            for (size_t i = 0; i < nfds; i++) {
                if (pfds[i].fd < 0)
                    continue;
                if (pfds[i].revents & POLLIN)
                    dk_capture_handle_fd(cap, pfds[i].fd, now);
                if (pfds[i].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                    /* Device went away (e.g. keyboard unplugged). Stop
                     * polling it so poll() does not spin on POLLHUP. */
                    fd_dead[i] = 1;
                }
            }
            size_t cc = dk_capture_count(cap);
            if (cc != last_cap_count) {
                dk_log(DK_LOG_DEBUG, "linux taps now %zu", cc);
                last_cap_count = cc;
            }

            if (pfds[nfds].revents & POLLIN) {
                for (;;) {
                    char pkt[2048];
                    ssize_t n = recv(sock, pkt, sizeof(pkt), 0);
                    if (n < 0) {
                        if (errno == EINTR)
                            continue;
                        break;
                    }
                    if (n == 0)
                        break;
                    if ((size_t)n > DK_MAX_PACKET) {
                        last_malformed = 1;
                        continue;
                    }
                    dk_response_t cand;
                    if (dk_response_decode(pkt, (size_t)n, &cand) == 0) {
                        if (CRYPTO_memcmp(cand.nonce, ch.nonce,
                                          DK_NONCE_LEN) == 0) {
                            char verr[192] = { 0 };
                            if (dk_ecdsa_verify_response(pubkey, &cand, verr,
                                                         sizeof(verr)) == 0) {
                                resp = cand;
                                got_response = 1;
                                break;
                            }
                            /* Unsigned/forged response: ignore it and keep
                             * waiting for the real phone rather than
                             * aborting or reporting a proof failure. */
                            last_bad_sig = 1;
                            dk_log(DK_LOG_WARN,
                                   "ignoring response with invalid signature: %s",
                                   verr);
                        }
                        continue; /* wrong nonce or invalid signature */
                    }
                    dk_error_t rerr;
                    if (dk_error_decode(pkt, (size_t)n, &rerr) == 0) {
                        if (CRYPTO_memcmp(rerr.nonce, ch.nonce,
                                          DK_NONCE_LEN) == 0) {
                            memcpy(remote_error, rerr.code,
                                   sizeof(remote_error));
                            got_remote_error = 1;
                            dk_log(DK_LOG_WARN,
                                   "ignoring unauthenticated remote error: %s",
                                   remote_error);
                            /* Error packets are not signed; keep waiting in
                             * case this was spoofed and the phone still
                             * sends a signed response before the deadline. */
                        }
                        continue;
                    }
                    last_malformed = 1;
                    dk_log(DK_LOG_DEBUG, "ignoring malformed packet (%zd bytes)",
                           n);
                }
            }

            if (pfds[nfds].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                /* Connected UDP sockets report ICMP errors (e.g. port
                 * unreachable) as POLLERR. Read SO_ERROR to clear it so poll
                 * does not spin until the deadline. */
                int soerr = 0;
                socklen_t slen = sizeof(soerr);
                if (getsockopt(sock, SOL_SOCKET, SO_ERROR, &soerr, &slen) == 0 &&
                    soerr != 0)
                    dk_log(DK_LOG_DEBUG, "UDP socket error: %s",
                           strerror(soerr));
            }
        }

        if (dk_capture_aborted(cap)) {
            aborted = 1;
            break;
        }
        if (dk_capture_unexpected_key(cap)) {
            unexpected_key = 1;
            break;
        }
        if (progress && !progress_end_sent && now >= capture_end &&
            (uint64_t)last_progress_sec * 1000ULL < cfg->window_ms) {
            progress(user, cfg->window_ms, cfg->window_ms);
            progress_end_sent = 1;
        }
        if (got_response)
            break;
        if (mono_ms() >= deadline) {
            break;
        }
    }

    free(pfds);
    free(fd_dead);

    res->linux_count = dk_capture_count(cap);
    memcpy(res->linux_deltas, dk_capture_deltas(cap),
           res->linux_count * sizeof(res->linux_deltas[0]));

    if (aborted) {
        res->status = DK_FAIL_ABORTED;
        set_detail(res, "aborted by Escape key");
        dk_log(DK_LOG_INFO, "authentication cancelled by Escape key");
    } else if (unexpected_key) {
        res->status = DK_FAIL_UNEXPECTED_KEY;
        set_detail(res, "first pressed key was not the configured knock key");
        dk_log(DK_LOG_INFO,
               "authentication cancelled: first key was not the knock key");
    } else if (got_response) {
        res->phone_count = resp.tap_count;
        memcpy(res->phone_deltas, resp.deltas_ms,
               resp.tap_count * sizeof(res->phone_deltas[0]));

        dk_log(DK_LOG_DEBUG, "response received: %zu phone taps", resp.tap_count);

        if (res->linux_count < cfg->min_taps) {
            res->status = DK_FAIL_TOO_FEW_TAPS;
            set_detail(res, "too few taps: %zu (need %u)", res->linux_count,
                       cfg->min_taps);
        } else if (res->linux_count > cfg->max_taps ||
                   dk_capture_overflowed(cap)) {
            res->status = DK_FAIL_TAP_COUNT;
            set_detail(res, "too many taps: %zu%s (max %u)", res->linux_count,
                       dk_capture_overflowed(cap) ? "+ overflow" : "",
                       cfg->max_taps);
        } else if (resp.tap_count < res->linux_count) {
            res->status = DK_FAIL_TAP_COUNT;
            set_detail(res, "phone missed taps: linux=%zu phone=%zu",
                       res->linux_count, resp.tap_count);
        } else if (resp.tap_count >
                   (size_t)cfg->max_taps + (size_t)cfg->max_extra_taps) {
            res->status = DK_FAIL_TAP_COUNT;
            set_detail(res, "too many phone taps: linux=%zu phone=%zu",
                       res->linux_count, resp.tap_count);
        } else {
            uint32_t worst = 0;
            dk_match_status_t m = dk_match_taps_allow_extra(
                res->linux_deltas, res->linux_count, res->phone_deltas,
                res->phone_count, cfg->min_taps, cfg->tolerance_ms,
                cfg->max_extra_taps, &worst);
            res->worst_diff_ms = worst;
            switch (m) {
            case DK_MATCH_OK:
                res->status = DK_OK;
                set_detail(res,
                           "matched %zu taps (%zu phone events, worst interval diff %u ms)",
                           res->linux_count, resp.tap_count, worst);
                dk_log(DK_LOG_INFO,
                       "authenticated: %zu taps matched (%zu phone events, worst diff %u ms)",
                       res->linux_count, resp.tap_count, worst);
                break;
            case DK_MATCH_TOO_FEW:
                res->status = DK_FAIL_TOO_FEW_TAPS;
                set_detail(res, "too few taps");
                break;
            case DK_MATCH_COUNT:
                res->status = DK_FAIL_TAP_COUNT;
                set_detail(res, "tap count mismatch: linux=%zu phone=%zu",
                           res->linux_count, resp.tap_count);
                break;
            case DK_MATCH_INTERVAL:
                res->status = DK_FAIL_TAP_MISMATCH;
                set_detail(res, "tap timing mismatch (worst diff %u ms > %u ms)",
                           worst, cfg->tolerance_ms);
                break;
            default:
                res->status = DK_FAIL_MALFORMED;
                set_detail(res, "invalid tap sequence");
                break;
            }
        }
    } else if (got_remote_error) {
        res->status = DK_FAIL_REMOTE;
        set_detail(res, "phone reported error: %s", remote_error);
        dk_log(DK_LOG_WARN, "phone reported error: %s", remote_error);
    } else if (last_bad_sig) {
        res->status = DK_FAIL_SIGNATURE;
        set_detail(res, "no valid signed response from phone");
        dk_log(DK_LOG_WARN, "no valid signed response from phone");
    } else {
        res->status = last_malformed ? DK_FAIL_MALFORMED : DK_FAIL_TIMEOUT;
        set_detail(res, last_malformed ? "no valid response from phone"
                                       : "no response from phone before deadline");
        dk_log(DK_LOG_WARN, "no usable response from phone (%s)",
               last_malformed ? "malformed packets only" : "timeout");
    }

    if (res->status != DK_OK)
        dk_log(DK_LOG_DEBUG, "authentication failed: %s (%s)",
               dk_status_str(res->status), res->detail);

    EVP_PKEY_free(pubkey);
    close(sock);
    return 0;
}

int dk_session_run(const dk_config_t *cfg, dk_capture_t *cap,
                   dk_session_result_t *res, int debug)
{
    return dk_session_run_ex(cfg, cap, res, debug, NULL, NULL);
}
