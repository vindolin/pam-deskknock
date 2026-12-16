/* Minimal Android-phone simulator for testing pam_deskknock.
 * It does not sense vibrations: it replies with the tap deltas given on the
 * command line after the requested capture window has elapsed. */
#include "deskknock/crypto.h"
#include "deskknock/deskknock.h"
#include "deskknock/protocol.h"

#include <arpa/inet.h>
#include <errno.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static volatile sig_atomic_t g_stop;

static void on_signal(int sig)
{
    (void)sig;
    g_stop = 1;
}

static void usage(FILE *f)
{
    fprintf(f,
            "Usage: deskknock-sim-phone --key PRIVATE.pem [options]\n"
            "  --bind ADDR        Bind address (default 0.0.0.0)\n"
            "  --port PORT        UDP port (default %d)\n"
            "  --deltas LIST      Comma-separated deltas in ms beginning with 0\n"
            "                     (default 0,200,420,650)\n"
            "  --jitter-ms N      Add uniform [-N,+N] jitter to each interval\n"
            "  --once             Exit after the first response\n"
            "  -h, --help         Show this help\n",
            DK_DEFAULT_PORT);
}

static int parse_deltas(const char *s, uint32_t *out, size_t *count)
{
    size_t n = 0;
    const char *p = s;
    while (*p) {
        if (n >= DK_MAX_TAPS)
            return -1;
        if (*p < '0' || *p > '9')
            return -1;
        uint64_t v = 0;
        while (*p >= '0' && *p <= '9') {
            v = v * 10 + (uint64_t)(*p - '0');
            if (v > DK_MAX_DELTA_MS)
                return -1;
            p++;
        }
        if (n == 0 && v != 0)
            return -1;
        if (n > 0 && v <= out[n - 1])
            return -1;
        out[n++] = (uint32_t)v;
        if (*p == ',') {
            p++;
            if (*p == '\0')
                return -1;
        } else if (*p != '\0') {
            return -1;
        }
    }
    if (n == 0)
        return -1;
    *count = n;
    return 0;
}

static void sleep_ms(uint32_t ms)
{
    struct timespec ts;
    ts.tv_sec = ms / 1000;
    ts.tv_nsec = (long)(ms % 1000) * 1000000L;
    while (nanosleep(&ts, &ts) != 0 && errno == EINTR) {
    }
}

static int jitter_deltas(uint32_t *deltas, size_t count, uint32_t jitter)
{
    if (jitter == 0)
        return 0;
    for (size_t i = 1; i < count; i++) {
        uint32_t interval = deltas[i] - deltas[i - 1];
        uint32_t rnd = 0;
        if (RAND_bytes((unsigned char *)&rnd, sizeof(rnd)) != 1)
            return -1;
        int32_t off = (int32_t)(rnd % (2 * jitter + 1)) - (int32_t)jitter;
        int64_t ni = (int64_t)interval + off;
        if (ni < 1)
            ni = 1;
        deltas[i] = deltas[i - 1] + (uint32_t)ni;
    }
    return 0;
}

int main(int argc, char **argv)
{
    const char *key_path = NULL;
    const char *bind_addr = "0.0.0.0";
    uint32_t port = DK_DEFAULT_PORT;
    uint32_t jitter = 0;
    uint32_t deltas[DK_MAX_TAPS] = { 0, 200, 420, 650 };
    size_t n_deltas = 4;
    int once = 0;

    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--key") == 0 && i + 1 < argc) {
            key_path = argv[++i];
        } else if (strcmp(argv[i], "--bind") == 0 && i + 1 < argc) {
            bind_addr = argv[++i];
        } else if (strcmp(argv[i], "--port") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long v = strtoul(argv[++i], &end, 10);
            if (!end || *end || v == 0 || v > 65535) {
                fprintf(stderr, "invalid port\n");
                return 2;
            }
            port = (uint32_t)v;
        } else if (strcmp(argv[i], "--deltas") == 0 && i + 1 < argc) {
            if (parse_deltas(argv[++i], deltas, &n_deltas) != 0) {
                fprintf(stderr, "invalid --deltas list\n");
                return 2;
            }
        } else if (strcmp(argv[i], "--jitter-ms") == 0 && i + 1 < argc) {
            char *end = NULL;
            unsigned long v = strtoul(argv[++i], &end, 10);
            if (!end || *end || v > 1000) {
                fprintf(stderr, "invalid jitter\n");
                return 2;
            }
            jitter = (uint32_t)v;
        } else if (strcmp(argv[i], "--once") == 0) {
            once = 1;
        } else if (strcmp(argv[i], "-h") == 0 ||
                   strcmp(argv[i], "--help") == 0) {
            usage(stdout);
            return 0;
        } else {
            fprintf(stderr, "unknown argument: %s\n", argv[i]);
            usage(stderr);
            return 2;
        }
    }
    if (!key_path) {
        fprintf(stderr, "--key is required\n");
        usage(stderr);
        return 2;
    }

    char err[256] = { 0 };
    BIO *kbio = BIO_new_file(key_path, "r");
    if (!kbio) {
        fprintf(stderr, "cannot open private key %s\n", key_path);
        return 1;
    }
    EVP_PKEY *priv = PEM_read_bio_PrivateKey(kbio, NULL, NULL, NULL);
    BIO_free(kbio);
    if (!priv) {
        fprintf(stderr, "cannot parse private key %s\n", key_path);
        return 1;
    }

    struct sockaddr_storage sa;
    memset(&sa, 0, sizeof(sa));
    socklen_t salen = 0;
    int family = AF_INET;
    struct sockaddr_in *sin = (struct sockaddr_in *)&sa;
    struct sockaddr_in6 *sin6 = (struct sockaddr_in6 *)&sa;
    if (inet_pton(AF_INET, bind_addr, &sin->sin_addr) == 1) {
        sin->sin_family = AF_INET;
        sin->sin_port = htons((uint16_t)port);
        salen = sizeof(*sin);
        family = AF_INET;
    } else if (inet_pton(AF_INET6, bind_addr, &sin6->sin6_addr) == 1) {
        sin6->sin6_family = AF_INET6;
        sin6->sin6_port = htons((uint16_t)port);
        salen = sizeof(*sin6);
        family = AF_INET6;
    } else {
        fprintf(stderr, "invalid bind address\n");
        EVP_PKEY_free(priv);
        return 1;
    }

    int sock = socket(family, SOCK_DGRAM, 0);
    if (sock < 0) {
        perror("socket");
        EVP_PKEY_free(priv);
        return 1;
    }
    int one = 1;
    setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (bind(sock, (struct sockaddr *)&sa, salen) != 0) {
        perror("bind");
        close(sock);
        EVP_PKEY_free(priv);
        return 1;
    }

    signal(SIGINT, on_signal);
    signal(SIGTERM, on_signal);
    printf("sim-phone listening on %s:%u (key %s)\n", bind_addr, port,
           key_path);
    fflush(stdout);

    uint8_t cached_nonce[DK_NONCE_LEN];
    int have_cache = 0;
    char cached_pkt[DK_MAX_PACKET + 1];
    size_t cached_len = 0;

    while (!g_stop) {
        char buf[2048];
        struct sockaddr_storage peer;
        socklen_t peer_len = sizeof(peer);
        ssize_t n = recvfrom(sock, buf, sizeof(buf), 0,
                             (struct sockaddr *)&peer, &peer_len);
        if (n < 0) {
            if (errno == EINTR)
                continue;
            perror("recvfrom");
            break;
        }
        if ((size_t)n > DK_MAX_PACKET)
            continue;
        dk_challenge_t ch;
        if (dk_challenge_decode(buf, (size_t)n, &ch) != 0) {
            fprintf(stderr, "ignoring malformed packet (%zd bytes)\n", n);
            continue;
        }

        if (have_cache &&
            memcmp(cached_nonce, ch.nonce, DK_NONCE_LEN) == 0) {
            sendto(sock, cached_pkt, cached_len, 0, (struct sockaddr *)&peer,
                   peer_len);
            printf("re-sent cached response\n");
            fflush(stdout);
            continue;
        }

        printf("challenge received: window=%u ms; waiting...\n", ch.window_ms);
        fflush(stdout);
        sleep_ms(ch.window_ms);
        if (g_stop)
            break;

        uint32_t rdeltas[DK_MAX_TAPS];
        memcpy(rdeltas, deltas, n_deltas * sizeof(rdeltas[0]));
        if (jitter_deltas(rdeltas, n_deltas, jitter) != 0) {
            fprintf(stderr, "jitter RNG failed\n");
            break;
        }

        dk_response_t resp;
        memset(&resp, 0, sizeof(resp));
        memcpy(resp.nonce, ch.nonce, DK_NONCE_LEN);
        memcpy(resp.deltas_ms, rdeltas, n_deltas * sizeof(rdeltas[0]));
        resp.tap_count = n_deltas;

        uint8_t payload[128];
        size_t plen = 0;
        if (dk_signed_payload(resp.nonce, resp.deltas_ms, resp.tap_count,
                              payload, sizeof(payload), &plen) != 0 ||
            dk_ecdsa_sign(priv, payload, plen, resp.signature,
                          sizeof(resp.signature), &resp.signature_len, err,
                          sizeof(err)) != 0) {
            fprintf(stderr, "signing failed: %s\n", err);
            break;
        }
        if (dk_response_encode(&resp, cached_pkt, sizeof(cached_pkt),
                               &cached_len) != 0) {
            fprintf(stderr, "response encode failed\n");
            break;
        }
        memcpy(cached_nonce, ch.nonce, DK_NONCE_LEN);
        have_cache = 1;

        if (sendto(sock, cached_pkt, cached_len, 0, (struct sockaddr *)&peer,
                   peer_len) < 0) {
            perror("sendto");
            break;
        }
        printf("sent response: %zu taps [", resp.tap_count);
        for (size_t i = 0; i < resp.tap_count; i++)
            printf("%s%u", i ? "," : "", resp.deltas_ms[i]);
        printf("]\n");
        fflush(stdout);
        if (once)
            break;
    }

    close(sock);
    EVP_PKEY_free(priv);
    return 0;
}
