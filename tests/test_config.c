#include "test_util.h"
#include "deskknock/config.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int write_temp(const char *content, char *path, size_t pathlen)
{
    char tmpl[] = "/tmp/deskknock_cfg_XXXXXX";
    int fd = mkstemp(tmpl);
    if (fd < 0)
        return -1;
    if (write(fd, content, strlen(content)) != (ssize_t)strlen(content)) {
        close(fd);
        unlink(tmpl);
        return -1;
    }
    close(fd);
    snprintf(path, pathlen, "%s", tmpl);
    return 0;
}

static void test_defaults(void)
{
    dk_config_t c;
    dk_config_init(&c);
    CHECK_UINT_EQ(c.phone_port, DK_DEFAULT_PORT);
    CHECK_UINT_EQ(c.window_ms, DK_DEFAULT_WINDOW_MS);
    CHECK_UINT_EQ(c.tolerance_ms, DK_DEFAULT_TOLERANCE_MS);
    CHECK_UINT_EQ(c.min_taps, DK_MIN_TAPS);
    CHECK_UINT_EQ(c.key_code, DK_DEFAULT_KEY_CODE);
    CHECK_UINT_EQ(c.retries, DK_DEFAULT_RETRIES);
    CHECK_UINT_EQ(c.max_extra_taps, DK_DEFAULT_MAX_EXTRA_TAPS);
    CHECK(c.phone_ip[0] == '\0');
}

static void test_valid_file(void)
{
    const char *content =
        "# sample config\r\n"
        "\n"
        "phone_ip = 192.168.1.50\r\n"
        "phone_port = 47654\r\n"
        "public_key_file = /etc/pam_deskknock/pubkey.pem\r\n"
        "window_ms = 3500   # capture window\n"
        "tolerance_ms = 15\n"
        "min_taps = 4\n"
        "max_taps = 8\n"
        "response_grace_ms = 1500\n"
        "retransmit_ms = 400\n"
        "retries = 2\n"
        "max_extra_taps = 2\n"
        "key_code = KEY_RIGHTCTRL\n"
        "debug = true\n";
    char path[64];
    CHECK(write_temp(content, path, sizeof(path)) == 0);
    dk_config_t c;
    dk_config_init(&c);
    char err[256] = { 0 };
    CHECK(dk_config_load_file(&c, path, err, sizeof(err)) == 0);
    unlink(path);
    CHECK_STR_EQ(c.phone_ip, "192.168.1.50");
    CHECK_UINT_EQ(c.phone_port, 47654);
    CHECK_STR_EQ(c.public_key_file, "/etc/pam_deskknock/pubkey.pem");
    CHECK(c.public_key_b64[0] == '\0');
    CHECK_UINT_EQ(c.window_ms, 3500);
    CHECK_UINT_EQ(c.tolerance_ms, 15);
    CHECK_UINT_EQ(c.min_taps, 4);
    CHECK_UINT_EQ(c.max_taps, 8);
    CHECK_UINT_EQ(c.response_grace_ms, 1500);
    CHECK_UINT_EQ(c.retransmit_ms, 400);
    CHECK_UINT_EQ(c.retries, 2);
    CHECK_UINT_EQ(c.max_extra_taps, 2);
    CHECK_UINT_EQ(c.key_code, 97);
    CHECK(c.debug == 1);

    /* Inline public key and named/numeric key codes, IPv6. */
    const char *content2 =
        "phone_ip = ::1\n"
        "phone_port = 1234\n"
        "public_key_b64 = AAAA\n"
        "key_code = KEY_F12\n"
        "debug = off\n";
    CHECK(write_temp(content2, path, sizeof(path)) == 0);
    dk_config_init(&c);
    CHECK(dk_config_load_file(&c, path, err, sizeof(err)) == 0);
    unlink(path);
    CHECK_STR_EQ(c.phone_ip, "::1");
    CHECK_STR_EQ(c.public_key_b64, "AAAA");
    CHECK_UINT_EQ(c.key_code, 88);
    CHECK(c.debug == 0);

    char oerr[128];
    CHECK(dk_config_set_option(&c, "key_code", "29", oerr, sizeof(oerr)) == 0);
    CHECK_UINT_EQ(c.key_code, 29);
    CHECK(dk_config_set_option(&c, "max_extra_taps", "0", oerr, sizeof(oerr)) == 0);
    CHECK_UINT_EQ(c.max_extra_taps, 0);

    /* window_ms must stay within the range the Android app accepts. */
    dk_config_t wc;
    dk_config_init(&wc);
    snprintf(wc.phone_ip, sizeof(wc.phone_ip), "127.0.0.1");
    snprintf(wc.public_key_b64, sizeof(wc.public_key_b64), "AAAA");
    char werr[128] = { 0 };
    wc.window_ms = 500;
    CHECK(dk_config_validate(&wc, werr, sizeof(werr)) == 0);
    wc.window_ms = 5000;
    CHECK(dk_config_validate(&wc, werr, sizeof(werr)) == 0);
    wc.window_ms = 499;
    CHECK(dk_config_validate(&wc, werr, sizeof(werr)) != 0);
    wc.window_ms = 5001;
    CHECK(dk_config_validate(&wc, werr, sizeof(werr)) != 0);
}

static void test_invalid_file(void)
{
    const char *bad[] = {
        "unknown_key = 1\n",
        "phone_ip 192.168.1.1\n",
        "phone_ip = not-an-ip\npublic_key_b64 = AAAA\n",
        "phone_ip = 192.168.1.1\n",
        "phone_ip = 192.168.1.1\npublic_key_file = /a\npublic_key_b64 = AAAA\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nwindow_ms = 50\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nwindow_ms = 499\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nwindow_ms = 5001\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\ntolerance_ms = 1001\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nmin_taps = 3\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nmin_taps = 8\nmax_taps = 6\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nretries = 6\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nphone_port = 70000\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\ndebug = maybe\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nkey_code = KEY_NOPE\n",
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\nmax_extra_taps = 5\n",
        "= value\n",
        "phone_ip =\n",
    };
    char err[256];
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
        char path[64];
        CHECK(write_temp(bad[i], path, sizeof(path)) == 0);
        dk_config_t c;
        dk_config_init(&c);
        err[0] = '\0';
        CHECK(dk_config_load_file(&c, path, err, sizeof(err)) != 0);
        CHECK(err[0] != '\0');
        unlink(path);
    }
    dk_config_t c;
    dk_config_init(&c);
    CHECK(dk_config_load_file(&c, "/nonexistent/deskknock.conf", err,
                              sizeof(err)) != 0);
}

static void test_untrusted_config_file(void)
{
    const char *content =
        "phone_ip = 192.168.1.1\npublic_key_b64 = AAAA\n";
    char path[64];
    char err[256] = { 0 };
    CHECK(write_temp(content, path, sizeof(path)) == 0);
    CHECK(chmod(path, 0666) == 0);
    dk_config_t c;
    dk_config_init(&c);
    CHECK(dk_config_load_file(&c, path, err, sizeof(err)) != 0);
    unlink(path);

    char realpath_buf[64];
    CHECK(write_temp(content, realpath_buf, sizeof(realpath_buf)) == 0);
    char link_path[] = "/tmp/deskknock_cfg_link_XXXXXX";
    int fd = mkstemp(link_path);
    CHECK(fd >= 0);
    if (fd >= 0)
        close(fd);
    unlink(link_path);
    CHECK(symlink(realpath_buf, link_path) == 0);
    dk_config_init(&c);
    err[0] = '\0';
    CHECK(dk_config_load_file(&c, link_path, err, sizeof(err)) != 0);
    unlink(link_path);
    unlink(realpath_buf);
}

static void test_prompt_option(void)
{
    dk_config_t c;
    dk_config_init(&c);
    CHECK(strstr(c.prompt, "Knock") != NULL);
    char oerr[128] = { 0 };
    CHECK(dk_config_set_option(&c, "prompt", "Hello there", oerr,
                               sizeof(oerr)) == 0);
    CHECK_STR_EQ(c.prompt, "Hello there");
    CHECK(dk_config_set_option(&c, "prompt", "", oerr, sizeof(oerr)) != 0);
    CHECK(dk_config_set_option(&c, "prompt", "bad#prompt", oerr,
                               sizeof(oerr)) != 0);
    CHECK(dk_config_set_option(&c, "prompt", "a\nb", oerr, sizeof(oerr)) != 0);
    char longv[200];
    memset(longv, 'a', sizeof(longv) - 1);
    longv[sizeof(longv) - 1] = '\0';
    CHECK(dk_config_set_option(&c, "prompt", longv, oerr, sizeof(oerr)) != 0);
}

static void test_scope_policy(void)
{
    dk_config_t c;
    dk_config_init(&c);
    char oerr[128] = { 0 };
    CHECK_STR_EQ(c.allowed_services, "sudo");
    CHECK(dk_config_scope_allows(&c, "alice", "sudo", NULL) == 1);
    CHECK(dk_config_scope_allows(&c, "alice", "sshd", NULL) == 0);
    CHECK(dk_config_set_option(&c, "allowed_services", "*", oerr,
                               sizeof(oerr)) == 0);
    CHECK(dk_config_scope_allows(&c, "alice", "sshd", NULL) == 1);
    CHECK(dk_config_set_option(&c, "allowed_services", "sudo", oerr,
                               sizeof(oerr)) == 0);
    CHECK(dk_config_set_option(&c, "allowed_users", "alice, bob", oerr,
                               sizeof(oerr)) == 0);
    CHECK(dk_config_name_allowed(c.allowed_users, "alice") == 1);
    CHECK(dk_config_name_allowed(c.allowed_users, "bob") == 1);
    CHECK(dk_config_name_allowed(c.allowed_users, "carol") == 0);
    CHECK(dk_config_name_allowed(c.allowed_users, "ali") == 0);
    CHECK(dk_config_scope_allows(&c, "alice", "sudo", NULL) == 1);
    CHECK(dk_config_scope_allows(&c, "carol", "sudo", NULL) == 0);
    CHECK(dk_config_scope_allows(&c, NULL, "sudo", NULL) == 0);
    CHECK(dk_config_set_option(&c, "allowed_services",
                               "sudo, gdm-password", oerr, sizeof(oerr)) == 0);
    CHECK(dk_config_scope_allows(&c, "bob", "sudo", NULL) == 1);
    CHECK(dk_config_scope_allows(&c, "bob", "sshd", NULL) == 0);
    CHECK(dk_config_scope_allows(&c, "bob", NULL, NULL) == 0);
    CHECK(dk_config_set_option(&c, "require_local_console", "true", oerr,
                               sizeof(oerr)) == 0);
    CHECK(dk_config_scope_allows(&c, "bob", "gdm-password", NULL) == 1);
    CHECK(dk_config_scope_allows(&c, "bob", "gdm-password", "") == 1);
    CHECK(dk_config_scope_allows(&c, "bob", "gdm-password", "10.0.0.5") == 0);
    CHECK(dk_config_set_option(&c, "allowed_users", "", oerr,
                               sizeof(oerr)) == 0);
    CHECK(dk_config_set_option(&c, "allowed_services", "", oerr,
                               sizeof(oerr)) == 0);
    CHECK(dk_config_scope_allows(&c, "carol", "sshd", "10.0.0.5") == 0);
}

int main(void)
{
    test_defaults();
    test_valid_file();
    test_invalid_file();
    test_untrusted_config_file();
    test_scope_policy();
    test_prompt_option();
    return TEST_SUMMARY();
}
