#!/usr/bin/env python3
"""PTY smoke tests for the ncurses deskknock-setup UI."""
import fcntl, os, pty, select, shutil, struct, subprocess, sys, tempfile, termios, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "deskknock-setup")
PUB = os.environ.get("DK_TEST_PUB", "")

def make_pty_proc(args, env_extra=None):
    master, slave = pty.openpty()
    fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 30, 110, 0, 0))
    env = os.environ.copy()
    env["TERM"] = "xterm-256color"
    env["LC_ALL"] = "C.UTF-8"
    if env_extra:
        env.update(env_extra)
    p = subprocess.Popen(args, stdin=slave, stdout=slave, stderr=slave,
                         env=env, close_fds=True)
    os.close(slave)
    return p, master

def read_until(master, needle, timeout=5.0):
    needles = [needle] if isinstance(needle, str) else list(needle)
    wanted = [n.encode() for n in needles]
    buf = b""
    end = time.time() + timeout
    while time.time() < end:
        r, _, _ = select.select([master], [], [], 0.1)
        if r:
            try:
                data = os.read(master, 8192)
            except OSError:
                break
            if not data:
                break
            buf += data
            if all(w in buf for w in wanted):
                return buf
    raise AssertionError(f"timed out waiting for {needles!r}; got tail: {buf[-600:]!r}")

def send(master, text):
    os.write(master, text.encode() if isinstance(text, str) else text)
    time.sleep(0.05)

def finish(p, master, timeout=5.0):
    end = time.time() + timeout
    while time.time() < end:
        if p.poll() is not None:
            try:
                os.close(master)
            except OSError:
                pass
            return p.returncode
        time.sleep(0.05)
    p.kill()
    raise AssertionError("process did not exit")

PAM_FIXTURE = ("#%PAM-1.0\n\n"
               "auth required pam_faillock.so preauth\n"
               "-auth [success=2 default=ignore] pam_systemd_home.so\n"
               "auth [success=1 default=bad] pam_unix.so try_first_pass nullok\n"
               "auth [default=die] pam_faillock.so authfail\n"
               "auth optional pam_permit.so\n"
               "auth required pam_env.so\n"
               "auth required pam_faillock.so authsucc\n")

def write_pam_fixture(path):
    with open(path, "w") as f:
        f.write(PAM_FIXTURE)

def main():
    tmp = tempfile.mkdtemp(prefix="dk-tui-")
    try:
        pam = os.path.join(tmp, "system-auth")
        conf = os.path.join(tmp, "pam_deskknock.conf")
        backups = os.path.join(tmp, "backups")
        write_pam_fixture(pam)

        # 1) TUI --status screen + Enter exit
        p, m = make_pty_proc([BIN, "--status", "--conf", conf, "--pam-auth", pam,
                              "--backup-dir", backups])
        out = read_until(m, ("Module:", "Config:"))
        assert b"Module:" in out and b"Config:" in out
        send(m, "\r")
        assert finish(p, m) == 0
        print("ok: TUI status")

        # 2) TUI preflight quit with q
        p, m = make_pty_proc([BIN, "--no-discover", "--conf", conf, "--pam-auth", pam,
                              "--backup-dir", backups, "--force", "--skip-test"])
        read_until(m, "Preflight")
        send(m, "q")
        assert finish(p, m) == 0
        print("ok: TUI preflight quit")

        # 3) Full TUI wizard through apply
        assert PUB, "DK_TEST_PUB not set"
        p, m = make_pty_proc([BIN, "--no-discover", "--conf", conf, "--pam-auth", pam,
                              "--backup-dir", backups, "--force", "--skip-test"])
        read_until(m, "Preflight")
        send(m, "\r")
        read_until(m, "Phone LAN IP")
        send(m, "127.0.0.1\r")
        read_until(m, "PEM file path")
        send(m, PUB + "\r")
        read_until(m, "field to edit")
        send(m, "G")
        send(m, "\r")
        read_until(m, "Tuning:")
        send(m, "\r")
        read_until(m, "auth block changes")
        send(m, "\r")
        read_until(m, "configuration and PAM changes")
        send(m, "y")
        read_until(m, "Rollback:")
        send(m, "\r")
        assert finish(p, m) == 0
        assert os.path.exists(conf), "config not written by TUI wizard"
        with open(conf) as f:
            cfg = f.read()
        assert "phone_ip = 127.0.0.1" in cfg
        with open(pam) as f:
            ptxt = f.read()
        assert "pam_deskknock.so" in ptxt
        print("ok: TUI wizard apply")

        # 4) TUI discovery picks phone + key from fake avahi-browse output
        fakepam = os.path.join(tmp, "mdns-auth")
        fakeconf = os.path.join(tmp, "mdns.conf")
        fakebk = os.path.join(tmp, "mdns-backups")
        write_pam_fixture(fakepam)
        fakebin = os.path.join(tmp, "bin")
        os.makedirs(fakebin, exist_ok=True)
        fake_avahi = os.path.join(fakebin, "avahi-browse")
        with open(fake_avahi, "w") as f:
            f.write("#!/bin/sh\n"
                    "cat <<'EOP'\n"
                    "=;eth0;IPv4;DeskKnock;_deskknock._udp;local;android.local;192.168.178.176;47653;\"v=1\" \"pub=" + PUB + "\" \"model=23117RA68G\"\n"
                    "=;eth0;IPv6;DeskKnock;_deskknock._udp;local;android.local;fe80::1;47653;\"v=1\" \"pub=" + PUB + "\" \"model=23117RA68G\"\n"
                    "EOP\n")
        os.chmod(fake_avahi, 0o755)
        env_extra = {"PATH": fakebin + ":" + os.environ.get("PATH", "")}
        p, m = make_pty_proc([BIN, "--conf", fakeconf, "--pam-auth", fakepam,
                              "--backup-dir", fakebk, "--force", "--skip-test"],
                             env_extra)
        read_until(m, "Preflight")
        send(m, "\r")
        read_until(m, "Enter phone IP manually")
        send(m, "\r")  # first item: discovered phone
        read_until(m, "fingerprint")
        send(m, "y")  # confirm the displayed key fingerprint
        read_until(m, "PEM file path")
        send(m, "\r")  # keep discovered public key
        read_until(m, "field to edit")
        send(m, "G")
        send(m, "\r")
        read_until(m, "Tuning:")
        send(m, "\r")
        read_until(m, "auth block changes")
        send(m, "\r")
        read_until(m, "configuration and PAM changes")
        send(m, "y")
        read_until(m, "Rollback:")
        send(m, "\r")
        assert finish(p, m) == 0
        with open(fakeconf) as f:
            cfgtext = f.read()
        assert "phone_ip = 192.168.178.176" in cfgtext
        assert "public_key_b64 = " + PUB in cfgtext
        with open(fakepam) as f:
            assert "pam_deskknock.so" in f.read()
        print("ok: TUI mDNS discovery picker")

        # 5) --no-tui forces plain output even on a pty
        p, m = make_pty_proc([BIN, "--no-tui", "--status", "--conf", conf,
                              "--pam-auth", pam, "--backup-dir", backups])
        out = read_until(m, "Module:")
        assert b"DeskKnock Setup" not in out and b"\x1b[" not in out
        assert finish(p, m) == 0
        print("ok: --no-tui line fallback")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    main()
