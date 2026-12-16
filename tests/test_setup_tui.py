#!/usr/bin/env python3
"""PTY smoke tests for the ncurses desknock-setup UI."""
import fcntl, os, pty, select, shutil, struct, subprocess, sys, tempfile, termios, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BIN = os.path.join(ROOT, "build", "desknock-setup")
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

def main():
    tmp = tempfile.mkdtemp(prefix="dk-tui-")
    try:
        pam = os.path.join(tmp, "system-auth")
        conf = os.path.join(tmp, "pam_desknock.conf")
        backups = os.path.join(tmp, "backups")
        with open(pam, "w") as f:
            f.write("#%PAM-1.0\n\n"
                    "auth required pam_faillock.so preauth\n"
                    "-auth [success=2 default=ignore] pam_systemd_home.so\n"
                    "auth [success=1 default=bad] pam_unix.so try_first_pass nullok\n"
                    "auth [default=die] pam_faillock.so authfail\n"
                    "auth optional pam_permit.so\n"
                    "auth required pam_env.so\n"
                    "auth required pam_faillock.so authsucc\n")

        # 1) TUI --status screen + Enter exit
        p, m = make_pty_proc([BIN, "--status", "--conf", conf, "--pam-auth", pam,
                              "--backup-dir", backups])
        out = read_until(m, ("Module:", "Config:"))
        assert b"Module:" in out and b"Config:" in out
        send(m, "\r")
        assert finish(p, m) == 0
        print("ok: TUI status")

        # 2) TUI preflight quit with q
        p, m = make_pty_proc([BIN, "--conf", conf, "--pam-auth", pam,
                              "--backup-dir", backups, "--force", "--skip-test"])
        read_until(m, "Preflight")
        send(m, "q")
        assert finish(p, m) == 0
        print("ok: TUI preflight quit")

        # 3) Full TUI wizard through apply
        assert PUB, "DK_TEST_PUB not set"
        p, m = make_pty_proc([BIN, "--conf", conf, "--pam-auth", pam,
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
        assert "pam_desknock.so" in ptxt
        print("ok: TUI wizard apply")

        # 4) --no-tui forces plain output even on a pty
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
