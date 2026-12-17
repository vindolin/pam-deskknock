#!/bin/bash
# Fixture-based tests for deskknock-setup (no root required).
set -euo pipefail
cd "$(dirname "$0")/.."

TMP=$(mktemp -d /tmp/deskknock-setup-test.XXXXXX)
trap 'rm -rf "$TMP"' EXIT

fail() { echo "FAIL: $*" >&2; exit 1; }
pass() { echo "ok: $*"; }

# Generate a valid P-256 public key in base64 SPKI form.
./build/deskknock-keygen --private "$TMP/priv.pem" --public "$TMP/pub.pem" > "$TMP/keygen.out"
PUB=$(sed -n 's/^public_key_b64 = //p' "$TMP/keygen.out" | head -1)
[ -n "$PUB" ] || fail "could not parse generated public key"

make_fixture_arch() {
    cat > "$1" <<'EOP'
#%PAM-1.0

auth       required                    pam_faillock.so      preauth
-auth      [success=2 default=ignore]  pam_systemd_home.so
auth       [success=1 default=bad]     pam_unix.so          try_first_pass nullok
auth       [default=die]               pam_faillock.so      authfail
auth       optional                    pam_permit.so
auth       required                    pam_env.so
auth       required                    pam_faillock.so      authsucc

account    required                    pam_unix.so
EOP
}

# --- 1. Arch-style PAM apply, idempotency, restore ---
PAM1="$TMP/system-auth"
CONF1="$TMP/pam_deskknock.conf"
BK1="$TMP/backups"
make_fixture_arch "$PAM1"
cp "$PAM1" "$TMP/system-auth.orig"

./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-b64 "$PUB" \
    --conf "$CONF1" --pam-auth "$PAM1" --backup-dir "$BK1" > "$TMP/apply1.out"
grep -q 'pam_deskknock.so' "$PAM1" || fail "PAM fixture not patched"
grep -q '\[success=2 default=ignore\]  pam_deskknock.so' "$PAM1" || fail "desk skip count wrong"
grep -q '\-auth      \[success=3 default=ignore\]  pam_systemd_home.so' "$PAM1" || fail "systemd_home skip count not bumped"
[ "$(grep -c pam_deskknock.so "$PAM1")" -eq 1 ] || fail "duplicate deskknock line"
grep -q 'phone_ip = 127.0.0.1' "$CONF1" || fail "config missing phone_ip"
grep -q 'max_extra_taps = 2' "$CONF1" || fail "config missing max_extra_taps"
[ "$(stat -c %a "$CONF1")" = "640" ] || fail "config mode is not 0640"
[ -d "$BK1" ] && [ -f "$BK1/LATEST" ] || fail "backup not created"
pass "arch-style apply"

./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-b64 "$PUB" \
    --conf "$CONF1" --pam-auth "$PAM1" --backup-dir "$BK1" > "$TMP/apply2.out"
grep -q 'Already configured; nothing to change' "$TMP/apply2.out" || fail "idempotent rerun did not report no-op"
[ "$(grep -c pam_deskknock.so "$PAM1")" -eq 1 ] || fail "idempotent rerun duplicated line"
pass "idempotent rerun"

./build/deskknock-setup --restore --backup-dir "$BK1" --conf "$CONF1" --pam-auth "$PAM1" > "$TMP/restore.out"
cmp -s "$PAM1" "$TMP/system-auth.orig" || fail "PAM restore not byte-identical"
[ ! -e "$CONF1" ] || fail "config not removed on restore after create"
pass "restore"

# --- 2. Dry run does not modify files ---
PAM2="$TMP/common-auth"
CONF2="$TMP/pam_deskknock2.conf"
BK2="$TMP/backups2"
cp "$PAM1" "$PAM2"
cp "$PAM2" "$TMP/common-auth.orig"
./build/deskknock-setup --yes --skip-test --force --dry-run \
    --phone-ip 127.0.0.1 --public-key-b64 "$PUB" \
    --conf "$CONF2" --pam-auth "$PAM2" --backup-dir "$BK2" > "$TMP/dry.out"
cmp -s "$PAM2" "$TMP/common-auth.orig" || fail "dry run modified PAM file"
[ ! -e "$CONF2" ] || fail "dry run wrote config"
pass "dry run"

# --- 3. Debian-style common-auth skip logic ---
cat > "$PAM2" <<'EOP'
#%PAM-1.0
auth    [success=1 default=ignore]  pam_unix.so nullok
auth    requisite                   pam_deny.so
auth    required                    pam_permit.so
EOP
cp "$PAM2" "$TMP/common-auth.orig"
./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-b64 "$PUB" \
    --conf "$CONF2" --pam-auth "$PAM2" --backup-dir "$BK2" > "$TMP/debian.out"
grep -Eq '^auth[[:space:]]+\[success=2 default=ignore\][[:space:]]+pam_deskknock\.so' "$PAM2" || fail "debian-style desk skip count wrong"
head -1 "$PAM2" >/dev/null
# desk line must precede pam_unix
awk '/pam_deskknock.so/{d=NR} /pam_unix.so/{u=NR} END{exit !(d && u && d<u)}' "$PAM2" || fail "desk line not before pam_unix"
./build/deskknock-setup --restore --backup-dir "$BK2" --conf "$CONF2" --pam-auth "$PAM2" > /dev/null
cmp -s "$PAM2" "$TMP/common-auth.orig" || fail "debian restore failed"
pass "debian-style skip logic + restore"

# --- 4. Interactive line wizard with piped input ---
PAM3="$TMP/login-auth"
CONF3="$TMP/interactive.conf"
BK3="$TMP/backups3"
make_fixture_arch "$PAM3"
cp "$PAM3" "$TMP/login-auth.orig"
printf '127.0.0.1\n%s\nn\ny\n' "$PUB" | \
    ./build/deskknock-setup --skip-test --force \
    --conf "$CONF3" --pam-auth "$PAM3" --backup-dir "$BK3" > "$TMP/interactive.out"
grep -q 'pam_deskknock.so' "$PAM3" || fail "interactive wizard did not patch PAM"
grep -q 'phone_ip = 127.0.0.1' "$CONF3" || fail "interactive wizard did not write config"
pass "interactive wizard"

# --- 5. Invalid key is rejected ---
if ./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-b64 'AAAA' \
    --conf "$TMP/bad.conf" --pam-auth "$PAM3" --backup-dir "$BK3" \
    > "$TMP/bad.out" 2>&1; then
    fail "invalid public key was accepted"
fi
grep -q 'Public key error' "$TMP/bad.out" || fail "invalid key error message missing"
pass "invalid key rejected"

# --- 6. status command ---
./build/deskknock-setup --status --conf "$CONF3" --pam-auth "$PAM3" \
    --backup-dir "$BK3" > "$TMP/status.out"
grep -q 'phone:  127.0.0.1' "$TMP/status.out" || fail "status missing phone info"
grep -q 'pam_deskknock configured' "$TMP/status.out" || fail "status missing PAM state"
pass "status"

# --- 7. mDNS discovery CLI with a fake avahi-browse ---
mkdir -p "$TMP/fakebin"
cat > "$TMP/fakebin/avahi-browse" <<EOS
#!/bin/sh
cat <<'EOP'
+;eth0;IPv4;DeskKnock;_deskknock._udp;local
=;eth0;IPv4;DeskKnock;_deskknock._udp;local;android.local;192.168.178.176;47653;"v=1" "pub=${PUB}" "model=23117RA68G"
=;eth0;IPv6;DeskKnock;_deskknock._udp;local;android.local;fe80::1;47653;"v=1" "pub=${PUB}" "model=23117RA68G"
EOP
EOS
chmod +x "$TMP/fakebin/avahi-browse"
PATH="$TMP/fakebin:$PATH" ./build/deskknock-setup --discover > "$TMP/discover.out"
grep -q 'DeskKnock — 192.168.178.176:47653 (23117RA68G) \[public key available\]' "$TMP/discover.out" || fail "discover output missing phone"
[ "$(grep -c '^  [0-9])' "$TMP/discover.out")" -eq 1 ] || fail "IPv6 duplicate was not filtered"
pass "mDNS discovery CLI"

# --- 8. Unsafe backup directories are rejected ---
PAM4="$TMP/unsafe-auth"
CONF4="$TMP/unsafe.conf"
cp "$PAM1" "$PAM4"
cp "$PAM4" "$TMP/unsafe-auth.orig"
ln -s "$TMP" "$TMP/link-backups"
if ./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-b64 "$PUB" \
    --conf "$CONF4" --pam-auth "$PAM4" --backup-dir "$TMP/link-backups" \
    > "$TMP/unsafe1.out" 2>&1; then
    fail "symlinked backup dir was accepted"
fi
cmp -s "$PAM4" "$TMP/unsafe-auth.orig" || fail "PAM modified despite unsafe backup dir"
mkdir -p "$TMP/open-backups"
chmod 0777 "$TMP/open-backups"
if ./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-b64 "$PUB" \
    --conf "$CONF4" --pam-auth "$PAM4" --backup-dir "$TMP/open-backups" \
    > "$TMP/unsafe2.out" 2>&1; then
    fail "world-writable backup dir was accepted"
fi
chmod 0700 "$TMP/open-backups"
pass "unsafe backup dirs rejected"

# --- 9. Crafted restore metadata cannot target arbitrary files ---
EVILBK="$TMP/evil-backups"
EVILPAM="$TMP/victim-pam"
EVILCONF="$TMP/victim-conf"
mkdir -p "$EVILBK/20260101-000000"
printf 'EVIL PAM\n' > "$EVILBK/20260101-000000/pam.bak"
printf 'EVIL CONF\n' > "$EVILBK/20260101-000000/config.bak"
cat > "$EVILBK/20260101-000000/meta" <<EOF
pam_path=$EVILPAM
pam_existed=1
pam_mode=04755
pam_uid=0
pam_gid=0
config_path=$EVILCONF
config_existed=1
config_mode=0644
config_uid=0
config_gid=0
EOF
echo 20260101-000000 > "$EVILBK/LATEST"
printf 'before-pam\n' > "$EVILPAM"
printf 'before-conf\n' > "$EVILCONF"
if ./build/deskknock-setup --restore --backup-dir "$EVILBK" > "$TMP/evil.out" 2>&1; then
    fail "crafted restore metadata was accepted"
fi
grep -q 'before-pam' "$EVILPAM" || fail "crafted restore overwrote PAM target"
grep -q 'before-conf' "$EVILCONF" || fail "crafted restore overwrote config target"
pass "crafted restore metadata rejected"

# --- 10. Untrusted public_key_file paths are rejected ---
PAM5="$TMP/keypath-auth"
CONF5="$TMP/keypath.conf"
cp "$PAM1" "$PAM5"
cp "$TMP/pub.pem" "$TMP/key-bad.pem"
chmod 0666 "$TMP/key-bad.pem"
if ./build/deskknock-setup --yes --skip-test --force \
    --phone-ip 127.0.0.1 --public-key-file "$TMP/key-bad.pem" \
    --conf "$CONF5" --pam-auth "$PAM5" --backup-dir "$TMP/keypath-backups" \
    > "$TMP/keybad.out" 2>&1; then
    fail "group/other-writable public key file was accepted"
fi
grep -q 'key file' "$TMP/keybad.out" || fail "missing key file rejection message"
pass "untrusted key path rejected"

# --- 11. --try validates options without requiring an existing config ---
if ./build/deskknock-setup --no-tui --try --conf "$TMP/try-missing.conf" \
    --phone-ip 127.0.0.1 > "$TMP/trybad.out" 2>&1; then
    fail "--try accepted a config with no public key"
fi
grep -q 'set exactly one of public_key_file or public_key_b64' "$TMP/trybad.out" || \
    fail "--try missing config error message not shown"
[ ! -e "$TMP/try-missing.conf" ] || fail "--try created a config file"
pass "--try validates without writing"

# --- 12. --pair times out cleanly without writing config ---
if ./build/deskknock-setup --pair --pair-ip 127.0.0.1 --pair-timeout 1 \
    --conf "$TMP/pair-missing.conf" </dev/null > "$TMP/pair.out" 2>&1; then
    fail "--pair succeeded without a phone"
fi
[ ! -e "$TMP/pair-missing.conf" ] || fail "--pair wrote config on timeout"
pass "--pair timeout handling"

# --- 13. Config-only backup restore (used before --pair overwrites config) ---
CONLY="$TMP/config-only.conf"
CBK="$TMP/config-only-backups"
printf 'old-config\n' > "$CONLY"
mkdir -p "$CBK/20260101-000000"
echo 20260101-000000 > "$CBK/LATEST"
printf 'restored-config\n' > "$CBK/20260101-000000/config.bak"
cat > "$CBK/20260101-000000/meta" <<EOF
pam_path=
pam_existed=0
pam_mode=0644
pam_uid=0
pam_gid=0
config_path=$CONLY
config_existed=1
config_mode=0640
config_uid=0
config_gid=0
EOF
./build/deskknock-setup --restore --backup-dir "$CBK" --conf "$CONLY" \
    > "$TMP/configonly.out" 2>&1
grep -q 'restored-config' "$CONLY" || fail "config-only restore failed"
pass "config-only restore"

# --- 14. ncurses TUI smoke test via PTY ---
DK_TEST_PUB="$PUB" python3 tests/test_setup_tui.py

echo "test_setup: all checks passed"
