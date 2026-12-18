# pam_deskknock

<!--<p align="center">
  <img src="docs/screenshot.png?v=4" alt="DeskKnock Android app" width="640">
</p>
-->

<table align="center" cellpadding="18" cellspacing="0">
  <tr>
    <td align="center"><img src="docs/screenshots/main-listening.png" width="220" alt="Listening"><br><sub>Listening</sub></td>
    <td align="center"><img src="docs/screenshots/advanced-open.png" width="220" alt="Advanced expanded"><br><sub>Advanced expanded</sub></td>
  </tr>
</table>

`pam_deskknock` is a local-first Linux PAM authentication module that unlocks a
desktop by proving **physical co-presence** with an Android phone resting on
the same desk. No Bluetooth pairing, cloud service, or push notifications are
involved: both devices independently time 4–5 taps on a modifier key
(`KEY_RIGHTCTRL` by default) and the phone signs the timing with a
hardware-backed Android Keystore key.

- **Linux** passively reads exact keydown timestamps from `/dev/input/event*`
  via `evdev` (never grabbing the device, so normal typing and the lockscreen
  are unaffected).
- **Android** receives a UDP challenge, samples the hardware accelerometer
  at 400 Hz for the capture window, detects desk impacts with a gravity-removed
  high-pass and non-maximum-suppression onset detector, and returns relative
  tap deltas signed with ECDSA P-256.
- **Linux** verifies the pinned public key, the one-time nonce, at least 4
  taps, exact tap count, and every relative interval within ±15 ms. On any
  failure it returns `PAM_AUTH_ERR` or `PAM_IGNORE` so PAM falls through to
  `pam_unix.so`.

The full wire format and signing rules are in
[`docs/protocol.md`](docs/protocol.md).

## Authentication flow

1. `pam_sm_authenticate()` generates a 32-byte CSPRNG nonce and sends a UDP
   challenge to the phone's LAN IP (default port `47653`).
2. For the 3.5 s capture window (both sides), Linux records `EV_KEY` press
   events for the configured key and normalizes them to relative milliseconds
   `[0, d1, d2, ...]`; Android records Z-axis vibration peaks and computes the
   same relative delta vector.
3. Android signs the canonical binary payload
   `"pam_deskknock/v1\n" || nonce || uint8 count || uint32_be deltas[]` using
   `SHA256withECDSA` with a P-256 key in Android Keystore (StrongBox where
   available) and replies over UDP.
4. Linux checks the nonce (constant-time), verifies the DER signature against
   the pinned public key, requires 4..`max_taps` Linux taps, and compares every
   interval within `tolerance_ms` (default ±15 ms, inclusive). The phone may
   report up to `max_extra_taps` (default 2) additional ring/bounce events; in
   that case Linux searches for an ordered subset of phone events of the same
   count as the Linux taps whose intervals all match within tolerance. Press
   `Esc` during the capture window to cancel immediately and fall through to
   the password prompt; pressing any other key as the first key of a capture
   also cancels (e.g. starting to type the password falls back immediately).
5. On success PAM returns `PAM_SUCCESS`; only a validly signed response that
   fails tap verification returns `PAM_AUTH_ERR`. Timeouts, unavailable
   phone/config errors, remote error packets, and malformed/forged/bad-signature
   packets return `PAM_IGNORE` (unauthenticated network packets never abort a
   valid attempt or count as proof failures).

## Repository layout

```
include/deskknock/      Public headers (protocol, config, crypto, capture, session)
src/                   C implementation:
  base64.c json.c      Strict canonical base64 and minimal RFC 8259 JSON parser
  pair.c               QR pairing payload and signed phone-response verification
  protocol.c           Challenge/response/error packets, canonical payload, tap matching
  config.c             /etc/pam_deskknock.conf parser and validation
  crypto.c             OpenSSL EVP P-256 key loading, ECDSA sign/verify
  capture.c            evdev scanning, EVIOCSCLOCKID, tap timestamp capture
  session.c            UDP challenge/capture/verify state machine
  pam_deskknock.c       PAM entry points (pam_sm_authenticate, pam_sm_setcred)
tools/
  deskknock_keygen.c    P-256 keygen for the simulator/tests
  deskknock_sim_phone.c Pocket phone simulator (replays given deltas and signs)
  deskknock_auth.c      Standalone one-shot diagnostic session (no PAM/sudo needed)
  deskknock_setup.c     ncurses setup wizard: preflight, phone/key dialogs,
                       options menu, live-test progress, PAM diff preview,
                       apply/backup/restore (line fallback for non-TTY/--no-tui)
tests/                 9 C test binaries (json, base64, protocol, config, crypto,
                       capture, loopback session engine, PAM module dlopen,
                       pairing protocol)
android/               Kotlin Android companion app (Gradle project; ZXing core
                       used only for QR scanning)
etc/                   Example pam_deskknock.conf and PAM stack snippet
docs/protocol.md       Complete wire protocol and timing algorithm specification
```

## Requirements

**Linux side**

- C11 compiler and `make`, `pkg-config`
- OpenSSL 3+ development headers (`openssl/evp.h`, `openssl/core_names.h`)
- PAM development headers (`security/pam_modules.h`)
- Linux evdev headers (`linux/input.h`)
- ncursesw development headers/libraries for the `deskknock-setup` TUI
  (`pkg-config ncursesw`; falls back to plain line mode without a TTY or with
  `--no-tui`)
- `libqrencode` development headers/library for `deskknock-setup pair`
  (QR pairing; optional, the rest of the tool works without it)

**Android side**

- Android Studio or Android SDK + Gradle, JDK 17+ (built here with Gradle 8.13,
  AGP 8.7.3, Kotlin 2.0.21, compileSdk 35, minSdk 26)
- Device with an accelerometer exposing `TYPE_LINEAR_ACCELERATION`

## Build and test (Linux)

```sh
make                       # libdeskknock.a, pam_deskknock.so, keygen, sim-phone, auth, setup
make test                  # 9 C test binaries (952 checks) + setup fixture & PTY TUI tests
```

No root privileges are needed to build or run the tests. The session test
spins up a loopback fake phone, injects evdev events through a pipe, and covers
success, ±15 ms boundary, 16 ms mismatch, count mismatch, too few/many taps,
bad signature, wrong key, wrong nonce, malformed packets, remote error,
retransmission, timeout, and closed-port ICMP handling.

## Install and integrate with PAM

```sh
sudo make install
# If your distro keeps PAM modules elsewhere:
#   Debian/Ubuntu: sudo make install PAM_MODDIR=/lib/x86_64-linux-gnu/security
#   Arch/Fedora:   default /usr/lib/security
```

`make install` installs `pam_deskknock.so`, the CLI tools (`deskknock-auth`,
`deskknock-keygen`, `deskknock-sim-phone`, `deskknock-setup`), and copies the
example config to `/etc/pam_deskknock.conf` only if it does not already exist.
The config contains the pinned public key and is installed mode `0640`; keep
it readable only by root (PAM modules usually run as root or setuid-root).

Edit `/etc/pam_deskknock.conf` (see
[`etc/pam_deskknock.conf.example`](etc/pam_deskknock.conf.example)) and add the
module to your PAM auth stack, immediately before `pam_unix.so`:

```
auth [success=1 default=ignore] pam_deskknock.so conf=/etc/pam_deskknock.conf
auth required pam_unix.so try_first_pass nullok
```

See [`etc/pam.d/pam_deskknock.example`](etc/pam.d/pam_deskknock.example). On
success DeskKnock skips the next module; on any failure/ignore PAM continues to
`pam_unix.so`, so password unlock remains the fallback. The module itself does
not need to be run as the user in the `input` group when loaded by a setuid
root PAM service (login/greeter/sudo); if your service runs as the user, add
that user to `input` or install a udev rule granting read access to
`/dev/input/event*`.

PAM arguments supported by `pam_deskknock.so`:

- `conf=/path/to/file` — override config path (default `/etc/pam_deskknock.conf`)
- `debug` — verbose logging to syslog (`LOG_AUTHPRIV`)
- `key=value` — override any configuration option (for example `window_ms=2500`)

## Android companion app

The app lives in [`android/`](android/). It uses framework APIs plus
`com.google.zxing:core` for QR scanning (no AndroidX or other runtime
dependencies):

- `DeskKnockCrypto.kt` — generates/stores a non-exportable ECDSA P-256 key in
  Android Keystore (StrongBox where available, TEE/software fallback), exports
  the SPKI public key as base64/PEM, signs canonical payloads with
  `SHA256withECDSA`. The key is not user-authentication-bound so the phone can
  answer while locked; only this app's foreground service uses it.
- `RawImpactDetector.kt` — primary detector: samples the hardware
  accelerometer at **400 Hz**, removes gravity with a 100 ms EMA high-pass,
  finds |residual| extrema above 0.8 m/s², applies 130 ms non-maximum
  suppression to keep the strongest impact per tap (rejecting ring/bounces),
  and backdates each impact to its burst onset (first sample in the previous
  40 ms above 30% of the peak).
- `TapDetector.kt` — fallback envelope onset detector used only when a device
  lacks a raw accelerometer (15 ms RMS envelope, 0.03 m/s² floor, 1.5× rise
  ratio, 140 ms refractory).
- `Protocol.kt` — strict v1 challenge parsing (canonical base64 nonce, window
  clamped to 500..5000 ms), canonical signed payload builder, response/error
  JSON builders, and QR pairing parsing/payload/response builders.
- `ChallengeServer.kt` — UDP listener on `0.0.0.0:47653`; one capture at a
  time, duplicate-nonce deduplication and 10 s cached-response resend, sensor
  registration on a `HandlerThread`, error replies for `too_few_taps`,
  `sensor_unavailable`, `busy`, `internal_error`. Captures are rate-limited
  (per source and globally, with a post-capture gap). Listening requires at
  least one paired/allowed Linux host IP (pairing adds it; comma-separated
  list in Advanced); with an empty list the listener refuses to start and
  rejects challenges.
- `DeskKnockService.kt` — foreground service (`connectedDevice` type) with a
  partial wake lock so the listener and sensor work while the screen is locked;
  notification has a Stop action. Starting the listener persists an auto-start
  preference; explicit Stop clears it.
- `BootReceiver.kt` — restarts the foreground listener after
  `BOOT_COMPLETED` or app update when auto-start was enabled.
- `MdnsAdvertiser.kt` — advertises the listener via Android NSD/mDNS as
  `_deskknock._udp` with TXT records `v=1`, `model=<device>`, and
  `pub=<base64 SPKI public key>` (held together with a Wi-Fi multicast lock)
  so the Linux setup wizard can discover the phone and its key automatically.
  If you generate a new key, Stop and Start listening again to re-advertise it.
- `MainActivity.kt` — programmatic setup UI: start/stop listener, phone LAN IP
  display, and **Pair with Linux** QR scanning as the primary action. The
  public key, fingerprint, Copy key / Copy config snippet buttons, key
  regeneration, and multi-host Linux IP allowlist live in a collapsed
  **Advanced** section.
- `QrScanActivity.kt` — one-time camera QR scanner (Camera2 + ZXing core) used
  to import a Linux pairing QR and send back the signed pairing response.

Build it with the Android SDK:

```sh
cd android
# Either export ANDROID_HOME=/path/to/Android/Sdk or create local.properties
# containing sdk.dir=/path/to/Android/Sdk (gitignored).
./gradlew assembleDebug          # or open the folder in Android Studio
./gradlew testDebugUnitTest      # JUnit tests for TapDetector + RawImpactDetector (10 tests)
adb install -r app/build/outputs/apk/debug/app-debug.apk
```

A debug APK built during this session is at `dist/DeskKnock-debug.apk`.

## Pairing walkthrough

1. Install and open the DeskKnock Android app. It generates a P-256 key in
   Android Keystore. The main screen prioritises **Pair with Linux**; the
   public key, fingerprint, **Copy config**, **New key**, and allowlist
   controls are under **Advanced ▾**.
2. Connect the phone to the same LAN as the desktop. Note the phone's LAN IP
   shown in the app (use a DHCP reservation or static IP so it does not change).
3. **Pair via QR (recommended):** on the Linux machine run
   `sudo deskknock-setup pair` (add `--conf FILE` for a non-default config;
   it shows a one-time QR and waits). In the app tap **Pair with Linux** and
   scan the QR, then confirm. The phone signs the pairing nonce with its
   Keystore key, the Linux tool verifies it, prints/writes `phone_ip`,
   `phone_port`, and `public_key_b64` to `/etc/pam_deskknock.conf`, and the
   phone adds the Linux host IP to its allowed-peer list and starts the
   listener automatically if it was not already running. If the config file
   already exists, `--pair` backs it up under the backup directory before
   overwriting it.
   Alternatively, open **Advanced ▾** in the app, tap **Copy config**, and
   paste the snippet into `/etc/pam_deskknock.conf` manually. If you use mDNS
   discovery, compare the key fingerprint shown by the wizard with the
   fingerprint in the app's pairing dialog or Advanced section and confirm
   only if they match exactly. On a shared LAN, also set the Linux host IP(s)
   as the allowed peers in the app (QR pairing adds the Linux IP
   automatically).
   **Firewall note for QR pairing:** the phone sends an unsolicited inbound UDP
   packet to the Linux pairing port (unlike normal authentication, where Linux
   initiates outbound UDP and the reply is conntrack-allowed). If a host
   firewall is enabled, allow the pairing port from the LAN, e.g.
   `sudo ufw allow from 192.168.178.0/24 to any port 47654 proto udp` followed
   by `sudo ufw reload` (ufw may not apply a new rule to the active ruleset
   until reloaded); remove the temporary rule afterwards if desired. The
   pairing port defaults to UDP 47654 and can be changed with `--pair-port`.
4. Pairing starts the listener automatically. Otherwise tap **Start** (only
   possible after a Linux host is paired/allowed). Keep the notification
   service running; disable battery optimization for DeskKnock if your phone
   aggressively kills background apps. The phone can be locked and resting on
   the desk.
5. Install the PAM module and add the stack line shown above for your login
   manager/lockscreen.
6. Lock the desktop, press `Right Ctrl` 4–5 times at a steady rhythm on the
   desk, and the unlock should complete with `pam_deskknock`; if the phone is
   unreachable or timing does not match, PAM falls through to the normal
   password prompt.

Firewall notes: the phone must accept inbound UDP 47653 on the LAN; Linux only
needs outbound UDP to the phone and accepts the reply on its ephemeral source
port.

## Configuration reference

Options are `key = value` lines; `#` starts a comment, unknown keys are
rejected, and invalid values fail closed (the module falls back to password).


| Key                 | Default              | Meaning                                                                                        |
| ------------------- | -------------------- | ---------------------------------------------------------------------------------------------- |
| `phone_ip`          | (required)           | Numeric IPv4 or IPv6 address of the phone.                                                     |
| `phone_port`        | `47653`              | UDP port the phone listens on.                                                                 |
| `public_key_file`   | —                   | PEM public key path (regular root-owned file, no symlink, not group/other-writable). Set exactly one of this or `public_key_b64`. |
| `public_key_b64`    | —                   | Base64 SPKI DER public key (as exported by the app).                                           |
| `window_ms`         | `3500`               | Capture window in ms (500..5000 on both Linux and Android).                                    |
| `tolerance_ms`      | `15`                 | Inclusive max difference per relative tap interval.                                            |
| `min_taps`          | `4`                  | Minimum accepted taps (4..16).                                                                 |
| `max_taps`          | `8`                  | Maximum accepted taps (`min_taps`..16).                                                        |
| `response_grace_ms` | `1500`               | Extra wait for the signed reply after the window.                                              |
| `retransmit_ms`     | `400`                | Challenge retransmission interval inside the window.                                           |
| `retries`           | `2`                  | Max retransmissions (0..5).                                                                    |
| `max_extra_taps`    | `2`                  | Max extra phone-side ring events tolerated by interval subsequence matching (0..4).            |
| `key_code`          | `KEY_RIGHTCTRL` (97) | Numeric Linux key code or common `KEY_*` name (`KEY_LEFTCTRL`, `KEY_RIGHTALT`, `KEY_F12`, …). |
| `prompt`            | `🧐 Knock, Knock Who's There?` | Text shown in the PAM prompt during capture (non-empty, no `#` or control characters).              |
| `allowed_users`     | (any)                | Comma/space-separated PAM usernames allowed to use DeskKnock (optional scope policy).          |
| `allowed_services`  | `sudo`               | Comma/space-separated PAM service names allowed to use DeskKnock; `*` means any service.       |
| `require_local_console` | `false`          | Reject PAM requests with a non-empty `PAM_RHOST` (e.g. SSH); local requests pass.             |
| `debug`             | `false`              | Verbose logging (includes actual PAM user/service/RHOST for policy setup).                     |

## Console setup wizard on a new machine

`deskknock-setup` automates the manual setup steps on a fresh machine:

```sh
sudo make install                 # installs deskknock-setup in /usr/bin too
sudo deskknock-setup               # ncurses TUI wizard
```

The interactive TUI (ncursesw; automatically used on a TTY, with a plain
line-based fallback for pipes or `--no-tui`) provides:

- Framed panels, a 7-step progress tracker in the header, and a color theme
  (respects `NO_COLOR`; falls back to bold/reverse).
- Preflight screen with colored `[OK]/[WARN]` checks.
- Boxed input dialogs for phone IP and public key with cursor editing, horizontal
  scrolling, help text, and character count.
- Advanced options menu with highlighted selection bars and scrollbar,
  including PAM scope policy (`allowed_users`, `allowed_services` via checkbox
  lists of detected users/PAM services, and `require_local_console`).
- Live tap-test dashboard with a CAPTURING/WAITING/DONE badge, pulsing tap
  prompt, animated progress bar, countdown, spinner while awaiting the phone,
  attempt number, and result deltas. Step 5 loops after every attempt: on PASS
  you can choose "Test again (practice)" or "Continue to PAM setup" (plus
  Adjust tolerance/Cancel); on FAIL you get Retry / Adjust tolerance /
  Continue without a passing test / Cancel.
- Scrollable, colorized PAM diff preview with scroll percentage and styled
  Yes/No buttons.
- Final summary with config path, PAM path, backup path, rollback command.

The wizard validates the P-256 key using the same crypto code as the module
and only applies changes after confirmation.

It creates timestamped backups under `/var/lib/deskknock/backups/` and records
the latest one in `LATEST`. Other modes:

```sh
deskknock-setup status                          # module/config/PAM/backup state
deskknock-setup pair                            # QR pairing with the phone (recommended)
deskknock-setup discover                        # list phones advertised via mDNS
deskknock-setup test --conf /etc/pam_deskknock.conf
deskknock-setup try --phone-ip 192.168.1.50 --public-key-b64 '...'  # repeat live tap tests until Esc
sudo deskknock-setup restore                    # restore latest PAM + config backup
deskknock-setup --dry-run --skip-test --force \
    --phone-ip 192.168.1.50 --public-key-b64 '...' \
    --conf /tmp/test.conf --pam-auth /tmp/pam-auth --backup-dir /tmp/backups
```

Flags for unattended use: `--yes --skip-test --force`, `--conf`, `--pam-auth`,
`--backup-dir`, `--phone-ip`, `--phone-port`, `--public-key-b64`,
`--public-key-file`, `--window-ms`, `--tolerance-ms`, `--min-taps`,
`--max-taps`, `--max-extra-taps`, `--key-code`, `--dry-run`,
`--no-discover`, `--no-tui`, `--pair-ip`, `--pair-port`, `--pair-timeout`,
`--allowed-users`, `--allowed-services`, `--require-local-console`. The `--pair` mode
shows a one-time QR for the app's **Pair with Linux** scanner and verifies the
phone's signed pairing response (use `--yes` to write the resulting config
without prompting). The `--try` mode runs one live tap test using the
existing config (if readable) plus any CLI overrides, without reading PAM or
writing config/PAM/backups, so a key/phone pairing can be tried first; it keeps
repeating attempts until you press `Esc` during a capture (TUI shows each
result briefly before the next attempt); it stops automatically if the phone
reports `rate_limited` (after 6 captures/minute from one host). The `discover` mode prints discovered
phones (name, IP:port, model, whether a public key is available) and exits.

The PAM planner inserts the DeskKnock line before `pam_unix.so`, computes the
`success=N` skip count from the existing `pam_unix` control (including
faillock `authfail`), and bumps any earlier auth line whose `success` jump
spans the insertion point (e.g. `pam_systemd_home`). It handles Arch/Fedora
`system-auth` and Debian/Ubuntu `common-auth` layouts, resolves symlinked PAM
files, is idempotent, and restores byte-identical backups. `make test` runs
fixture-based tests for both layouts, dry-run, rerun, rollback, interactive
mode and status.

## Testing without a phone (simulator)

`deskknock-keygen` creates a P-256 key pair for the simulator/tests. In
production the private key never leaves Android Keystore.

```sh
./build/deskknock-keygen --private ./sim_private.pem --public ./sim_public.pem
# In /etc/pam_deskknock.conf (or a copy passed with conf=):
#   phone_ip = 127.0.0.1
#   phone_port = 47653
#   public_key_file = /absolute/path/to/sim_public.pem

./build/deskknock-sim-phone --key ./sim_private.pem \
    --deltas 0,200,420,650 --port 47653
```

For a real-device diagnostic without installing into PAM, use
`./build/deskknock-auth --conf /path/to/config` (users in the `input` group can
read evdev). It runs one session and prints both delta vectors and the verdict.
A live config with the paired phone's IP and public key prepared during this
session is at `dist/deskknock-live.conf`.

The simulator does not sense taps; after the challenge's `window_ms` it signs
the deltas given on the command line, mimicking an Android phone. Tap Right
Ctrl with those intervals (or set `--deltas` to your rhythm) to exercise the
full PAM path. `--jitter-ms N` adds random per-interval jitter to test
tolerance boundaries, and `--once` exits after one reply. The simulator is
also useful for a firewall/packet-path check before relying on the phone.

## Security notes and limitations

- **Replay protection:** every attempt uses a fresh 32-byte `RAND_bytes` nonce;
  the nonce is inside the signed payload and compared in constant time.
- **Authentication:** ECDSA P-256 / SHA-256 with a pinned public key. Non-P-256
  keys and malformed DER signatures are rejected. The app shows the key
  fingerprint (first 128 bits of SHA-256 of the SPKI DER); `deskknock-setup`
  shows the same fingerprint and requires explicit confirmation before pinning
  a key discovered via mDNS.
- **QR pairing (recommended):** `deskknock-setup pair` displays a
  short-lived random pairing nonce in a QR code. The app replies with its
  public key and an ECDSA signature over
  `"deskknock-pair/v1\n" || nonce || SPKI DER`; Linux verifies that signature
  before pinning the key, so a spoofed mDNS advertisement cannot substitute a
  different key. The QR contains no long-term secret and the nonce is
  single-use/times out.
- **Co-presence is probabilistic:** any phone with the key that senses a
  matching vibration sequence can sign; the ±15 ms tolerance is the security
  parameter separating a remote attacker from a phone on the same desk.
- **UDP challenge is unauthenticated:** a LAN attacker can make the phone
  send challenges, make the phone sample the sensor, and obtain signatures for
  nonce/timing pairs the phone actually detects (rate-limited, one capture at a
  time, window capped at 5 s). It cannot forge a signature for arbitrary deltas,
  and the Linux module ignores responses with unknown nonces or invalid
  signatures. Restrict the phone's UDP port to the LAN and set the allowed
  Linux host IP in the app on shared networks.
- **Private key:** generated inside Android Keystore (StrongBox where
  available), non-exportable, not user-auth-bound so locked-phone replies work.
  This is a deliberate tradeoff: anyone who gets the phone (even while it is
  locked) can have the running service sign captured tap timing, and any
  allowed LAN host can trigger a capture. Anyone with the unlocked phone and
  the app can answer challenges by design. If that risk is unacceptable, do
  not run the listener while unattended or bind the key to user authentication
  (`setUserAuthenticationRequired(true)`) and accept that the phone must be
  unlocked to unlock the desktop.
- **PAM account/service scope:** by default the module authenticates physical
  co-presence only and applies to whichever account/service uses the stack.
  Optional config options restrict it: `allowed_users`, `allowed_services`
  (default `sudo`; use `*` to allow any service), and `require_local_console`
  (rejects any request with a non-empty `PAM_RHOST`, e.g. SSH). A scope mismatch returns `PAM_IGNORE` so the password stack still
  runs; enable `debug = true` to log the actual user/service/RHOST while
  configuring the lists. A successful proof still authenticates whichever
  allowed account is being asked about, so use one phone/key per user or only
  allow one account on a shared machine.
- **No input grabbing:** the module opens evdev devices read-only without
  `EVIOCGRAB`, so typing, lockscreen input, and other applications are
  unaffected.
- **Extra phone events:** the phone may report up to `max_extra_taps` (default
  2) extra ring events; Linux still requires every one of its own tap
  intervals to match selected phone events within the tolerance. Set
  `max_extra_taps = 0` for strict equal-count matching.
- **Config/key file integrity:** the PAM module opens `/etc/pam_deskknock.conf`
  and any `public_key_file` with `O_NOFOLLOW`, requires a regular file owned by
  root (or the invoking user when not running as root), and rejects
  group/other-writable files. `deskknock-setup` applies the same check and
  refuses user-writable key paths when run as root; prefer `public_key_b64` or
  a root-owned PEM file under `/etc`.
- **Validated backups/restore:** `deskknock-setup restore` refuses backup
  directories or files that are symlinks, not owned by root (or the invoking
  user), or group/other-writable, and ignores untrusted paths/ownership/modes
  from backup metadata. Root restores are limited to `/etc/pam.d/*` PAM files
  and `/etc/pam_deskknock.conf` unless the exact custom paths are passed with
  `--pam-auth`/`--conf`; restored modes have setuid/setgid/write bits stripped
  and root restores force root ownership.
- **Fallback:** do not make `pam_deskknock` `required` if you want password
  fallback; use the `[success=1 default=ignore]` stack line shown above.
- **Clock sync:** not needed; only relative intervals on each device are
  compared.

## AI usage disclaimer

Parts of this project (code, tests, documentation, and UI review) were created
or refined with the help of AI coding assistants. AI-generated output can
contain mistakes or security issues, so review the source and test it in your
own environment before relying on it. This project is provided as-is, without
warranty; use it at your own risk.

## Troubleshooting

- **Always falls back to password / timeout:** verify phone IP/port, that the
  app says “Listening”, Wi-Fi is on and on the same subnet, and the phone
  firewall allows UDP 47653. Enable `debug` in the config and check
  `journalctl -t pam_deskknock` / `/var/log/auth.log` (LOG_AUTHPRIV).
- **`no /dev/input/event* device supports key_code`:** ensure the keyboard
  exposes `KEY_RIGHTCTRL` and the PAM process can read the event device
  (usually root/setuid root; add the service user to the `input` group if
  needed). Test with `evtest` or `sudo evtest`.
- **Tap mismatch / too few taps:** tap firmly 4–5 times at ~200 ms intervals;
  soft desks or thick cases attenuate vibration. The phone must lie flat on the
  same desk surface as the keyboard. `tolerance_ms` and `max_extra_taps` are
  configurable if your desk/keyboard coupling is noisier.
- **Phone key changed:** after “New key” in the app, update the Linux config;
  the old key stops working immediately.
- **Android service stops:** disable battery optimization/allow Autostart for
  DeskKnock (especially on MIUI/HyperOS) and keep the ongoing notification;
  Android 13+ requires notification permission to display it, and Android 14+
  uses the `connectedDevice` foreground type. After a reboot the listener
  restarts automatically if it was running when the phone shut down; press
  Stop in the app to disable auto-start.
