# pam_deskknock wire protocol — version 1

This document is the normative description of the exchange between the Linux
PAM module (`pam_deskknock`) and the Android companion app. The original handoff
sketched the challenge packet; the response, error, and canonical signing
formats below complete that draft.

## Transport

- **UDP over the LAN.** The Android app binds a wildcard UDP socket on port
  **47653** (configurable in code; the Linux side sets `phone_port`).
- Linux opens an ephemeral, connected UDP socket and sends the challenge to
  `phone_ip:phone_port`. The phone replies to the source address and port of
  the challenge datagram.
- Every packet is a single UDP datagram containing UTF-8 JSON, at most
  **1400 bytes** (fits a single Ethernet MTU without IP fragmentation).
- Packets with unknown `v` values are rejected. Unknown extra JSON fields are
  ignored for forward compatibility. Duplicate JSON keys, trailing data, and
  malformed JSON are rejected by the Linux parser.
- All binary fields use standard base64 with `=` padding (no whitespace).
  The Android app and Linux parser both require canonical base64 for the nonce.

## 1. Challenge (Linux → Android)

```json
{"v":1,"type":"challenge","nonce":"<base64 of 32 random bytes>","window_ms":3500}
```

| Field | Type | Rules |
|---|---|---|
| `v` | integer | Must be `1`. |
| `type` | string | Must be `"challenge"`. |
| `nonce` | string | Base64 of exactly 32 bytes from a CSPRNG (`RAND_bytes`). Fresh for every authentication attempt. |
| `window_ms` | integer | Capture window in milliseconds. Linux default `3500` (config validation enforces `500..5000`). The Android app accepts `500..5000` and ignores challenges outside that range; it also rate-limits capture starts per source and globally, enforces a minimum gap between captures, and only accepts challenges from configured allowed Linux host IP(s) (empty list = no paired host, challenges rejected). |

Linux sends the challenge once immediately, then retransmits it at most
`retries` times (default 2) every `retransmit_ms` (default 400 ms) while still
inside the capture window. The phone MUST treat repeated challenges with the
same nonce as the same attempt:

- If a capture for that nonce is already running, ignore the duplicate.
- If a signed response or error for that nonce was produced within the last
  10 seconds, re-send the cached packet immediately (only to allowed sources).
- A challenge with a different nonce while a capture is active receives an
  `error` packet with code `busy` and is not captured (the phone ignores challenges from unlisted/rate-limited sources silently).

## 2. Response (Android → Linux)

```json
{"v":1,"type":"response","nonce":"<same base64 nonce>","deltas_ms":[0,214,431,655],"sig":"<base64 DER ECDSA signature>"}
```

| Field | Type | Rules |
|---|---|---|
| `v` | integer | Must be `1`. |
| `type` | string | Must be `"response"`. |
| `nonce` | string | Base64 of the 32-byte challenge nonce. |
| `deltas_ms` | array of integers | 1..16 entries. Relative tap times in milliseconds, rounded to nearest ms, starting at `0`. Values must be strictly increasing and each at most 600000. |
| `sig` | string | Base64 of the ASN.1 DER-encoded ECDSA signature (P-256 with SHA-256). Maximum accepted decoded length is 128 bytes; typical DER signatures are 70–72 bytes. |

The response is typically ~210–260 bytes, well below the 1400-byte limit.

## 2a. LAN discovery (mDNS / DNS-SD, optional convenience)

The Android app advertises its listener via DNS-SD so a new Linux machine can
find it without manually typing the IP:

- Service type: `_deskknock._udp`
- Instance name: `DeskKnock` (Android may append a suffix on conflict)
- Port: the listener UDP port (`47653` by default)
- TXT records:
  - `v=1` — discovery record version
  - `pub=<base64 SPKI DER>` — the same public key pinned by Linux
  - `model=<device model>` — informational label

`deskknock-setup` discovers these with `avahi-browse -r -t -p _deskknock._udp`,
prefers IPv4 when both families are advertised, deduplicates results, and lets
the user pick a phone; selecting it fills in `phone_ip`, `phone_port`, and
`public_key_b64`. DNS-SD is **not** part of authentication and is not signed:
a LAN attacker could advertise a different phone/key, so both the Android app
and `deskknock-setup` display the same short key fingerprint (first 128 bits of
SHA-256 of the SPKI DER, e.g. `D00EDFCD 89751420 D053315B 772FDA58`) and the
wizard requires the user to confirm they match before pinning the key in
`/etc/pam_deskknock.conf`. Manual IP/key
entry and `--discover` (plain listing) are also available when Avahi is not
installed. If the Android key is regenerated, restart the listener to update
the advertisement.

## 2b. QR pairing (optional onboarding)

`deskknock-setup pair` creates a one-time pairing session: it binds UDP
port 47654 (override with `--pair-port`), generates a random 32-byte nonce,
and displays this text
as a QR code:

```
DKPAIR1|<linux-ip>|<udp-port>|<base64 32-byte nonce>
```

The Android app's **Pair with Linux** scanner parses the QR and sends a UDP
packet to `<linux-ip>:<udp-port>`:

```json
{"v":1,"type":"pair","nonce":"<same base64 nonce>","pub":"<base64 SPKI DER>","port":47653,"sig":"<base64 DER ECDSA signature>"}
```

The signature is ECDSA P-256 / SHA-256 over:

| Offset | Length | Contents |
|---|---|---|
| 0 | 18 | ASCII domain separator `deskknock-pair/v1\n` (includes trailing LF) |
| 18 | 32 | Raw pairing nonce bytes |
| 50 | variable | SPKI DER bytes of `pub` |

Linux verifies the nonce (constant-time), that `pub` is a P-256 SPKI key, and
the signature over the payload; it then uses the packet source IPv4 address
as `phone_ip`, verifies `port` (1..65535, default 47653), and offers to write
`phone_ip`, `phone_port`, and `public_key_b64` to `/etc/pam_deskknock.conf`.
The app adds `<linux-ip>` to its allowed-peer list. Pairing packets are
ignored if invalid; the session expires after `--pair-timeout` seconds
(default 120). The pairing domain is distinct from the authentication
signing domain (`pam_deskknock/v1\n`) to prevent cross-protocol replay.

`--pair-ip IP` overrides the advertised local IPv4 address (otherwise the
first usable physical LAN IPv4 is auto-detected). `--pair-port PORT` changes
the UDP listen port (default 47654) so a host firewall rule can be opened for
it; the phone's reply is an unsolicited inbound UDP packet and will be dropped
by default-deny firewalls such as ufw (allow the port from the LAN and run
`sudo ufw reload` to apply the new rule to the active ruleset). The QR code is
rendered with
libqrencode using ANSI white-background/black-module half blocks.

## 3. Error (Android → Linux)

The phone may answer a valid challenge without a signature when it cannot
produce one:

```json
{"v":1,"type":"error","nonce":"<same base64 nonce>","error":"too_few_taps"}
```

`error` is 1–31 characters from `[a-z0-9_]`. Defined codes:

| Code | Meaning |
|---|---|
| `too_few_taps` | Fewer than 4 taps were detected in the window. |
| `sensor_unavailable` | `TYPE_LINEAR_ACCELERATION` is not available. |
| `busy` | Another nonce is currently being captured. |
| `internal_error` | Capture or signing failed on the phone. |
| `rate_limited` | The source exceeded the phone's capture rate limits (6/min per source, 12/min global); retry later. |

Error packets are not signed and are therefore unauthenticated: Linux keeps
waiting for a signed response until the deadline and maps every remote error
packet (including `too_few_taps`) to `remote_error` / `PAM_IGNORE`. Unknown
error packets are ignored like malformed packets.

## 4. Canonical signed payload

The JSON response is **not** signed directly. Both sides construct the same
binary byte string and sign/verify that with **ECDSA P-256 + SHA-256**:

| Offset | Length | Contents |
|---|---|---|
| 0 | 17 | ASCII domain separator `pam_deskknock/v1\n` (includes trailing LF) |
| 17 | 32 | Raw challenge nonce bytes |
| 49 | 1 | Tap count `n` as an unsigned byte (1..16) |
| 50 | 4·n | Tap deltas as big-endian unsigned 32-bit integers (`deltas_ms[0..n-1]`) |

Total length is `50 + 4n` bytes (66 bytes for 4 taps, 70 for 5 taps, up to
114 bytes). `deltas_ms[0]` is always `0`.

- **Android** keeps the private key in Android Keystore (ECDSA P-256,
  StrongBox where available) and signs with `SHA256withECDSA`, producing DER.
- **Linux** pins the corresponding public key in `/etc/pam_deskknock.conf`
  (PEM file or base64 SPKI DER) and verifies with OpenSSL EVP. Keys that are
  not EC P-256 are rejected at load time.

Example for `nonce = 00 01 ... 1f` and deltas `[0, 214, 431, 655]`:

```
70 61 6d 5f 64 65 73 6b 6b 6e 6f 63 6b 2f 76 31 0a   "pam_deskknock/v1\n"
00 01 02 ... 1f                                    nonce[32]
04                                                 tap count
00 00 00 00  00 00 00 d6  00 00 01 af  00 00 02 8f  deltas (BE)
```

## 5. Linux verification and matching

1. **Packet validation:** length 1..1400, strict JSON, version/type, nonce
   canonical base64 of 32 bytes, deltas array 1..16 integers, first delta 0,
   strictly increasing, signature decodes to 1..128 bytes.
2. **Nonce check:** compare the response nonce with the sent nonce using
   `CRYPTO_memcmp`. A response with another nonce is ignored (it may be a
   delayed reply to an earlier attempt).
3. **Signature:** verify the DER signature over the canonical payload with the
   pinned key as soon as a matching-nonce response arrives. A bad signature is
   ignored and the module keeps waiting for a valid signed response until the
   deadline (forged packets are injectable by a LAN peer and must not abort
   the attempt or produce `PAM_AUTH_ERR`). Malformed and unsigned error
   packets are likewise ignored while waiting.
4. **Tap count:** Linux must have at least `min_taps` (default 4) and at most
   `max_taps` (default 8) taps. The phone must report at least as many events
   as Linux and at most `max_taps + max_extra_taps` (default 8 + 2) events.
   Extra phone events are tolerated because ringing/bounce peaks can produce
   spurious detections.
5. **Timing:** for every Linux interval `i = 1..n-1` compute
   `L_i = linux[i] - linux[i-1]`. If the phone count equals Linux count, compare
   against consecutive phone intervals `P_i = phone[i] - phone[i-1]`. If the
   phone reported extra events, search for an ordered subset of phone events
   of exactly the Linux count and compare the intervals between consecutive
   selected phone events. The attempt succeeds iff every `|L_i - P_i| <=
   tolerance_ms` (default 15 ms, inclusive). Set `max_extra_taps = 0` to
   require strict equal counts. Absolute timestamps are never compared, so no
   clock synchronization is required.

## 6. Timing capture details

### Linux (C, evdev)

- Scans `/dev/input/event0..63`, opens devices supporting `EV_KEY` and the
  configured key code (`KEY_RIGHTCTRL` = 97 by default) read-only,
  non-blocking, **without** `EVIOCGRAB`, so normal keyboard input and the
  lockscreen continue to work.
- Requests `CLOCK_MONOTONIC` kernel event timestamps via `EVIOCSCLOCKID`.
- Records `EV_KEY` events where `code == key_code && value == 1` (press only;
  ignores release `0` and auto-repeat `2`). A `KEY_ESC` press (unless `Esc`
  itself is configured as `key_code`) sets the abort flag so the session stops
  early and returns `PAM_IGNORE`; if the first key press of the window is any
  other key (not `key_code`/`Esc`), the session also aborts with `PAM_IGNORE`
  so password typing falls back immediately.
- Deltas are computed from kernel event timestamps relative to the first tap,
  rounded to the nearest millisecond: `round((t_i - t_0) / 1000 µs)`.
- Taps are collected only until `challenge_sent + window_ms`; the module then
  waits up to `response_grace_ms` more for the UDP reply.
- Duplicate timestamps (e.g. two keyboards reporting the same press) are
  ignored; more than 16 taps sets an overflow flag.

### Android (Kotlin, sensor)

- Registers the hardware `Sensor.TYPE_ACCELEROMETER` at an explicit
  `2500 µs` sampling period (400 Hz on devices such as the LSM6DSO; the app
  requests 2500 µs and the OS delivers the fastest supported rate). If no
  accelerometer exists it falls back to `TYPE_LINEAR_ACCELERATION` with the
  envelope detector below. A dedicated `HandlerThread` receives callbacks.
- Uses the Z-axis component (`event.values[2]`), with timestamps from
  `SensorEvent.timestamp` (nanoseconds, same base as
  `SystemClock.elapsedRealtimeNanos`).
- Desks/phones ring strongly after a tap, and the phone's own linear-accel
  sensor is often capped at 200 Hz. At 400 Hz the raw accelerometer shows
  large impact spikes (~1–5 m/s²). The detector collects the full window and
  runs offline:
  1. High-pass Z with a gravity-tracking EMA (`tau = 100 ms`) to obtain the
     dynamic acceleration residual.
  2. Find local extrema of `|residual|` at or above `0.8 m/s²`.
  3. Non-maximum suppression with a `130 ms` window: sort extrema by amplitude
     descending and keep each peak only if it is at least 130 ms from every
     already-kept stronger peak. This selects one impact per tap and rejects
     secondary bounces/ring peaks.
  4. Backdate each kept impact to its burst onset: scan back up to `40 ms` and
     take the earliest sample whose `|residual| >= 30%` of the peak amplitude.
     This removes bias from which ringing half-cycle happened to be largest.
  5. Keep at most 16 events (strongest if more), sort chronologically, and
     compute `round((onset_i - onset_0) / 1e6)` ms deltas.
- If fewer than 4 taps are found, the phone sends `too_few_taps`; if more
  than 16 are found, only the strongest 16 are signed.
- The fallback envelope detector (no accelerometer) triggers when a 15 ms
  trailing RMS envelope exceeds `max(0.03 m/s², slow * 1.5)` with 140 ms
  refractory, fast-attack/slow-decay baseline tracking, and onset timestamps.
- Android unit tests cover both detectors with synthetic impact trains,
  bounces, quiet and noisy signals. The raw 400 Hz detector was validated on
  captured real-device waveforms: exact tap counts on all live tap sequences,
  zero false taps on quiet windows, and a live end-to-end authentication
  succeeded (5 Linux taps vs 6 phone events, worst interval diff 10 ms).

## 7. Failure mapping on Linux

| Condition | Internal status | PAM result |
|---|---|---|
| Scope policy mismatch (`allowed_users`/`allowed_services`/`require_local_console`) | — | `PAM_IGNORE` |
| Valid signature, matching taps | `ok` | `PAM_SUCCESS` |
| Valid signature, tap count/timing mismatch or too few Linux taps | `too_few_taps`, `tap_count_mismatch`, `tap_mismatch` | `PAM_AUTH_ERR` |
| Timeout, network, key/config error, any remote error packet (including `too_few_taps`), only malformed/bad-signature packets received, `Esc` pressed during capture, or first pressed key is not the knock key | `timeout`, `network_error`, `key_error`, `config_error`, `remote_error`, `malformed_packet`, `bad_signature`, `aborted`, `unexpected_key`, … | `PAM_IGNORE` |

Both `PAM_AUTH_ERR` and `PAM_IGNORE` fall through to `pam_unix.so` in the
recommended stack (`auth [success=1 default=ignore] pam_deskknock.so ...`).
