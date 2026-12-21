<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# FPM583F fingerprint reader

The [optional reader](#wiring-and-power) uses standard CTAP
BioEnrollment. Set a client PIN first, then use a fingerprint manager to add
a finger. Lift and press again for each sample. Keep the PIN: it authorizes
template management and restores the biometric retry budget. A sign-in
cannot authorize adding a finger. Each new sign-in needs a fresh touch.
If the browser checks which passkey to use first, that check does not
consume the touch needed for sign-in.

Windows can request permission to write the key's shared large-blob array
when registering or using a passkey. The reader accepts this combined request
for a specific site, but a fingerprint cannot grant standalone write access.

With `fingerprint-fpm583f` the board status LED stays off. When a client asks
only for a touch, tap the **unlit reader** instead of BOOTSEL. Any finger
works: this proves presence, not identity, and does not use a biometric
retry. Lift between requests and wait for each new prompt. A finger already
resting on the reader cannot confirm the next request. Reset and management
still use the button; a configured display or dedicated button takes priority.

For enrollment or fingerprint verification on readers with RGB control,
lift your finger and wait for solid blue before pressing. Follow
the client's prompts for each enrollment sample. The reader shows green for
one second when enrollment or fingerprint verification succeeds, or red for
one second on failure. Green confirms the biometric step, not the website's
decision to sign you in.

If the reader's first capture window closes before you touch it, press and
hold the enrolled finger while the client is still waiting. You do not need
to restart the request. After a mismatch, lift your finger during the red
light. The platform decides whether to prompt for another scan or switch
to PIN. Wait for blue before trying again. Each mismatch costs one of the
eight shared retries. If they run out, verify your PIN to re-enable
fingerprint sign-in.

With `alwaysUv` enabled, only a configured on-device PIN pad keeps U2F
available. A fingerprint does not replace that PIN prompt.

FIDO reset erases passkeys and the fingerprint directory, including after
an upgrade from an earlier reader build. Only a reader-enabled build can
also erase the physical templates. Do not use reset to remove one finger:
use your manager's remove action instead.

## Wiring and power

Only use this feature on hardware wired for it. With the option off, neither
reader crate is in the firmware dependency tree. With it on, the Secure
worker uses UART0 at 57600 baud, 8N1. GP0 (TX) goes to module RX, GP1 (RX)
to module TX, GP2 reads TOUCHOUT, and GP3 drives an **active-low supply
switch**, not the module's power input. The board and module need a common
ground and compatible I/O levels. No LED, button or display pin can share
GP0–GP3. A stored LED override pointing there falls back to the build pin.

Keep the touch detector's separate supply powered when the main module rail
is off. GP2 is an active-high input without internal pulls. Unless a display
or a dedicated presence button is configured, the Secure worker arms GP2
for ordinary FIDO presence. At startup and after a standby touch it probes
the reader, checks for finger release, requests ordinary sleep and waits for
low TOUCHOUT before isolating UART and switching off VCC. A pulse outside a
prompt requires rearming but cannot authorize a later request.

```sh
nix develop -c env FLASH_SIZE=2M KVMAIN=896K bash scripts/build.sh --features fingerprint-fpm583f
```

This selects the original eight-byte-header protocol. It assumes a trusted
physical link: checksums detect transmission errors, not a substituted module
or a replayed reply. It does not set a security level, provision module keys
or try an alternate wire protocol. Confirm the board wiring, existing storage
layout and [automatic OTP sealing status](../otp-fuses.md) before upgrading.

A separate read-only bench test on one FPM583F (`XS-F2`, software `ML12-106`)
also received valid EF01 replies to `ReadSysPara` (`0x0F`) and `ReadINFpage`
(`0x16`). The information page ended after **128 bytes**, not the 512 bytes
described in the FPM383C V1.2 security protocol. The value `3` at byte offset
6 in the basic parameters is a match threshold, not evidence of AES Level 3.
Support for authenticated matching on this revision is **unconfirmed**. Do
not test it by changing the level or generating keys: the level can be
irreversible and key generation can erase existing templates.

## CTAP interface

An attached fingerprint reader adds CTAP `authenticatorBioEnrollment` (`0x09`,
modality `1`). Detect **presence** of `options.bioEnroll` rather than testing
its value: `false` means the reader is available for initial enrollment. Use
clientPIN `0x09` with the **PIN** and `be` (`0x08` alone, no RP ID). Authenticate
begin, capture, enumerate, rename and remove on the issuing channel. A template
ID is 16 opaque bytes; friendly names are at most 64 UTF-8 bytes. Sensor info,
modality and cancellation do not require a token. Only the enrolling channel
can cancel that enrollment. No vendor sensor commands are exposed.

On a reader build without a display or dedicated presence button, a fresh
TOUCHOUT interrupt can supply UP for `authenticatorSelection`, credential
creation, assertions and U2F presence checks. This is not a match: it grants
no UV or token permissions. `UPNEEDED` signals that the input is armed.
Cancellation and timeout end that wait; no touch is queued for another
channel. Reset and device-management confirmations do not use this input.

With an enrolled finger, use `uv:true` or request an RP-bound `mc`/`ga` token
through clientPIN `0x06`. One fresh match can supply presence for that ceremony;
it does not replace the display's RP confirmation. A silent `getAssertion`
(`up:false`) may verify the token to filter credentials, but does not set UP,
consume the touch or return `hmac-secret` output. The token cannot authorize
enrollment or move between channels. When `largeBlobs` is advertised, a client
may also request `lbw` alongside `mc` or `ga` (Windows requests `0x13`). After
presence, only the requested `lbw` permission survives, not UP or UV. Each
write to the shared blob array still requires the original channel, a valid
fragment MAC and a live template binding. `lbw` alone is not a fingerprint grant.
The key omits `preferredPlatformUvAttempts` and reports each mismatch as
`UV_INVALID`, or `UV_BLOCKED` when the shared budget runs out. The platform
can query ClientPIN `0x07` for the remaining budget between scans. A successful
host PIN verification can unblock it. With no reader attached the original
button and PIN-pad protocols are unchanged.

## Biometric records

The optional service retains the experimental v1 payloads inside the main
store. `0xC200` holds the directory generation and isolation flag, `0xC201`
the reset marker and `0xC210`–`0xC21F` the 16 template bindings. A binding
keeps its stage, generation, 16-byte ID and UTF-8 name. The legacy CRC-32
detects format errors; the authenticated store protects the record. Only
the final transition from pending to authorized makes a slot usable. A
saved template left behind by a power cut cannot authorize a match.

`0x1092` holds `[1, remaining, !remaining]` with a limit of eight attempts
shared by HID and CCID. The service checks physical occupancy before
matching and reads back the debit before starting identification. A lost
reply cannot restore a retry. A current bound match or a verified PIN
restores the budget. Missing or malformed state never refreshes it.
Occupancy cannot distinguish a replacement in the same physical slot.

## Emulator tests

`--fingerprint` attaches a simulated reader to the in-memory applet backend.
Enter the same nonempty label at both sample prompts. Each identification
needs another line after the prompt. A different label is a different finger.
The sensor lives only for the process, so do not combine this with `--store`
or `--image`. `--touch` and `--display` use different input paths. As with
normal unattended runs, non-biometric presence is auto-confirmed.

Inside `nix develop`, run the client from the repo root:

```bash
HOST="$(rustc -vV | sed -n 's/^host: //p')"
cargo build --manifest-path tools/emu/Cargo.toml --target "$HOST"
python tests/fingerprint_client.py tools/emu/target/"$HOST"/debug/rsk-emu
```

It starts a fresh emulator and supplies labels only after a prompt.
`python-fido2` registers a discoverable passkey, verifies two sign-ins with
distinct challenges, and checks that HID and CCID share retries but cannot
use one another's consent. No attached USB device is opened. This measures
protocol behavior, not sensor accuracy, UART timing or power management.

The [emulator suite](../testing.md) also runs this client before its other sessions.

## Physical reader tests

Use a dedicated reader-enabled key with a FIDO PIN already set and normal
presence checks enabled. Select it by serial (or `RSK_TEST_PATH` if needed):

```sh
nix develop -c env RSK_TEST_SERIAL=YOUR_SERIAL python tests/fingerprint_board.py --enroll
```

Enter the PIN locally, then lift and press for each sample. The test leaves
the new template and a discoverable `passkey.example.com` credential on the
key. Omit `--enroll` to use an existing finger. The same local relying party
as the emulator test verifies registration and two fresh assertions without
PIN fallback. Times include the operator's touch, not just sensor latency.

To test the low-power input without creating anything, replace `--enroll`
with `--presence`. Leave the reader untouched for the cancellation check,
then tap and lift once at each of three `UPNEEDED` prompts. Try an unenrolled
finger. This uses `authenticatorSelection` and checks that UV retries stay
unchanged. Repeat with a finger initially resting on the reader: release it
before the first prompt and confirm that only a new touch succeeds.
