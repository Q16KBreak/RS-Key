<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# Branch goal: `fpm583f-v2`

Rebuild FPM583F support on `main` as an optional, replaceable sensor backend.
Use `fpm583f-dev` (`95953e83`) as a behaviour and regression-test reference,
not a branch to merge wholesale. Keep unrelated changes out of the port.
The following are design targets, not features already available on `main`.

## First milestone: everyday enrollment and login

Prioritize one working path on the original eight-byte-header protocol. Prove
with a host client and the emulator that a user can enroll a finger, register a
passkey and sign in twice with fresh touches. Track hardware confirmation
separately. Investigate optional security commands and faster inventory reads
in parallel; neither is a prerequisite for this baseline.

Do not port speculative fallbacks or duplicate checks by default. Remove a
redundant assertion when a type or earlier check guarantees the same condition
on every path. Keep checks that enforce authorization, input bounds, retry
limits, cancellation, storage integrity or safe power sequencing. Test that
invalid input still fails explicitly and never grants access.

## Phase 1: confirm capabilities before relying on optional commands

The two FPM383C V1.2 manuals describe different wire protocols. Neither proves
what a particular FPM583F supports. Record the hardware and firmware revisions,
Hi-Link's answers and maintainer-run observations separately. Mark unverified
capabilities as unknown; use only documented read-only checks for discovery.

- **Secure search.** Ask Hi-Link whether this revision supports `EF01`,
  `SecurLevel`, the `E0`–`E4` security commands and Level 3 AES-128 `E4`
  (`PS_SecuritySearch`), or requires a different chip or firmware. The 73-page
  manual (§3.3.3) limits these commands to some modules. Never change the
  security level, generate or lock keys to probe support: the level can be
  irreversible and key generation erases enrolled data.
- **Trust boundary.** Review Level 3 first if supported. Its proprietary ECB
  challenge/response is not a standard MAC or AEAD. Verify key provisioning,
  result origin, binding to a fresh request and replay rejection before treating
  a match as authenticated. Level 21 ECC encrypts the search result to the host;
  it does not document a module signature. Never silently downgrade to the
  physical-link trust assumed by the original driver.
- **Inventory latency.** On the original eight-byte-header protocol, confirm
  `01 34` support (46-page manual, §5.15). Compare its 64-byte occupancy bitmap
  and reported count against `01 33` per-slot reads and `02 03` counts on real
  hardware. Check bit order, slot limits and changes during a scan. Benchmark
  before replacing the 100 queries; inconsistent inventory must not grant UV.

## Implementation and acceptance

- **Isolate the driver.** `rsk-fpm583f` owns framing, module commands, physical
  slot limits, timing, cancellation, sleep and TOUCHOUT rearming. Host-test it
  without FIDO, CTAP, USB or flash. Keep UART0, GP2 touch and GP3 power control
  in Secure firmware; do not expose raw sensor access to Non-secure code.
- **Share one biometric service.** `rsk-bio` uses a typed sensor interface for
  both the driver and emulator. It owns enrollment, template bindings and
  reconciliation, persistent UV retries, recovery and power holds. Keep module
  commands and slot counts out of `rsk-fido` and the transport handlers.
- **Keep authorization in FIDO.** Integrate BioEnrollment, GetInfo, reset and
  fingerprint UV with main's UP, UVM and PIN/UV token rules. HID and CCID share
  the service and retry budget, not consent. A fresh touch can satisfy UP only;
  a sensor match alone never authorizes a credential. Test cancellation,
  session revocation, stale replies, template removal and interrupted writes.
- **Prove the opt-in boundary.** Target `--features fingerprint-fpm583f`.
  With it off, verify the default firmware excludes both crates, reserves no
  sensor pins or buffers and preserves existing button, PIN and display flows.
  Compare combined TrustZone image size, RAM and stack margins with and without
  the feature on `FLASH_SIZE=2M KVMAIN=896K`. Preserve the partition layout;
  test storage v2 upgrades with legacy credentials, bindings and retry records.
- **Measure before optimizing.** Time cold start, matching and match-to-host
  response separately. Count inventory scans and power cycles across token
  issuance and use. Reduce redundant work only while preserving fresh template
  checks, revocation, retry accounting and safe shutdown after a long hold.
  Report emulator results separately from maintainer-run hardware timings.

Port and test the driver first, then the service, FIDO integration and board
wiring. Cover both builds in CI, exercise enrollment and login through the
emulator and host clients, and satisfy both gates below before proposing merge.
