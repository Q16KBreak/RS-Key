<!-- SPDX-License-Identifier: AGPL-3.0-only -->
<!-- Copyright (C) 2026 RS-Key contributors -->

# FPM583F build history

- **Platform retries.** Report each mismatch before the next scan and leave
  retry prompts to the platform. **bcdDevice → 0x0C0C.**
- **Internal retries.** Allow three scans in one verification request.
  **bcdDevice → 0x0C0B.**
- **Low-power presence.** Tap the unlit FPM583F instead of BOOTSEL for
  ordinary FIDO presence. Only a fresh touch during the prompt counts. No
  fingerprint match or biometric retry is needed for this gesture. Reset,
  management, dedicated buttons and displays are unchanged. **bcdDevice → 0x0C0A.**
- **Fingerprint sign-in.** Keep silent credential selection (`up:false`)
  from spending the fingerprint touch before the actual registration or
  sign-in. This also covers clients reading a passkey's PRF output after
  selection. **bcdDevice → 0x0C09.**
- **Windows fingerprint registration.** Accept the combined passkey and
  large-blob permissions requested by Windows (`0x13`) instead of rejecting
  the request before the reader lights up. Keep subsequent blob writes bound
  to the original channel and enrolled template. **bcdDevice → 0x0C08.**
- **Fingerprint indicators.** On `fingerprint-fpm583f` builds the board LED
  stays off. The reader shows solid blue when ready for a finger, then green
  for one second on success or red for one second on failure. The result
  pulse does not delay the host response. **bcdDevice → 0x0C07.**
- **FPM583F touch timing.** If the module reports no finger before the
  verification deadline, wait for a press within the same attempt. A real
  mismatch still ends the attempt. **bcdDevice → 0x0C06.**
- **Optional board reader.** `fingerprint-fpm583f` connects the Secure
  applet to UART0 and switched power on GP0–GP3. The default build reserves
  none of these pins. The original protocol relies on a trusted physical
  link. **bcdDevice → 0x0C05.**
- **FPM583F lifecycle.** Verify single-template deletion and reset on the
  original UART protocol. Keep the reader warm between requests and defer
  sleep until enrollment or cancellation finishes. Board wiring remains
  disabled. **bcdDevice → 0x0C04.**
- **Fingerprint UV.** With a reader attached, expose PIN-authorized CTAP
  enrollment and fresh, channel-bound fingerprint verification for passkeys.
  Not enabled in the board firmware. **bcdDevice → 0x0C03.**
- **Biometric bindings.** Keep v1 template IDs and retry records, check
  inventory before matching, and debit the shared retry budget before the
  sensor can report a result. Still opt-in library code. **bcdDevice → 0x0C02.**
- **Biometric sessions.** Bind enrollment samples and match observations to
  one channel, check physical slots before and after enrollment, and support
  an optional FPM583F backend. Not enabled in firmware. **bcdDevice → 0x0C01.**
- **FPM583F switched power.** Keep shutdown off the match path. Wait for
  finger release, ordinary sleep and low TOUCHOUT before power-off. The
  board adapter is not enabled yet. **bcdDevice → 0x0C00.**
- **FPM583F transfers.** Drive one UART request at a time, bound transmit
  and receive waits, and drain cancelled operations before reuse. No sensor
  is enabled in firmware yet. **bcdDevice → 0x0BFF.**
- **FPM583F inventory.** Cross-check slot occupancy against the module's
  counts before and after each scan. The driver remains outside the default
  image. **bcdDevice → 0x0BFE.**
- **FPM583F UART codec and operations.** Add a host-tested codec for template
  queries, enrollment and matching. Each capture checks for finger release
  and supports cancellation and a deadline. No sensor is enabled in firmware
  yet. **bcdDevice → 0x0BFD.**
