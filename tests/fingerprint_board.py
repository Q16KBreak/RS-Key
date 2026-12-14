# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Interactive test on a selected scratch key. Writes a discoverable passkey.

With --enroll, also add one finger using the existing FIDO PIN. Never run
this from the automated emulator suites: the touches must be physical.
"""

import argparse
import os
from getpass import getpass
from time import monotonic

import _device
from fido2.ctap2 import ClientPin, Ctap2
from fido2.ctap2.bio import FPBioEnrollment
from fingerprint_client import passkey


def touch(prompt, operation):
    print(f"{prompt}: lift your finger, then press when the reader lights up.", flush=True)
    start = monotonic()
    result = operation()
    print(f"Completed in {monotonic() - start:.2f} s including user interaction")
    return result


def enroll(ctap):
    pin = ClientPin(ctap)
    token = pin.get_pin_token(getpass("FIDO PIN: "), ClientPin.PERMISSION.BIO_ENROLL)
    bio = FPBioEnrollment(ctap, pin.protocol, token)
    samples = bio.get_fingerprint_sensor_info()[bio.RESULT.MAX_SAMPLES_REQUIRED]
    session = bio.enroll()
    for i in range(1, samples + 1):
        if touch(f"sample {i}/{samples}", session.capture) is not None:
            return
    raise AssertionError("reader did not publish the template")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--enroll", action="store_true", help="add one finger before registration")
    args = parser.parse_args()
    if not (os.environ.get(_device.ENV_SERIAL) or os.environ.get(_device.ENV_PATH)):
        parser.error("select the test key with RSK_TEST_SERIAL or RSK_TEST_PATH")
    device = _device.find_fido2()
    if device is None:
        parser.error("selected FIDO device not found")
    with device:
        ctap = Ctap2(device)
        if "bioEnroll" not in ctap.info.options or not ctap.info.options.get("clientPin"):
            parser.error("requires reader firmware and a configured FIDO PIN")
        if args.enroll:
            enroll(ctap)
        elif not ctap.info.options["bioEnroll"]:
            parser.error("no finger enrolled; use --enroll to add one")
        passkey(device, touch)


if __name__ == "__main__":
    main()
