# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Interactive test on a selected scratch key. Writes a discoverable passkey
unless --presence is selected for read-only physical touch checks.

With --enroll, also add one finger using the existing FIDO PIN. Never run
this from the automated emulator suites: the touches must be physical.
"""

import argparse
import os
from getpass import getpass
from threading import Event
from time import monotonic

import _device
from fido2.ctap import STATUS, CtapError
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


def presence(ctap):
    pin = ClientPin(ctap)
    before = pin.get_uv_retries()
    cancel = Event()

    def stop(status):
        if status == STATUS.UPNEEDED:
            cancel.set()

    print("Leave the reader untouched for the cancellation check.", flush=True)
    try:
        ctap.selection(event=cancel, on_keepalive=stop)
    except CtapError as error:
        if not cancel.is_set() or error.code != CtapError.ERR.KEEPALIVE_CANCEL:
            raise
    else:
        raise AssertionError("selection succeeded without a fresh touch")

    for i in range(1, 4):
        ready = False

        def prompt(status):
            nonlocal ready
            if status == STATUS.UPNEEDED and not ready:
                ready = True
                print(f"{i}/3: touch the unlit reader now, then lift.", flush=True)

        ctap.selection(on_keepalive=prompt)
        if not ready:
            raise AssertionError("selection succeeded before the touch prompt")
    if pin.get_uv_retries() != before:
        raise AssertionError("presence changed the biometric retry budget")
    print("Cancelled once, confirmed three times; UV retries unchanged.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--enroll", action="store_true", help="add one finger before registration")
    mode.add_argument("--presence", action="store_true", help="only check low-power touch")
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
        if args.presence:
            presence(ctap)
            return
        if args.enroll:
            enroll(ctap)
        elif not ctap.info.options["bioEnroll"]:
            parser.error("no finger enrolled; use --enroll to add one")
        passkey(device, touch)


if __name__ == "__main__":
    main()
