# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 RS-Key contributors

"""Run a real python-fido2 client and relying party against a fresh rsk-emu.

python tests/fingerprint_client.py /path/to/rsk-emu
Uses the emulator's HID and CCID sockets, never an attached USB device.
"""

import argparse
import os
import socket
import subprocess
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from queue import Queue
from threading import Event, Thread

from emu import ENV_CCID_ADDR, EmuCard
from fido2.client import DefaultClientDataCollector, Fido2Client, UserInteraction
from fido2.ctap import CtapError
from fido2.ctap2 import ClientPin, Ctap2
from fido2.ctap2.bio import FPBioEnrollment
from fido2.hid import CtapHidConnection, CtapHidDevice, HidDescriptor
from fido2.pcsc import CtapPcscDevice
from fido2.server import Fido2Server
from fido2.webauthn import (
    PublicKeyCredentialRpEntity,
    PublicKeyCredentialUserEntity,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP = "passkey.example.com"
PIN = "321684"
USER = PublicKeyCredentialUserEntity(id=b"reader-test", name="Ada", display_name="Ada")
UV = UserVerificationRequirement.REQUIRED


class Reports(CtapHidConnection):
    def __init__(self, address):
        self.sock = socket.create_connection(address, timeout=10)

    def read_packet(self):
        packet = bytearray()
        while len(packet) < 64:
            part = self.sock.recv(64 - len(packet))
            if not part:
                raise EOFError("emulator closed the HID channel")
            packet.extend(part)
        return bytes(packet)

    def write_packet(self, data):
        self.sock.sendall(data)

    def close(self):
        self.sock.close()


class FingerOnly(UserInteraction):
    def request_uv(self, permissions, rp_id):
        assert rp_id == RP
        return True

    def request_pin(self, permissions, rp_id):
        raise AssertionError("unexpected PIN fallback during WebAuthn")


@contextmanager
def emulator(binary):
    with socket.socket() as listener, socket.socket() as card:
        listener.bind(("127.0.0.1", 0))
        address = listener.getsockname()
        card.bind(("127.0.0.1", 0))
        host, port = card.getsockname()
    os.environ[ENV_CCID_ADDR] = f"{host}:{port}"
    args = [binary, "--fingerprint", "--fido-port", str(address[1]), "--ccid-port", str(port)]
    with subprocess.Popen(args, stdin=subprocess.PIPE, stderr=subprocess.PIPE, text=True) as proc:
        try:
            ready = proc.stderr.readline()
            assert ready.startswith("emu: CTAPHID on "), ready
            ready = proc.stderr.readline()
            assert ready.startswith("emu: CCID messages on "), ready
            prompts = Queue()

            def read_prompts():
                for line in proc.stderr:
                    if line.startswith("fingerprint: "):
                        prompts.put(line.strip())
                    else:
                        print(line.strip())

            Thread(target=read_prompts, daemon=True).start()
            descriptor = HidDescriptor("tcp", 0x1209, 1, 64, 64, "RS-Key emulator", None)
            with ThreadPoolExecutor(max_workers=1) as client:
                def touch(prompt, operation, finger="index"):
                    task = client.submit(operation)
                    task.add_done_callback(lambda _: prompts.put("completed"))
                    answer = prompts.get(timeout=10)
                    if answer == "completed":
                        task.result()
                        raise AssertionError("operation completed without the expected touch")
                    assert answer == f"fingerprint: {prompt}", answer
                    if isinstance(finger, Event):
                        finger.set()
                    else:
                        proc.stdin.write(finger + "\n")
                        proc.stdin.flush()
                    assert prompts.get(timeout=10) == "completed", "unexpected extra prompt"
                    return task.result()

                device = CtapHidDevice(descriptor, Reports(address))
                other = CtapHidDevice(descriptor, Reports(address))
                ccid = CtapPcscDevice(EmuCard(), "RS-Key emulator")
                try:
                    yield device, other, ccid, touch
                finally:
                    ccid.close()
                    other.close()
                    device.close()
        finally:
            proc.terminate()
            proc.wait(timeout=5)


@contextmanager
def refused(code):
    try:
        yield
    except CtapError as exc:
        assert exc.code == code, exc
    else:
        raise AssertionError(f"expected {code.name}")


def enroll(device, other, touch):
    ctap = Ctap2(device)
    assert ctap.info.options["bioEnroll"] is False and ctap.info.options["uv"] is False
    pin = ClientPin(ctap)
    pin.set_pin(PIN)
    token = pin.get_pin_token(PIN, ClientPin.PERMISSION.BIO_ENROLL)
    bio = FPBioEnrollment(ctap, pin.protocol, token)
    assert bio.get_modality() == bio.MODALITY.FINGERPRINT
    assert bio.get_fingerprint_sensor_info()[bio.RESULT.MAX_SAMPLES_REQUIRED] == 2
    template, feedback, remaining = touch("sample 1/2", bio.enroll_begin)
    assert len(template) == 16 and feedback == bio.FEEDBACK.FP_GOOD and remaining == 1
    outsider = FPBioEnrollment(Ctap2(other), pin.protocol, token)
    with refused(CtapError.ERR.PIN_AUTH_INVALID):
        outsider.enroll_capture_next(template)
    with refused(CtapError.ERR.NOT_ALLOWED):
        outsider.enroll_cancel()
    feedback, remaining = touch("sample 2/2", lambda: bio.enroll_capture_next(template))
    assert feedback == bio.FEEDBACK.FP_GOOD and remaining == 0
    options = ctap.get_info().options
    assert options["bioEnroll"] and options["uv"]
    bio.set_name(template, "右手")
    assert bio.enumerate_enrollments() == {template: "右手"}
    print("Enrollment: 2 independent samples, template published")
    return template


def passkey(device, touch):
    client = Fido2Client(device, DefaultClientDataCollector(f"https://{RP}"), FingerOnly())
    server = Fido2Server(PublicKeyCredentialRpEntity(id=RP, name="Reader test"))
    prf = {"prf": {"eval": {"first": os.urandom(32)}}}
    creation, state = server.register_begin(
        USER, resident_key_requirement=ResidentKeyRequirement.REQUIRED, user_verification=UV,
        extensions=prf,
    )
    registration = touch("identify", lambda: client.make_credential(creation.public_key))
    data = server.register_complete(state, registration)
    assert data.is_user_verified() and data.is_user_present()
    credential = data.credential_data
    counter = data.counter
    print(f"Passkey registered: UP + UV, counter={counter}")
    for login in (1, 2):
        request, state = server.authenticate_begin(user_verification=UV)
        selection = touch("identify", lambda: client.get_assertion(request.public_key))
        response = selection.get_response(0)
        assert response.response.user_handle == USER.id
        assert server.authenticate_complete(state, [credential], response) == credential
        auth = response.response.authenticator_data
        assert auth.is_user_verified() and auth.is_user_present() and auth.counter > counter
        counter = auth.counter
        print(f"Login {login}: fresh touch, UP + UV, signature verified, counter={counter}")

    # With an allowList the client first sends a silent getAssertion. Only the
    # real assertion can spend the touch and return the vault's PRF output.
    initial = registration.client_extension_results.prf.results.first
    assert len(initial) == 32
    request, state = server.authenticate_begin(
        credentials=[credential], user_verification=UV, extensions=prf,
    )
    selection = touch("identify", lambda: client.get_assertion(request.public_key))
    response = selection.get_response(0)
    assert server.authenticate_complete(state, [credential], response) == credential
    assert response.client_extension_results.prf.results.first == initial
    print("After silent selection: signature verified, PRF matches registration")


def windows_permissions(device, other, ccid, touch):
    ctap = Ctap2(device)
    pin = ClientPin(ctap)
    p = ClientPin.PERMISSION
    # Windows asks for all three permissions before makeCredential, even if
    # the site never writes a large blob.
    perms = p.MAKE_CREDENTIAL | p.GET_ASSERTION | p.LARGE_BLOB_WRITE
    before = pin.get_uv_retries()
    for bits, site in ((perms, None), (p.LARGE_BLOB_WRITE, RP), (perms | p.CREDENTIAL_MGMT, RP)):
        with refused(CtapError.ERR.UNAUTHORIZED_PERMISSION):
            pin.get_uv_token(bits, site)
    assert pin.get_uv_retries() == before
    token = touch("identify", lambda: pin.get_uv_token(perms, RP))
    probe = bytes(32)
    with refused(CtapError.ERR.NO_CREDENTIALS):
        ctap.get_assertion(
            RP, probe, allow_list=[{"id": os.urandom(32), "type": "public-key"}],
            options={"up": False}, pin_uv_protocol=pin.protocol.VERSION,
            pin_uv_param=pin.protocol.authenticate(token, probe),
        )
    challenge = os.urandom(32)

    def register(site):
        return ctap.make_credential(
            challenge, {"id": site, "name": "Example"}, {"id": b"windows", "name": "Test"},
            [{"type": "public-key", "alg": -7}], options={"rk": True},
            pin_uv_protocol=pin.protocol.VERSION, pin_uv_param=pin.protocol.authenticate(token, challenge),
        )

    with refused(CtapError.ERR.PIN_AUTH_INVALID):
        register("another.example.com")
    auth = register(RP).auth_data
    assert auth.is_user_verified() and auth.is_user_present()
    with refused(CtapError.ERR.PIN_AUTH_INVALID):
        register(RP)

    # After UP only authenticated large-blob writes on the issuing channel remain.
    data = b"\x80" + sha256(b"\x80").digest()[:16]
    message = b"\xff" * 32 + b"\x0c" + bytes(5) + sha256(data).digest()
    write = dict(offset=0, set=data, length=len(data), pin_uv_protocol=pin.protocol.VERSION,
                 pin_uv_param=pin.protocol.authenticate(token, message))
    for outsider in (other, ccid):
        with refused(CtapError.ERR.PIN_AUTH_INVALID):
            Ctap2(outsider).large_blobs(**write)
    ctap.large_blobs(**write)
    print("Windows 0x13: RP-bound registration; only same-channel largeBlobWrite survives UP")


def mismatch(device, ccid, touch):
    pin = ClientPin(Ctap2(device))
    card = ClientPin(Ctap2(ccid))
    # Info supplies a default even when the wire field is absent.
    assert 0x11 not in pin.ctap.send_cbor(Ctap2.CMD.GET_INFO)
    before = pin.get_uv_retries()

    def verify():
        return pin.get_uv_token(ClientPin.PERMISSION.GET_ASSERTION, RP)

    for spent in (1, 2):
        with refused(CtapError.ERR.UV_INVALID):
            touch("identify", verify, "other")
        assert pin.get_uv_retries() == card.get_uv_retries() == before - spent
    assert touch("identify", verify)
    assert card.get_uv_retries() == before
    with refused(CtapError.ERR.UV_INVALID):
        touch("identify", verify, "other")
    assert card.get_uv_retries() == before - 1
    with refused(CtapError.ERR.PIN_INVALID):
        card.get_pin_token("864123", ClientPin.PERMISSION.BIO_ENROLL)
    assert pin.get_uv_retries() == before - 1
    card.get_pin_token(PIN, ClientPin.PERMISSION.BIO_ENROLL)
    assert pin.get_uv_retries() == before
    print("Each miss reported to the platform; fresh match and correct CCID PIN restored retries")


def consent(device, other, ccid, touch):
    ctap = Ctap2(device)
    pin = ClientPin(ctap)
    with refused(CtapError.ERR.UNAUTHORIZED_PERMISSION):
        pin.get_uv_token(ClientPin.PERMISSION.BIO_ENROLL, RP)
    old = touch("identify", lambda: pin.get_uv_token(ClientPin.PERMISSION.GET_ASSERTION, RP))
    cancel = Event()
    with refused(CtapError.ERR.KEEPALIVE_CANCEL):
        touch("identify", lambda: pin.get_uv_token(ClientPin.PERMISSION.GET_ASSERTION, RP, cancel), cancel)
    challenge = os.urandom(32)
    with refused(CtapError.ERR.PIN_AUTH_INVALID):
        ctap.get_assertion(RP, challenge, pin_uv_protocol=pin.protocol.VERSION,
                           pin_uv_param=pin.protocol.authenticate(old, challenge))
    token = touch("identify", lambda: pin.get_uv_token(ClientPin.PERMISSION.GET_ASSERTION, RP))
    challenge = os.urandom(32)
    params = {
        "pin_uv_protocol": pin.protocol.VERSION,
        "pin_uv_param": pin.protocol.authenticate(token, challenge),
        "extensions": {"uvm": True},
    }
    for outsider in (other, ccid):
        with refused(CtapError.ERR.PIN_AUTH_INVALID):
            Ctap2(outsider).get_assertion(RP, challenge, **params)
    assertion = ctap.get_assertion(RP, challenge, **params)
    assert [row[0] for row in assertion.auth_data.extensions["uvm"]] == [1, 2]
    with refused(CtapError.ERR.PIN_AUTH_INVALID):
        ctap.get_assertion(RP, challenge, **params)
    assertion = touch("identify", lambda: Ctap2(ccid).get_assertion(RP, os.urandom(32), options={"uv": True}))
    assert assertion.auth_data.is_user_verified() and assertion.auth_data.is_user_present()
    print("Cancelled match stopped; cross-channel, replay and UV-to-enrollment rejected")


def remove_and_reset(device, other, touch, template):
    ctap = Ctap2(device)
    pin = ClientPin(ctap)
    token = pin.get_pin_token(PIN, ClientPin.PERMISSION.BIO_ENROLL)
    bio = FPBioEnrollment(ctap, pin.protocol, token)
    bio.remove_enrollment(template)
    assert not bio.enumerate_enrollments()
    assert not ctap.get_info().options["uv"]
    ctap.reset()
    enroll(device, other, touch)
    ctap.reset()
    assert not ctap.get_info().options["bioEnroll"]
    enroll(device, other, touch)
    with refused(CtapError.ERR.NO_CREDENTIALS):
        touch("identify", lambda: ctap.get_assertion(RP, os.urandom(32), options={"uv": True}))
    print("Removal and reset cleared both binding and simulated sensor")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("emulator")
    with emulator(parser.parse_args().emulator) as (device, other, ccid, touch):
        template = enroll(device, other, touch)
        passkey(device, touch)
        windows_permissions(device, other, ccid, touch)
        mismatch(device, ccid, touch)
        consent(device, other, ccid, touch)
        remove_and_reset(device, other, touch, template)


if __name__ == "__main__":
    main()
