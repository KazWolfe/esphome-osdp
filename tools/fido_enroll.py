#!/usr/bin/env python3
"""Enroll a FIDO2 authenticator's resident key for esphome-osdp's
fido_configuration.handles allow-list.

Talks directly to a CTAP2 authenticator over USB HID (no browser, no
WebAuthn origin binding -- this project's FIDO applet never gets any of
that either, see docs/greenfield/config-schema.md's FIDO2 section) and asks
it to create a discoverable ("resident") ES256 credential for the given
relying_party/user. Prints the raw credential_id/public_key plus a YAML
snippet ready to paste under a reader's fido_configuration.handles.

Usage:
    python3 tools/fido_enroll.py --rp-id "pacs://myhouse.net" \\
        --username kaz --display-name "Kaz Wolfe"

Requires: pip install -r tools/requirements.txt
"""

import argparse
import hashlib
import os
import sys
import textwrap

try:
    from fido2.ctap2 import Ctap2
    from fido2.ctap2.pin import ClientPin
    from fido2.hid import CtapHidDevice
    from fido2.webauthn import PublicKeyCredentialParameters, PublicKeyCredentialType
except ImportError:
    print("Missing dependency: fido2. Install with `pip install -r tools/requirements.txt`.", file=sys.stderr)
    sys.exit(1)

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
except ImportError:
    print("Missing dependency: cryptography. Install with `pip install -r tools/requirements.txt`.", file=sys.stderr)
    sys.exit(1)

# The only algorithm osdp_fido_authlet.cpp's mbedtls_pk_parse_public_key
# path is exercised against -- ES256 (COSE alg -7) over the P-256 curve.
ES256_ALG = -7
COSE_X = -2
COSE_Y = -3


def discover_devices():
    return list(CtapHidDevice.list_devices())


def describe_device(dev):
    desc = dev.descriptor
    product = getattr(desc, "product_name", None)
    if product:
        return f"{product} ({desc.path})"
    return str(desc.path)


def pick_device(args):
    devices = discover_devices()
    if not devices:
        print("No FIDO2 authenticator found over USB HID. Plug one in and try again.", file=sys.stderr)
        sys.exit(1)
    if args.device_index is not None:
        if args.device_index < 0 or args.device_index >= len(devices):
            print(f"--device-index {args.device_index} out of range (found {len(devices)} device(s)).",
                  file=sys.stderr)
            sys.exit(1)
        return devices[args.device_index]
    if len(devices) == 1:
        return devices[0]
    print(f"Found {len(devices)} authenticators:")
    for i, dev in enumerate(devices):
        print(f"  [{i}] {describe_device(dev)}")
    choice = input("Select a device index: ").strip()
    try:
        idx = int(choice)
        return devices[idx]
    except (ValueError, IndexError):
        print("Invalid selection.", file=sys.stderr)
        sys.exit(1)


def make_pin_uv_param(ctap2, client_data_hash, pin):
    client_pin = ClientPin(ctap2)
    pin_token = client_pin.get_pin_token(pin)
    pin_uv_param = client_pin.protocol.authenticate(pin_token, client_data_hash)
    return pin_uv_param, client_pin.protocol.VERSION


def cose_ec2_to_pem(cose_key):
    x = int.from_bytes(cose_key[COSE_X], "big")
    y = int.from_bytes(cose_key[COSE_Y], "big")
    public_numbers = ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1())
    public_key = public_numbers.public_key()
    pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    return pem.decode("ascii")


def render_snippet(credential_id_hex, pem, indent):
    pad = " " * indent
    pem_lines = pem.strip("\n").splitlines()
    pem_block = "\n".join(f"{pad}      {line}" for line in pem_lines)
    return (
        f'{pad}- "{credential_id_hex}":\n'
        f"{pad}    public_key: |\n"
        f"{pem_block}\n"
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--rp-id", default=None, help="Relying Party ID -- must match fido_configuration.relying_party "
                                                        "(required unless --list-devices)")
    parser.add_argument("--rp-name", default=None, help="Relying Party display name (default: --rp-id)")
    parser.add_argument("--username", default=None, help="User account name for this credential "
                                                           "(required unless --list-devices)")
    parser.add_argument("--display-name", default=None, help="User display name (default: --username)")
    parser.add_argument("--user-id", default=None,
                         help="Hex-encoded user handle; random 32 bytes generated if omitted")
    parser.add_argument("--pin", default=None, help="Authenticator PIN, if the device requires UV for makeCredential")
    parser.add_argument("--device-index", type=int, default=None,
                         help="Skip the picker and use this device index (see --list-devices)")
    parser.add_argument("--list-devices", action="store_true", help="List connected FIDO2 authenticators and exit")
    parser.add_argument("--indent", type=int, default=4,
                         help="Leading spaces on the emitted snippet's '- \"<credential_id>\":' line (default: 4)")
    args = parser.parse_args()

    if args.list_devices:
        devices = discover_devices()
        if not devices:
            print("No FIDO2 authenticators found.")
            return
        for i, dev in enumerate(devices):
            print(f"[{i}] {describe_device(dev)}")
        return

    if not args.rp_id or not args.username:
        parser.error("--rp-id and --username are required (unless --list-devices)")

    rp_name = args.rp_name or args.rp_id
    display_name = args.display_name or args.username
    user_id = bytes.fromhex(args.user_id) if args.user_id else os.urandom(32)

    hid_device = pick_device(args)
    ctap2 = Ctap2(hid_device)

    # No real WebAuthn client/origin exists on the wire between the reader
    # and this authenticator (see config-schema.md: "we don't get origin
    # binding or attestation checks") -- clientDataHash just needs to be
    # *some* 32-byte value, so derive it from the enrollment parameters
    # rather than using a browser-issued challenge that doesn't exist here.
    client_data_hash = hashlib.sha256(f"esphome-osdp-enroll:{args.rp_id}:{args.username}".encode("utf-8")).digest()

    rp = {"id": args.rp_id, "name": rp_name}
    user = {"id": user_id, "name": args.username, "displayName": display_name}
    key_params = [PublicKeyCredentialParameters(type=PublicKeyCredentialType.PUBLIC_KEY, alg=ES256_ALG)]
    # rk=True: this project's FIDO applet only ever does a usernameless
    # getAssertion, so the credential *must* be discoverable/resident.
    options = {"rk": True}

    pin_uv_param, pin_uv_protocol = (None, None)
    if args.pin:
        pin_uv_param, pin_uv_protocol = make_pin_uv_param(ctap2, client_data_hash, args.pin)

    print("Touch your authenticator now to complete enrollment...", file=sys.stderr)
    response = ctap2.make_credential(
        client_data_hash,
        rp,
        user,
        key_params,
        options=options,
        pin_uv_param=pin_uv_param,
        pin_uv_protocol=pin_uv_protocol,
    )

    cred_data = response.auth_data.credential_data
    if cred_data is None:
        print("Authenticator did not return credential data (no resident-key support?).", file=sys.stderr)
        sys.exit(1)

    credential_id_hex = cred_data.credential_id.hex()
    pem = cose_ec2_to_pem(cred_data.public_key)

    print("\n--- Raw enrollment data ---")
    print(f"relying_party:  {args.rp_id}")
    print(f"username:       {args.username}")
    print(f"display_name:   {display_name}")
    print(f"user_id (hex):  {user_id.hex()}")
    print(f"credential_id:  {credential_id_hex}")
    print("public_key (PEM):")
    print(textwrap.indent(pem.strip(), "  "))

    print("\n--- Paste under fido_configuration.handles ---")
    print(render_snippet(credential_id_hex, pem, args.indent))


if __name__ == "__main__":
    main()
