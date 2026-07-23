# tools

## `fido_enroll.py`

Enrolls a FIDO2 authenticator's resident key for a reader's
`fido_configuration.handles` allow-list (see
`docs/greenfield/config-schema.md`).

Talks directly to the authenticator over USB HID via raw CTAP2 (no browser,
no WebAuthn origin binding) and asks it to create a discoverable ES256
credential. Prints the raw `credential_id`/public key plus a YAML snippet
ready to paste into your reader config.

```sh
pip install -r tools/requirements.txt
python3 tools/fido_enroll.py --rp-id "pacs://myhouse.net" \
    --username kaz --display-name "Kaz Wolfe"
```

`--rp-id` must match the reader's `fido_configuration.relying_party`
exactly. Run with `--list-devices` to see connected authenticators, or
`--help` for the full option list (PIN support, non-interactive device
selection, custom snippet indentation, etc).
