# YAML config surface

This is the contract: what a user writes, and what each knob means. Types/
defaults are given as ESPHome `cv.*` validator shorthand. This is the surface
a rebuild must reproduce — `docs/samples/kitchen-sink.yaml` is a fully-commented,
working instance of all of it and should be treated as the executable spec if
this document and the sample ever disagree (keep them in sync).

## Component: `osdp`

```yaml
osdp:
  uart_id: <uart bus id>       # required; RS-485 half-duplex via flow_control_pin recommended
  readers:
    - id: <reader id>
      address: <0-126>         # required, OSDP bus address
      ...                      # see Reader below
```

One `osdp:` component = one CP context on one UART bus, driving 1+ readers
(PDs). `uart_id` must reference a configured `uart:` bus.

## Reader

```yaml
readers:
  - id: front_door
    address: 0

    secure_channel: {...}    # optional, see Secure Channel below

    tamper: {...}             # optional, see Tamper below
    on_keypress: [...]        # optional, automation; see Keypress below
    on_simple_card: {...}     # optional, see Simple card below
    piv_configuration: {...}  # optional, see PIV below
    fido_configuration: {...} # optional, see FIDO below
```

- Status/identity sensors are separate platforms (`binary_sensor`/
  `text_sensor`, see below), referencing the reader by `osdp_id`.

### Secure Channel

```yaml
secure_channel:
  key: !secret osdp_scbk         # 16 bytes / 32 hex characters
  install_mode: true | false     # optional, default false
  enforce: true | false          # optional, default false
```

Options:

- `key`: Required. A 16-byte (32 hex char) string to use as the SCBK key.
- `install_mode`: Optional, defaults to false. Enable to allow adopting a new
  reader using SCBK_D (`30..3F`). Disable after provisioning completes.
- `enforce`: Optional, defaults to false. When set, will refuse cleartext
  connections. Cannot be set with `install_mode` enabled.

### Tamper

```yaml
tamper:
  behavior: none | latch | lockout    # default: none
  flash_store: true | false           # default: false
  on_tamper: [...]                    # automation, no args
```

Behavior may be one of the below values:

- `none`: the tamper binary_sensor tracks the live status bit — set on
  tamper, cleared automatically when the bit clears.
- `latch`: sensor sets on tamper and stays set until the `osdp.clear_tamper`
  action runs, regardless of the live bit.
- `lockout`: same as `latch`, but also instructs the CP to stop consuming
  events until the tamper alarm has been cleared. The CP will still poll the
  reader and perform system logic, but cards/keypresses/etc will be ignored.

By default, the tamper state is only persisted as long as the CP remains alive.
If desired, `flash_store` may be set to save a tamper alert to flash to persist
across boots.

The `on_tamper` automation fires on the first POLL that reports a tamper state.

### Keypress (`on_keypress`)

This automation fires whenever a keypress is detected. The automation will be
passed the current buffer (normally a single character, but possibly more).

Due to the wide number of possibilities for keypad input, implementation logic
must be tuned to each possible setup. No "known PIN list" will be added.

### Simple card (`on_simple_card`)

Standard prox/Wiegand reads — the reader's normal, always-available mode.

```yaml
on_simple_card:
  on_read: [...]         # automation; args: (data: vector<uint8_t>, format: uint8_t, bits: uint16_t)
  cards:                 # optional allow-list
    - "<raw hex>":
        on_success: [...]   # automation, no args — this specific card only
  on_success: [...]      # automation; same args as on_read
  on_failure: [...]      # automation; same args as on_read
```

- `on_read` always fires on every read (logging/relay escape hatch), before
  any authorization.
- If `cards` is absent, standalone authorization is skipped entirely (relay
  only — no `on_success`/`on_failure`).
- If present: raw bytes matched against `cards` entries. Match → that card's
  own `on_success` (if given), then global `on_success`. No match → global
  `on_failure`.
- A held/re-presented card must not re-fire `on_read`/`on_success` on every
  poll — dedupe by (data, time) with a debounce window; only a genuinely new
  presentation (or the same card after being confirmed gone) fires again.

### PIV (`piv_configuration`)

```yaml
piv_configuration:
  certificate_slot: 9E               # optional, default "9E" — 9E is the ONLY slot currently supported
  validation_options:                # optional, global defaults for authorized_cas
    skip_temporal: false             # default false — check cert validity window (needs a clock)
    skip_revocation: false           # default false — validate the cert online via OCSP/CRLs.
    required_ekus: ["2.16.840.1.101.3.6.8"]  # optional, dotted OIDs, ANY-match

  on_detect: [...]         # automation, no args — fires on AID SELECT success, before cert read
  on_read: [...]           # automation; arg: const mbedtls_x509_crt* cert — fires once possession is verified, before authorization
  authorized_certs:        # optional allow-list: pin exact cert by fingerprint
    - "<sha256(der) hex, 64 chars>":
        validation_options: {...}    # optional per-entry override (skip_temporal only meaningful; EKU/revocation N/A for a directly-pinned cert)
        on_success: [...]            # automation, arg: cert — this specific cert only
  authorized_cas:          # optional allow-list: trust any cert signed by a pinned CA key
    - "<leaf AKI>":
        certificate_pem: |                # required, certificate PEM of the CA
          -----BEGIN CERTIFICATE-----
          ...
          -----END CERTIFICATE-----
        validation_options: {...}     # optional per-entry override
        on_success: [...]             # automation, arg: cert — matched-by-this-CA only
  on_success: [...]        # automation; arg: cert
  on_failure: [...]        # automation; args: (reason: PivFailureReason, cert: const mbedtls_x509_crt* or null)
```

PIV mode will always attempt to both extract the certificate (via slot 9E) and
perform a "live" authentication by requiring the smartcard sign some random
data using that certificate. For now, slot 9E is mandatory: there is little 
chance of the same certificate being used for any security-critical purpose,
and per PIV spec it does not require PINs or other forms of authentication.

- `authorized_certs` matches by the exact fingerprint (`SHA-256(DER)`) of the 
  presented certificate.
- `authorized_cas` matches certificates based on the value of the Authority Key
  Identifier extension. Once matched, the public key stored in that AKI entry
  will be used to validate the presented certificate. This does *not* resolve
  intermediate certs: the specific CA must be listed. Authorized CAs may not
  validate themselves.
- If neither `authorized_certs` nor `authorized_cas` are present, the 
  standalone PIV engine is disabled and only `on_read` and `on_failure` will
  be called. Useful for cases where authz is to be delegated to a backend.
- `PivFailureReason` indicates why a certain tap failed.
  - `READ_ERROR`: Applet answered, but cert unreadable/unparseable/unusable.
    The `cert` value will be `null` in this case.
  - `AUTHENTICATION_FAILED`: Digital signature verification failed.
  - `KEY_UNSUPPORTED`: Key type or size is not supported by the built-in
    system.
  - `NOT_AUTHORIZED`: Cert OK, but not known to the internal auth rules.

The `validation_options` argument controls rules for processing certificates.
It only applies to standalone mode. Validation options may be overridden on a
per-fingerprint or per-CA basis. Accepted options are:

- `skip_temporal`: Ignore the NOT_BEFORE and NOT_AFTER fields. Defaults to
  false. If false, the ESPHome firmware will require an accurate time source.

For certificates issued by a CA (and verified under `authorized_cas`), the
following extra options are valid: 

- `skip_revocation`: Ignore checks (via CRL/OCSP) to see if the certificate
  presented has been revoked. If false, the ESPHome firmware will require 
  network access.
- `required_ekus`: Require any of the EKUs listed to be listed in the presented
  certificate *and* the listed CA.
  - If the CA lists no EKUs, this will be fulfilled. 

PIV configurations more complicated than this (e.g. resolving intermediate CAs,
verifying backing identities, etc.) are out of scope for the "simple" behavior
outlined in this project. Users wishing to perform complex logic can outsource
calls via `on_read` and process incoming calls out-of-band. The model as 
designed here is *intentionally kept simple* to make it easier for 
enthusiast-grade users to deploy simple PACS on readers. If it's not something 
that the average home user or nerd is likely to set up, it's not going to be a
focus of our on-device PIV logic.

MFA (e.g. PIN or biometric) is a roadmap item, but likely will need to be
performed out-of-band or via a separate state machine or authentication 
transaction.

When matching certificates, `authorized_certs` is matched *before* 
`authorized_cas`. Certificates that are explicitly listed will be accepted
regardless of CA status (or CA-specific validations).
 
### FIDO2 (`fido_configuration`)

```yaml
fido_configuration:
  relying_party: "pacs://myhouse.net"   # required — RP ID used for getAssertion

  on_detect: [...]        # automation, no args — fires on FIDO applet SELECT success
  on_read: [...]          # automation; arg: FidoAssertion — fires on every completed assertion, before authorization
  handles:                # optional allow-list: enrolled credentialId -> pubkey
    - "<credential_id hex>":
        public_key: |               # required, PEM SubjectPublicKeyInfo
          -----BEGIN PUBLIC KEY-----
          ...
          -----END PUBLIC KEY-----
        on_success: [...]              # automation; arg: FidoAssertion — this handle only
  on_success: [...]        # automation; arg: FidoAssertion
  on_failure: [...]        # automation; args: FidoFailureReason, FidoAssertion?
```

FIDO2 credentials are *required* to be Resident Keys associated with the
Relying Party specified in the configuration. Since there's no way of knowing
what keys to challenge with (and even if we did have that list, it would leak
credential information), the FIDO applet will first list all keys for our RP.
The *first* returned key will be used for authentication; no other keys will be
considered.

Since FIDO2 responses don't contain public key information, the CP will instead
capture a full `FidoAssertion`, containing  fields: `credential_id`, 
`user_handle`, `authenticator_data`, `client_data_hash`, `signature` (all 
`vector<uint8_t>`). Public key resolution and signature validation are the
responsibility of the CP and backend system(s).

- `handles` contains a list of FIDO2 credentials to attempt to resolve offline.
  This is analogous to the `authorized_certs` and `authorized_cas` fields of
  the PIV module.
- If `handles` is not present, only `on_read` or `on_failure` will be called.
- NFC/OSDP transport limits our options somwhat. We don't get origin binding or
  attestation checks. This is considered an acceptable trade-off, but worth
  knowing about for implementation decisions. 
- `FidoFailureReason` indicates why a certain tap failed.
  - `READ_ERROR`: Could not get a full FIDO assertion due to a communication or
    read error. `FidoAssertion` will be `null`.
  - `NO_CREDENTIAL`: FIDO authenticator did not return a credential for the 
    specified RP. `FidoAssertion` will be `null`.
  - `NOT_AUTHORIZED`: Assertion received, but did not match the internal list.

Like the PIV applet, the FIDO applet is designed to be simple. UV/PIN is
explicitly out of scope for ease of implementation and use.


### Credential-detection scheduling (shared PIV/FIDO behavior)

Whenever either `piv_configuration` or `fido_configuration` is present, the
reader needs periodic smart-card probing, which conflicts with ordinary prox
reads (a reader is in exactly one mode — normal or transparent — at a time).
This is implemented on top of `libosdp`'s `trs_dev` branch's own background
presence scan (`osdp_cp_trs_scan_enable`), which owns the actual mode-swap
scheduling — see `libosdp-question.md` and `osdp_trs_engine.h`'s header
comment for why an app-level scheduler isn't needed. The config-visible knob:

```yaml
readers:
  - id: front_door
    ...
    scan_interval: 200ms   # optional, default 200ms
```

Maps directly onto the scan's `mode0_dwell_ms`/`mode1_dwell_ms` (time spent
in normal mode / transparent mode per cycle, respectively). **Lower values
make the scan more aggressive, not gentler** — the reader spends
proportionally *less* time in normal mode as this shrinks, since it's split
roughly evenly between the two modes each cycle. On real hardware at 38400
baud, 75ms starved ordinary prox reads badly enough that cards were missed
outright (the reader was in transparent mode for a large fraction of every
cycle). Prefer the 200ms default, or higher on slower baud rates where a
probe round-trip itself eats more of the dwell window — the opposite
direction from what an earlier draft of this doc said.

## Actions

```yaml
- osdp.set_led:
    id: <reader id>
    led_number: 0                      # optional, default 0
    on_color: none | red | green | amber | blue | magenta | cyan | white   # required
    off_color: none | red | green | amber | blue | magenta | cyan | white  # optional, default none
    on_count: 1                        # optional, default 1 — units of 100ms
    off_count: 0                       # optional, default 0 — 0 = solid on
    duration: 5s                       # optional — temporary if set, permanent if unset

- osdp.beep:
    id: <reader id>
    on_count: 2                        # required, units of 100ms
    off_count: 2                       # required
    rep_count: 1                       # optional, default 1

- osdp.clear_tamper:
    id: <reader id>

- osdp.set_output:
    id: <reader id>
    output_number: 0                   # optional, default 0
    state: on | off                    # required
    duration: 5s                       # optional — temporary if set, permanent if unset
    immediate: false                   # optional, default false — permanent only, mutually exclusive with duration

- osdp.display_text:
    id: <reader id>
    reader_number: 0                   # optional, default 0
    text: "Welcome"                    # required, max 32 chars
    row: 1                             # Optional, starting row for text. One-indexed, defaults to 1.
    column: 1                          # Optional, starting column for text. One-indexed, defaults to 1.
    wrap: false                        # optional, default false
    duration: 5s                       # optional, max 255s — temporary if set, permanent if unset
```

`duration` picks permanent vs. temporary for `set_led`/`set_output`/
`set_text` alike, mapping onto the corresponding permanent/temporary
control codes of `osdp_cmd_led`, `osdp_cmd_output`, and `osdp_cmd_text`
respectively. `immediate` (output only) is mutually exclusive with
`duration` — it only has meaning for a permanent-state change, so setting
both is a config error.

All actions are templatable on their numeric/enum args (ESPHome
`TEMPLATABLE_VALUE` convention) except `clear_tamper`, which takes none.

Other OSDP commands (like `osdp_TDSET`) will be added later (requires
hardware testing). All events listed above will be dependent on capability
reports indicating that the event is _actually_ supported.  

## Sensor platforms

```yaml
binary_sensor:
  - platform: osdp
    osdp_id: <reader id>
    type: online | secure_channel | tamper | power
    name: "..."

text_sensor:
  - platform: osdp
    osdp_id: <reader id>
    type: firmware_version | serial_number | vendor_code | model | version
    name: "..."
```

All sensors are optional, and multiple can be exposed per-reader (though there
probably isn't a great reason to do that).

Binary sensors attempt to default to "sane" device classes where possible.

Text sensors publish on the reader coming online: `firmware_version` as
`major.minor.build`, `serial_number` as 8 hex digits, `vendor_code` as a
3-byte OUI in 6 hex digits, `model`/`version` as plain decimal.
