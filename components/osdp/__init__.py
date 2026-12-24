"""OSDP control panel component.

Implements the config surface documented in docs/greenfield/config-schema.md
against libosdp v4.0.1 or later (master) from https://github.com/osdp-dev/libosdp (vendored
as a submodule at components/osdp/libosdp). See docs/greenfield/flows.md for
the runtime behavior this is meant to produce and
docs/greenfield/libosdp-question.md for why the C++ side is a thin
event-driven adapter rather than a hand-rolled protocol stack.

PIV/FIDO smart-card credential exchange (config-schema.md's
piv_configuration/fido_configuration, flows.md §5/§6) runs over libosdp's TRS
(transparent reader support) subsystem -- see osdp_trs_engine.{h,cpp} for the
shared session state machine and osdp_piv_authlet.{h,cpp}/osdp_fido_authlet.
{h,cpp} for the two credential exchanges built on top of it. libosdp's own
native, non-TRS PIV command family (PIVDATA/GENAUTH/CRAUTH) is deliberately
not used -- see osdp_piv_authlet.h's header comment and the project's
transparency-implementation plan for why.
"""

import json
import logging
import os
import re
import subprocess

import esphome.codegen as cg
import esphome.config_validation as cv
from esphome import automation
from esphome.components import uart
from esphome.const import (
    CONF_ADDRESS,
    CONF_DURATION,
    CONF_ID,
    CONF_KEY,
    CONF_ROW,
    CONF_STATE,
    CONF_TEXT,
    CONF_TRIGGER_ID,
    CONF_UART_ID,
)
from esphome.core import CORE

CONF_COLUMN = "column"

_LOGGER = logging.getLogger(__name__)

CODEOWNERS = ["@kazwolfe"]
DEPENDENCIES = ["uart"]
MULTI_CONF = True

# ---------------------------------------------------------------------------
# Namespace / C++ types
# ---------------------------------------------------------------------------

osdp_ns = cg.esphome_ns.namespace("osdp")
OSDPComponent = osdp_ns.class_("OSDPComponent", cg.Component)
OSDPReader = osdp_ns.class_("OSDPReader")
LedColor = osdp_ns.enum("LedColor", is_class=True)
TamperBehavior = osdp_ns.enum("TamperBehavior", is_class=True)

PivAuthlet = osdp_ns.class_("PivAuthlet")
FidoAuthlet = osdp_ns.class_("FidoAuthlet")
MbedtlsX509Crt = cg.global_ns.class_("mbedtls_x509_crt")
MbedtlsX509CrtPtr = MbedtlsX509Crt.operator("ptr")
FidoAssertion = osdp_ns.struct("FidoAssertion")
FidoAssertionPtr = FidoAssertion.operator("ptr")

SetLedAction = osdp_ns.class_("SetLedAction", automation.Action)
BeepAction = osdp_ns.class_("BeepAction", automation.Action)
ClearTamperAction = osdp_ns.class_("ClearTamperAction", automation.Action)
SetOutputAction = osdp_ns.class_("SetOutputAction", automation.Action)
DisplayTextAction = osdp_ns.class_("DisplayTextAction", automation.Action)

# ---------------------------------------------------------------------------
# Config keys not already in esphome.const
# ---------------------------------------------------------------------------

CONF_READERS = "readers"
CONF_OSDP_ID = "osdp_id"

CONF_SECURE_CHANNEL = "secure_channel"
CONF_INSTALL_MODE = "install_mode"
CONF_ENFORCE = "enforce"

CONF_TAMPER = "tamper"
CONF_BEHAVIOR = "behavior"
CONF_FLASH_STORE = "flash_store"
CONF_ON_TAMPER = "on_tamper"

CONF_ON_KEYPRESS = "on_keypress"

CONF_ON_SIMPLE_CARD = "on_simple_card"
CONF_ON_READ = "on_read"
CONF_ON_SUCCESS = "on_success"
CONF_ON_FAILURE = "on_failure"
CONF_CARDS = "cards"

CONF_SCAN_INTERVAL = "scan_interval"

CONF_PIV_CONFIGURATION = "piv_configuration"
CONF_CERTIFICATE_SLOT = "certificate_slot"
CONF_VALIDATION_OPTIONS = "validation_options"
CONF_SKIP_TEMPORAL = "skip_temporal"
CONF_SKIP_REVOCATION = "skip_revocation"
CONF_REQUIRED_EKUS = "required_ekus"
CONF_ON_DETECT = "on_detect"
CONF_AUTHORIZED_CERTS = "authorized_certs"
CONF_AUTHORIZED_CAS = "authorized_cas"
CONF_CERTIFICATE_PEM = "certificate_pem"

CONF_FIDO_CONFIGURATION = "fido_configuration"
CONF_RELYING_PARTY = "relying_party"
CONF_HANDLES = "handles"
CONF_PUBLIC_KEY = "public_key"

CONF_LED_NUMBER = "led_number"
CONF_ON_COLOR = "on_color"
CONF_OFF_COLOR = "off_color"
CONF_ON_COUNT = "on_count"
CONF_OFF_COUNT = "off_count"
CONF_REP_COUNT = "rep_count"
CONF_OUTPUT_NUMBER = "output_number"
CONF_IMMEDIATE = "immediate"
CONF_READER_NUMBER = "reader_number"
CONF_WRAP = "wrap"

# ---------------------------------------------------------------------------
# Small validators
# ---------------------------------------------------------------------------


def _validate_hex_bytes(nbytes):
    def validator(value):
        s = cv.string_strict(value)
        if len(s) != nbytes * 2:
            raise cv.Invalid(f"Must be exactly {nbytes * 2} hex characters ({nbytes} bytes)")
        try:
            return bytes.fromhex(s)
        except ValueError as e:
            raise cv.Invalid(f"Must be valid hex: {e}") from e

    return validator


validate_scbk = _validate_hex_bytes(16)
validate_fingerprint = _validate_hex_bytes(32)


def validate_hex_string(value):
    # Authority Key Identifiers aren't a fixed length (RFC 5280 leaves the
    # keyIdentifier's construction to the issuer, commonly a 20-byte SHA-1
    # hash but not guaranteed), so this only checks "even-length hex",
    # unlike _validate_hex_bytes' fixed byte count.
    s = cv.string_strict(value)
    if len(s) == 0 or len(s) % 2 != 0:
        raise cv.Invalid("Must be a non-empty, even-length hex string")
    try:
        bytes.fromhex(s)
    except ValueError as e:
        raise cv.Invalid(f"Must be valid hex: {e}") from e
    return s.lower()


def _bytes_to_cpp_vector(raw: bytes) -> cg.RawExpression:
    body = ", ".join(f"0x{b:02X}" for b in raw)
    return cg.RawExpression(f"std::vector<uint8_t>{{{body}}}")


def _hex_string_to_cpp_vector(value: str) -> cg.RawExpression:
    return _bytes_to_cpp_vector(bytes.fromhex(value))


LED_COLORS = {
    "none": LedColor.LED_COLOR_NONE,
    "red": LedColor.LED_COLOR_RED,
    "green": LedColor.LED_COLOR_GREEN,
    "amber": LedColor.LED_COLOR_AMBER,
    "blue": LedColor.LED_COLOR_BLUE,
    "magenta": LedColor.LED_COLOR_MAGENTA,
    "cyan": LedColor.LED_COLOR_CYAN,
    "white": LedColor.LED_COLOR_WHITE,
}

TAMPER_BEHAVIORS = ["none", "latch", "lockout"]

# ---------------------------------------------------------------------------
# Secure channel / tamper / keypress / simple card
# ---------------------------------------------------------------------------

SECURE_CHANNEL_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_KEY): validate_scbk,
        cv.Optional(CONF_INSTALL_MODE, default=False): cv.boolean,
        cv.Optional(CONF_ENFORCE, default=False): cv.boolean,
    }
)


def _validate_secure_channel(config):
    if config.get(CONF_INSTALL_MODE) and config.get(CONF_ENFORCE):
        raise cv.Invalid("install_mode and enforce may not both be set")
    return config


SECURE_CHANNEL_SCHEMA = cv.All(SECURE_CHANNEL_SCHEMA, _validate_secure_channel)

TAMPER_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_BEHAVIOR, default="none"): cv.one_of(*TAMPER_BEHAVIORS, lower=True),
        cv.Optional(CONF_FLASH_STORE, default=False): cv.boolean,
        cv.Optional(CONF_ON_TAMPER): automation.validate_automation(single=True),
    }
)

SIMPLE_CARD_ENTRY_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_ON_READ): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(automation.Trigger.template())}
        )
    }
)

SIMPLE_CARD_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_ON_READ): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_SUCCESS): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_FAILURE): automation.validate_automation(single=True),
        cv.Optional(CONF_CARDS): cv.All(
            cv.ensure_list(cv.Schema({cv.string_strict: SIMPLE_CARD_ENTRY_SCHEMA})),
        ),
    }
)

# ---------------------------------------------------------------------------
# PIV / FIDO
# ---------------------------------------------------------------------------

OID_RE = re.compile(r"^\d+(\.\d+)*$")


def _validate_oid(value):
    value = cv.string_strict(value)
    if not OID_RE.match(value):
        raise cv.Invalid(f"'{value}' is not a valid dotted OID")
    return value


def _dotted_oid_to_der(oid: str) -> bytes:
    # DER OID *content* octets only (no leading tag/length byte) -- matches
    # what mbedtls's parsed mbedtls_x509_sequence.buf holds per arc, so this
    # is directly memcmp-able against a parsed cert's ext_key_usage entries.
    arcs = [int(a) for a in oid.split(".")]
    out = bytearray([arcs[0] * 40 + arcs[1]])
    for arc in arcs[2:]:
        chunk = [arc & 0x7F]
        arc >>= 7
        while arc:
            chunk.append((arc & 0x7F) | 0x80)
            arc >>= 7
        out.extend(reversed(chunk))
    return bytes(out)


def _oid_list_to_cpp_vector(oids: list[str]) -> cg.RawExpression:
    inner = ", ".join(str(_bytes_to_cpp_vector(_dotted_oid_to_der(oid))) for oid in oids)
    return cg.RawExpression(f"std::vector<std::vector<uint8_t>>{{{inner}}}")


PIV_VALIDATION_OPTIONS_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_SKIP_TEMPORAL, default=False): cv.boolean,
        cv.Optional(CONF_SKIP_REVOCATION, default=False): cv.boolean,
        cv.Optional(CONF_REQUIRED_EKUS): cv.ensure_list(_validate_oid),
    }
)

PIV_CERT_ENTRY_SCHEMA = cv.Schema(
    {
        cv.Optional(CONF_VALIDATION_OPTIONS): PIV_VALIDATION_OPTIONS_SCHEMA,
        cv.Optional(CONF_ON_SUCCESS): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(automation.Trigger.template(MbedtlsX509CrtPtr))}
        ),
    }
)

PIV_CA_ENTRY_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_CERTIFICATE_PEM): cv.string_strict,
        cv.Optional(CONF_VALIDATION_OPTIONS): PIV_VALIDATION_OPTIONS_SCHEMA,
        cv.Optional(CONF_ON_SUCCESS): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(automation.Trigger.template(MbedtlsX509CrtPtr))}
        ),
    }
)

PIV_CONFIGURATION_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(PivAuthlet),
        cv.Optional(CONF_CERTIFICATE_SLOT, default="9E"): cv.one_of("9E", upper=True),
        cv.Optional(CONF_VALIDATION_OPTIONS): PIV_VALIDATION_OPTIONS_SCHEMA,
        cv.Optional(CONF_ON_DETECT): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_READ): automation.validate_automation(single=True),
        cv.Optional(CONF_AUTHORIZED_CERTS): cv.ensure_list(cv.Schema({validate_fingerprint: PIV_CERT_ENTRY_SCHEMA})),
        cv.Optional(CONF_AUTHORIZED_CAS): cv.ensure_list(cv.Schema({validate_hex_string: PIV_CA_ENTRY_SCHEMA})),
        cv.Optional(CONF_ON_SUCCESS): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_FAILURE): automation.validate_automation(single=True),
    }
)

# relying_party is embedded in a CTAP2 getAssertion request wrapped in a
# fixed OSDP_TRS_APDU_MAX_LEN (258-byte) APDU (TrsEngine::send_apdu());
# capping well under the remaining budget after fixed CBOR/framing overhead
# (~53 bytes) leaves headroom.
_FIDO_RELYING_PARTY_MAX_BYTES = 180


def _validate_relying_party(value):
    s = cv.string_strict(value)
    encoded_len = len(s.encode("utf-8"))
    if encoded_len > _FIDO_RELYING_PARTY_MAX_BYTES:
        raise cv.Invalid(
            f"relying_party is {encoded_len} bytes encoded, but must be at most "
            f"{_FIDO_RELYING_PARTY_MAX_BYTES} -- it's embedded in a fixed-size OSDP TRS APDU "
            "alongside the rest of the CTAP2 getAssertion request."
        )
    return s


FIDO_HANDLE_ENTRY_SCHEMA = cv.Schema(
    {
        cv.Required(CONF_PUBLIC_KEY): cv.string_strict,
        cv.Optional(CONF_ON_SUCCESS): automation.validate_automation(
            {cv.GenerateID(CONF_TRIGGER_ID): cv.declare_id(automation.Trigger.template(FidoAssertionPtr))}
        ),
    }
)

FIDO_CONFIGURATION_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(FidoAuthlet),
        cv.Required(CONF_RELYING_PARTY): _validate_relying_party,
        cv.Optional(CONF_ON_DETECT): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_READ): automation.validate_automation(single=True),
        cv.Optional(CONF_HANDLES): cv.ensure_list(cv.Schema({cv.string_strict: FIDO_HANDLE_ENTRY_SCHEMA})),
        cv.Optional(CONF_ON_SUCCESS): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_FAILURE): automation.validate_automation(single=True),
    }
)

# ---------------------------------------------------------------------------
# Reader / component schema
# ---------------------------------------------------------------------------

READER_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(OSDPReader),
        cv.Required(CONF_ADDRESS): cv.int_range(min=0, max=126),
        # secure_channel is only ever a nested object -- SECURE_CHANNEL_SCHEMA
        # requires `key`, so there's no way to enable install_mode/enforce
        # without one.
        cv.Optional(CONF_SECURE_CHANNEL): SECURE_CHANNEL_SCHEMA,
        cv.Optional(CONF_TAMPER): TAMPER_SCHEMA,
        cv.Optional(CONF_ON_KEYPRESS): automation.validate_automation(single=True),
        cv.Optional(CONF_ON_SIMPLE_CARD): SIMPLE_CARD_SCHEMA,
        cv.Optional(CONF_PIV_CONFIGURATION): PIV_CONFIGURATION_SCHEMA,
        cv.Optional(CONF_FIDO_CONFIGURATION): FIDO_CONFIGURATION_SCHEMA,
        cv.Optional(CONF_SCAN_INTERVAL, default="200ms"): cv.positive_time_period_milliseconds,
    }
)

CONFIG_SCHEMA = cv.Schema(
    {
        cv.GenerateID(): cv.declare_id(OSDPComponent),
        cv.Required(CONF_UART_ID): cv.use_id(uart.UARTComponent),
        cv.Required(CONF_READERS): cv.ensure_list(READER_SCHEMA),
    }
).extend(cv.COMPONENT_SCHEMA)


# ---------------------------------------------------------------------------
# Code generation
# ---------------------------------------------------------------------------


async def _build_simple_card(reader_var, config):
    if CONF_ON_READ in config:
        await automation.build_automation(
            reader_var.get_card_on_read_trigger(), [(cg.std_vector.template(cg.uint8), "data"), (cg.uint8, "format"), (cg.uint16, "bits")], config[CONF_ON_READ]
        )
    if CONF_ON_SUCCESS in config:
        await automation.build_automation(
            reader_var.get_card_on_success_trigger(),
            [(cg.std_vector.template(cg.uint8), "data"), (cg.uint8, "format"), (cg.uint16, "bits")],
            config[CONF_ON_SUCCESS],
        )
    if CONF_ON_FAILURE in config:
        await automation.build_automation(
            reader_var.get_card_on_failure_trigger(),
            [(cg.std_vector.template(cg.uint8), "data"), (cg.uint8, "format"), (cg.uint16, "bits")],
            config[CONF_ON_FAILURE],
        )

    for card_map in config.get(CONF_CARDS, []):
        for raw_hex, entry_config in card_map.items():
            cg.add(reader_var.set_simple_card_configured(True))
            data_expr = _bytes_to_cpp_vector(bytes.fromhex(raw_hex))
            trigger_expr = cg.RawExpression("nullptr")
            # Only the first on_read automation entry becomes this card's
            # trigger -- SimpleCardEntry holds a single trigger pointer.
            for trig_conf in entry_config.get(CONF_ON_READ, [])[:1]:
                trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID])
                await automation.build_automation(trig, [], trig_conf)
                trigger_expr = trig
            cg.add(
                reader_var.add_simple_card_entry(
                    cg.StructInitializer(
                        "esphome::osdp::SimpleCardEntry", ("data", data_expr), ("on_read_trigger", trigger_expr)
                    )
                )
            )


def _bytes_to_cpp_array32(raw: bytes) -> cg.RawExpression:
    body = ", ".join(f"0x{b:02X}" for b in raw)
    return cg.RawExpression(f"std::array<uint8_t, 32>{{{body}}}")


async def _build_piv(reader_var, config):
    cg.add_define("USE_OSDP_PIV")
    piv_var = cg.new_Pvariable(config[CONF_ID], reader_var)
    cg.add(reader_var.add_authlet(piv_var))

    vopts = config.get(CONF_VALIDATION_OPTIONS, {})
    cg.add(
        piv_var.set_validation_options(
            vopts.get(CONF_SKIP_TEMPORAL, False),
            vopts.get(CONF_SKIP_REVOCATION, False),
            _oid_list_to_cpp_vector(vopts.get(CONF_REQUIRED_EKUS, [])),
        )
    )
    if not vopts.get(CONF_SKIP_REVOCATION, False):
        _LOGGER.warning(
            "piv_configuration: skip_revocation is false, but certificate revocation "
            "checking (OCSP/CRL) is not implemented yet -- treated as skipped regardless."
        )

    if CONF_ON_DETECT in config:
        await automation.build_automation(piv_var.get_on_detect_trigger(), [], config[CONF_ON_DETECT])
    if CONF_ON_READ in config:
        await automation.build_automation(
            piv_var.get_on_read_trigger(), [(MbedtlsX509CrtPtr, "cert")], config[CONF_ON_READ]
        )
    if CONF_ON_SUCCESS in config:
        await automation.build_automation(
            piv_var.get_on_success_trigger(), [(MbedtlsX509CrtPtr, "cert")], config[CONF_ON_SUCCESS]
        )
    if CONF_ON_FAILURE in config:
        await automation.build_automation(
            piv_var.get_on_failure_trigger(),
            [(cg.int_, "reason"), (MbedtlsX509CrtPtr, "cert")],
            config[CONF_ON_FAILURE],
        )

    for cert_map in config.get(CONF_AUTHORIZED_CERTS, []):
        for fingerprint, entry_conf in cert_map.items():
            # validate_fingerprint already turned the YAML hex string into
            # raw bytes as the dict key.
            trigger_expr = cg.RawExpression("nullptr")
            for trig_conf in entry_conf.get(CONF_ON_SUCCESS, []):
                trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID])
                await automation.build_automation(trig, [(MbedtlsX509CrtPtr, "cert")], trig_conf)
                trigger_expr = trig
            entry_vopts = entry_conf.get(CONF_VALIDATION_OPTIONS, {})
            skip_temporal = entry_vopts.get(CONF_SKIP_TEMPORAL, vopts.get(CONF_SKIP_TEMPORAL, False))
            # required_ekus is deliberately NOT resolved/passed here: EKU is
            # N/A for a cert pinned by exact fingerprint (config-schema.md).
            cg.add(
                piv_var.add_authorized_cert(
                    _bytes_to_cpp_array32(fingerprint),
                    skip_temporal,
                    trigger_expr,
                )
            )

    for ca_map in config.get(CONF_AUTHORIZED_CAS, []):
        for aki_hex, entry_conf in ca_map.items():
            trigger_expr = cg.RawExpression("nullptr")
            for trig_conf in entry_conf.get(CONF_ON_SUCCESS, []):
                trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID])
                await automation.build_automation(trig, [(MbedtlsX509CrtPtr, "cert")], trig_conf)
                trigger_expr = trig
            entry_vopts = entry_conf.get(CONF_VALIDATION_OPTIONS, {})
            skip_temporal = entry_vopts.get(CONF_SKIP_TEMPORAL, vopts.get(CONF_SKIP_TEMPORAL, False))
            required_ekus = entry_vopts.get(CONF_REQUIRED_EKUS, vopts.get(CONF_REQUIRED_EKUS, []))
            cg.add(
                piv_var.add_authorized_ca(
                    _bytes_to_cpp_vector(bytes.fromhex(aki_hex)),
                    entry_conf[CONF_CERTIFICATE_PEM],
                    skip_temporal,
                    _oid_list_to_cpp_vector(required_ekus),
                    trigger_expr,
                )
            )


async def _build_fido(reader_var, config):
    cg.add_define("USE_OSDP_FIDO")
    fido_var = cg.new_Pvariable(config[CONF_ID], reader_var, config[CONF_RELYING_PARTY])
    cg.add(reader_var.add_authlet(fido_var))

    if CONF_ON_DETECT in config:
        await automation.build_automation(fido_var.get_on_detect_trigger(), [], config[CONF_ON_DETECT])
    if CONF_ON_READ in config:
        await automation.build_automation(
            fido_var.get_on_read_trigger(), [(FidoAssertionPtr, "assertion")], config[CONF_ON_READ]
        )
    if CONF_ON_SUCCESS in config:
        await automation.build_automation(
            fido_var.get_on_success_trigger(), [(FidoAssertionPtr, "assertion")], config[CONF_ON_SUCCESS]
        )
    if CONF_ON_FAILURE in config:
        await automation.build_automation(
            fido_var.get_on_failure_trigger(),
            [(cg.int_, "reason"), (FidoAssertionPtr, "assertion")],
            config[CONF_ON_FAILURE],
        )

    for handle_map in config.get(CONF_HANDLES, []):
        for cred_id_hex, entry_conf in handle_map.items():
            trigger_expr = cg.RawExpression("nullptr")
            for trig_conf in entry_conf.get(CONF_ON_SUCCESS, []):
                trig = cg.new_Pvariable(trig_conf[CONF_TRIGGER_ID])
                await automation.build_automation(trig, [(FidoAssertionPtr, "assertion")], trig_conf)
                trigger_expr = trig
            cg.add(
                fido_var.add_handle(
                    _bytes_to_cpp_vector(bytes.fromhex(cred_id_hex)),
                    # A plain string, not a multi-line R"pem(...)pem" raw
                    # string -- ESPHome's C++ writer re-indents continuation
                    # lines of multi-line statements, which corrupted the PEM
                    # body enough to fail mbedtls's base64 decode on real
                    # hardware. cg's StringLiteral escapes newlines instead.
                    entry_conf[CONF_PUBLIC_KEY],
                    trigger_expr,
                )
            )


async def to_code(config):
    cg.add_define("USE_OSDP")

    uart_component = await cg.get_variable(config[CONF_UART_ID])
    var = cg.new_Pvariable(config[CONF_ID])
    await cg.register_component(var, config)
    cg.add(var.set_uart(uart_component))

    trs_needed = False
    piv_needed = False

    for reader_conf in config[CONF_READERS]:
        reader_var = cg.new_Pvariable(reader_conf[CONF_ID])
        cg.add(reader_var.set_address(reader_conf[CONF_ADDRESS]))
        cg.add(var.register_reader(reader_var))

        # Secure channel.
        sc = reader_conf.get(CONF_SECURE_CHANNEL)
        if sc is not None:
            cg.add(reader_var.set_scbk(_bytes_to_cpp_vector(sc[CONF_KEY])))
            cg.add(reader_var.set_install_mode(sc[CONF_INSTALL_MODE]))
            cg.add(reader_var.set_enforce_secure(sc[CONF_ENFORCE]))
        else:
            _LOGGER.warning(
                "Reader at address %s has no secure_channel configured! Credentials may be sent in the clear over the wire.",
                reader_conf[CONF_ADDRESS],
            )

        # Tamper.
        tamper = reader_conf.get(CONF_TAMPER)
        if tamper is not None:
            behavior_map = {
                "none": TamperBehavior.TAMPER_BEHAVIOR_NONE,
                "latch": TamperBehavior.TAMPER_BEHAVIOR_LATCH,
                "lockout": TamperBehavior.TAMPER_BEHAVIOR_LOCKOUT,
            }
            cg.add(reader_var.set_tamper_behavior(behavior_map[tamper[CONF_BEHAVIOR]]))
            cg.add(reader_var.set_tamper_flash_store(tamper[CONF_FLASH_STORE]))
            if CONF_ON_TAMPER in tamper:
                await automation.build_automation(reader_var.get_tamper_trigger(), [], tamper[CONF_ON_TAMPER])

        # Keypress.
        if CONF_ON_KEYPRESS in reader_conf:
            await automation.build_automation(
                reader_var.get_keypress_trigger(), [(cg.uint8, "x")], reader_conf[CONF_ON_KEYPRESS]
            )

        # Simple card.
        simple_card = reader_conf.get(CONF_ON_SIMPLE_CARD)
        if simple_card is not None:
            cg.add(reader_var.set_simple_card_configured(True))
            await _build_simple_card(reader_var, simple_card)

        if CONF_PIV_CONFIGURATION in reader_conf or CONF_FIDO_CONFIGURATION in reader_conf:
            trs_needed = True
            cg.add(reader_var.set_trs_enabled(True))
            cg.add(reader_var.set_scan_interval(reader_conf[CONF_SCAN_INTERVAL].total_milliseconds))
            if CONF_PIV_CONFIGURATION in reader_conf:
                piv_needed = True
                await _build_piv(reader_var, reader_conf[CONF_PIV_CONFIGURATION])
            if CONF_FIDO_CONFIGURATION in reader_conf:
                await _build_fido(reader_var, reader_conf[CONF_FIDO_CONFIGURATION])

    if trs_needed:
        cg.add_define("USE_OSDP_TRANSPARENT")

    _setup_libosdp_build(trs_needed, piv_needed)


# ---------------------------------------------------------------------------
# Actions
# ---------------------------------------------------------------------------

OSDP_READER_ACTION_SCHEMA = {cv.GenerateID(): cv.use_id(OSDPReader)}


@automation.register_action(
    "osdp.set_led",
    SetLedAction,
    cv.Schema(
        {
            **OSDP_READER_ACTION_SCHEMA,
            cv.Optional(CONF_LED_NUMBER, default=0): cv.templatable(cv.uint8_t),
            cv.Required(CONF_ON_COLOR): cv.templatable(cv.enum(LED_COLORS, lower=True)),
            cv.Optional(CONF_OFF_COLOR, default="none"): cv.templatable(cv.enum(LED_COLORS, lower=True)),
            cv.Optional(CONF_ON_COUNT, default=1): cv.templatable(cv.uint8_t),
            cv.Optional(CONF_OFF_COUNT, default=0): cv.templatable(cv.uint8_t),
            cv.Optional(CONF_DURATION): cv.templatable(cv.positive_time_period_milliseconds),
        }
    ),
    synchronous=False,
)
async def osdp_set_led_to_code(config, action_id, template_arg, args):
    var = cg.new_Pvariable(action_id, template_arg)
    await cg.register_parented(var, config[CONF_ID])
    cg.add(var.set_led_number(await cg.templatable(config[CONF_LED_NUMBER], args, cg.uint8)))
    cg.add(var.set_on_color(await cg.templatable(config[CONF_ON_COLOR], args, LedColor)))
    cg.add(var.set_off_color(await cg.templatable(config[CONF_OFF_COLOR], args, LedColor)))
    cg.add(var.set_on_count(await cg.templatable(config[CONF_ON_COUNT], args, cg.uint8)))
    cg.add(var.set_off_count(await cg.templatable(config[CONF_OFF_COUNT], args, cg.uint8)))
    if CONF_DURATION in config:
        cg.add(var.set_has_duration(True))
        cg.add(var.set_duration(await cg.templatable(config[CONF_DURATION], args, cg.uint32)))
    return var


@automation.register_action(
    "osdp.beep",
    BeepAction,
    cv.Schema(
        {
            **OSDP_READER_ACTION_SCHEMA,
            cv.Required(CONF_ON_COUNT): cv.templatable(cv.uint8_t),
            cv.Required(CONF_OFF_COUNT): cv.templatable(cv.uint8_t),
            cv.Optional(CONF_REP_COUNT, default=1): cv.templatable(cv.uint8_t),
        }
    ),
    synchronous=False,
)
async def osdp_beep_to_code(config, action_id, template_arg, args):
    var = cg.new_Pvariable(action_id, template_arg)
    await cg.register_parented(var, config[CONF_ID])
    cg.add(var.set_on_count(await cg.templatable(config[CONF_ON_COUNT], args, cg.uint8)))
    cg.add(var.set_off_count(await cg.templatable(config[CONF_OFF_COUNT], args, cg.uint8)))
    cg.add(var.set_rep_count(await cg.templatable(config[CONF_REP_COUNT], args, cg.uint8)))
    return var


@automation.register_action(
    "osdp.clear_tamper",
    ClearTamperAction,
    cv.Schema(OSDP_READER_ACTION_SCHEMA),
    synchronous=False,
)
async def osdp_clear_tamper_to_code(config, action_id, template_arg, args):
    var = cg.new_Pvariable(action_id, template_arg)
    await cg.register_parented(var, config[CONF_ID])
    return var


def _validate_set_output(config):
    if CONF_DURATION in config and config.get(CONF_IMMEDIATE):
        raise cv.Invalid("duration and immediate are mutually exclusive")
    return config


@automation.register_action(
    "osdp.set_output",
    SetOutputAction,
    cv.All(
        cv.Schema(
            {
                **OSDP_READER_ACTION_SCHEMA,
                cv.Optional(CONF_OUTPUT_NUMBER, default=0): cv.templatable(cv.uint8_t),
                cv.Required(CONF_STATE): cv.templatable(cv.boolean),
                cv.Optional(CONF_DURATION): cv.templatable(cv.positive_time_period_milliseconds),
                cv.Optional(CONF_IMMEDIATE, default=False): cv.boolean,
            }
        ),
        _validate_set_output,
    ),
    synchronous=False,
)
async def osdp_set_output_to_code(config, action_id, template_arg, args):
    var = cg.new_Pvariable(action_id, template_arg)
    await cg.register_parented(var, config[CONF_ID])
    cg.add(var.set_output_number(await cg.templatable(config[CONF_OUTPUT_NUMBER], args, cg.uint8)))
    cg.add(var.set_state(await cg.templatable(config[CONF_STATE], args, bool)))
    cg.add(var.set_immediate(config[CONF_IMMEDIATE]))
    if CONF_DURATION in config:
        cg.add(var.set_has_duration(True))
        cg.add(var.set_duration(await cg.templatable(config[CONF_DURATION], args, cg.uint32)))
    return var


@automation.register_action(
    "osdp.display_text",
    DisplayTextAction,
    cv.Schema(
        {
            **OSDP_READER_ACTION_SCHEMA,
            cv.Optional(CONF_READER_NUMBER, default=0): cv.templatable(cv.uint8_t),
            cv.Required(CONF_TEXT): cv.templatable(cv.string),
            cv.Optional(CONF_ROW, default=1): cv.templatable(cv.uint8_t),
            cv.Optional(CONF_COLUMN, default=1): cv.templatable(cv.uint8_t),
            cv.Optional(CONF_WRAP, default=False): cv.templatable(cv.boolean),
            cv.Optional(CONF_DURATION): cv.templatable(
                cv.All(cv.positive_time_period_milliseconds, cv.Range(max=cv.TimePeriod(seconds=255)))
            ),
        }
    ),
    synchronous=False,
)
async def osdp_display_text_to_code(config, action_id, template_arg, args):
    var = cg.new_Pvariable(action_id, template_arg)
    await cg.register_parented(var, config[CONF_ID])
    cg.add(var.set_reader_number(await cg.templatable(config[CONF_READER_NUMBER], args, cg.uint8)))
    cg.add(var.set_text(await cg.templatable(config[CONF_TEXT], args, cg.std_string)))
    cg.add(var.set_row(await cg.templatable(config[CONF_ROW], args, cg.uint8)))
    cg.add(var.set_column(await cg.templatable(config[CONF_COLUMN], args, cg.uint8)))
    cg.add(var.set_wrap(await cg.templatable(config[CONF_WRAP], args, bool)))
    if CONF_DURATION in config:
        cg.add(var.set_has_duration(True))
        cg.add(var.set_duration(await cg.templatable(config[CONF_DURATION], args, cg.uint32)))
    return var


# ---------------------------------------------------------------------------
# libosdp build glue
#
# ESPHome's own source copier does not recurse into nested C++ trees, and (on
# current ESPHome/ESP-IDF) PlatformIO's `symlink://` library trick doesn't
# apply either -- the ESP-IDF toolchain converts PlatformIO libraries into
# managed ESP-IDF components and rejects local filesystem specs outright.
# Instead, the libosdp + its vendored `utils` submodule are wrapped as a
# single local ESP-IDF component whose CMakeLists.txt references the
# submodule's sources by relative path, registered via
# esp32.add_idf_component(path=...) -- see docs/greenfield/AGENT_NOTES.md for
# the ESPHome-copier gotcha this works around.
# ---------------------------------------------------------------------------

_COMPONENT_DIR = os.path.dirname(__file__)
_LIBOSDP_DIR = os.path.join(_COMPONENT_DIR, "libosdp")
_UTILS_DIR = os.path.join(_LIBOSDP_DIR, "utils")

_LIBOSDP_SOURCES = [
    "src/osdp_common.c",
    "src/osdp_phy.c",
    "src/osdp_pd.c",
    "src/osdp_cp.c",
    "src/osdp_sc.c",
    "src/osdp_file.c",
    "src/osdp_multipart.c",
    "src/osdp_piv.c",
    "src/osdp_bio.c",
    "src/osdp_metrics.c",
]

# libosdp's mbedtls backend needs the legacy mbedtls/aes.h, which mbedTLS 4
# (ESP-IDF 6 and later) removed. Those builds use libosdp's PSA backend instead.
_LIBOSDP_CRYPTO_LEGACY = "src/crypto/mbedtls.c"
_LIBOSDP_CRYPTO_PSA = "src/crypto/psa.c"
_IDF_MBEDTLS4_MAJOR = 6

_UTILS_SOURCES = [
    "utils/src/utils.c",
    "utils/src/list.c",
    "utils/src/queue.c",
    "utils/src/disjoint_set.c",
    "utils/src/crc16.c",
    "utils/src/logger.c",
]

_OSDP_CONFIG_H_IN = os.path.join(_LIBOSDP_DIR, "src", "osdp_config.h.in")
_LIBOSDP_CMAKELISTS = os.path.join(_LIBOSDP_DIR, "CMakeLists.txt")


def _libosdp_version() -> str:
    # Same source of truth libosdp's own ESP-IDF component reads.
    with open(_LIBOSDP_CMAKELISTS, encoding="utf-8") as f:
        content = f.read()
    version = re.search(r"^project\(libosdp VERSION (\d+\.\d+\.\d+)", content, re.MULTILINE)
    prerelease = re.search(r'^set\(LIBOSDP_PRERELEASE "([^"]*)"', content, re.MULTILINE)
    if not version:
        raise cv.Invalid(f"Cannot find the libosdp version in {_LIBOSDP_CMAKELISTS}")
    suffix = f"-{prerelease.group(1)}" if prerelease and prerelease.group(1) else ""
    return version.group(1) + suffix


_OSDP_CONFIG_H_SUBST = {
    "PROJECT_VERSION": "esphome-osdp",
    "PROJECT_NAME": "libosdp",
    "GIT_BRANCH": "master",
    "GIT_REV": "unknown",
    "GIT_TAG": "unknown",
    "GIT_DIFF": "",
    "REPO_ROOT": "",
}


def _render_osdp_config_h() -> str:
    # osdp_config.h is normally produced by CMake's configure_file() against
    # osdp_config.h.in; we're not running that CMake build, so reproduce the
    # substitution by hand. Everything past the @VAR@ header is plain
    # #ifndef/#define defaults, copied through unchanged.
    with open(_OSDP_CONFIG_H_IN, encoding="utf-8") as f:
        content = f.read()
    substitutions = dict(_OSDP_CONFIG_H_SUBST, LIBOSDP_VERSION_STR=_libosdp_version())
    for key, value in substitutions.items():
        content = content.replace(f"@{key}@", value)
    return content

_IDF_COMPONENT_NAME = "esphome_osdp_libosdp"


def _cmake_list(items):
    return "\n".join(f'        "{item}"' for item in items)


def _setup_libosdp_build(trs_needed: bool, piv_needed: bool):
    from esphome.const import PLATFORM_HOST

    if CORE.target_platform == PLATFORM_HOST:
        _setup_libosdp_build_host(trs_needed, piv_needed)
    else:
        _setup_libosdp_build_esp_idf(trs_needed, piv_needed)


def _idf_has_mbedtls4() -> bool:
    from esphome.components import esp32

    return esp32.idf_version().major >= _IDF_MBEDTLS4_MAJOR


def _setup_libosdp_build_esp_idf(trs_needed: bool, piv_needed: bool):
    from esphome.components import esp32

    # Absolute paths: the generated component lives under the build dir,
    # nowhere near the actual libosdp checkout, so a relative path from it
    # would resolve to the wrong tree entirely.
    sources = [os.path.join(_LIBOSDP_DIR, src) for src in _LIBOSDP_SOURCES + _UTILS_SOURCES]
    if _idf_has_mbedtls4():
        sources.append(os.path.join(_LIBOSDP_DIR, _LIBOSDP_CRYPTO_PSA))
    else:
        sources.append(os.path.join(_LIBOSDP_DIR, _LIBOSDP_CRYPTO_LEGACY))
    if trs_needed:
        sources.append(os.path.join(_LIBOSDP_DIR, "src", "osdp_trs.c"))

    defines = ["OPT_OSDP_USE_MBEDTLS=1", "OPT_BUILD_BARE_METAL=1"]
    if trs_needed:
        defines.append("OPT_BUILD_OSDP_TRS=1")

    # osdp_gzip.cpp needs miniz.h for PIV cert decompression on ESP-IDF (that
    # toolchain bundles miniz via esp_rom rather than real zlib -- see
    # _setup_libosdp_build_host's -lz for the host-side equivalent); miniz.h
    # isn't visible without explicitly requiring esp_rom's public headers.
    requires = "mbedtls esp_rom" if piv_needed else "mbedtls"

    cmakelists = f"""\
# Generated by components/osdp/__init__.py -- do not edit by hand.
idf_component_register(
    SRCS
{_cmake_list(sources)}
    INCLUDE_DIRS
{_cmake_list([os.path.join(_LIBOSDP_DIR, "include"), os.path.join(_UTILS_DIR, "include")])}
        "generated"
    REQUIRES {requires}
)
target_compile_definitions(${{COMPONENT_LIB}} PRIVATE
{_cmake_list(defines)}
)
"""

    component_dir = CORE.relative_build_path("components", _IDF_COMPONENT_NAME)
    generated_dir = os.path.join(component_dir, "generated")
    os.makedirs(generated_dir, exist_ok=True)
    with open(os.path.join(component_dir, "CMakeLists.txt"), "w", encoding="utf-8") as f:
        f.write(cmakelists)
    with open(os.path.join(generated_dir, "osdp_config.h"), "w", encoding="utf-8") as f:
        f.write(_render_osdp_config_h())

    esp32.add_idf_component(name=_IDF_COMPONENT_NAME, path=str(component_dir))


def _write_library_json(directory: str, name: str, sources: list[str]):
    # PlatformIO's "native" toolchain (used by ESPHome's `host` platform)
    # never converts libraries into ESP-IDF managed components -- unlike
    # ESP-IDF, symlink:// + library.json (docs/greenfield/AGENT_NOTES.md's
    # documented mechanism) is the right approach there. `sources` are
    # relative to `directory` itself (the library's own root).
    content = {
        "name": name,
        "version": "0.0.0",
        "build": {"srcDir": ".", "srcFilter": ["-<*>"] + [f"+<{s}>" for s in sources]},
    }
    with open(os.path.join(directory, "library.json"), "w", encoding="utf-8") as f:
        json.dump(content, f, indent=2)


def _pkgconfig_mbedtls_flags() -> list[str]:
    try:
        result = subprocess.run(
            ["pkg-config", "--cflags", "--libs", "mbedtls", "mbedx509", "mbedcrypto"],
            capture_output=True,
            text=True,
            check=True,
        )
    except (FileNotFoundError, subprocess.CalledProcessError) as e:
        raise cv.Invalid(
            "Building the osdp component for the host platform needs mbedtls "
            "development files discoverable via pkg-config. Install them and retry: "
            "macOS -- `brew install mbedtls pkg-config`; "
            "Debian/Ubuntu -- `apt install libmbedtls-dev pkg-config`."
        ) from e
    return result.stdout.split()


def _setup_libosdp_build_host(trs_needed: bool, piv_needed: bool):
    libosdp_sources = list(_LIBOSDP_SOURCES) + [_LIBOSDP_CRYPTO_LEGACY]
    if trs_needed:
        libosdp_sources.append("src/osdp_trs.c")
    _write_library_json(_LIBOSDP_DIR, "libosdp", libosdp_sources)

    # _UTILS_SOURCES is stored relative to _LIBOSDP_DIR (for the ESP-IDF
    # path's absolute-join); re-root it relative to _UTILS_DIR, which is
    # this library.json's own directory.
    utils_sources = [s.removeprefix("utils/") for s in _UTILS_SOURCES]
    _write_library_json(_UTILS_DIR, "libosdp_utils", utils_sources)

    cg.add_library("symlink://" + _LIBOSDP_DIR, None)
    cg.add_library("symlink://" + _UTILS_DIR, None)
    # Belt-and-suspenders: PlatformIO's Library Dependency Finder doesn't
    # reliably cross-link two separate libraries' private headers (see
    # docs/greenfield/AGENT_NOTES.md) -- make libosdp's use of utils/*.h
    # explicit rather than relying on it being inferred.
    cg.add_build_flag(f"-I{os.path.join(_UTILS_DIR, 'include')}")

    # Real preprocessor -D flags, not cg.add_define()'s esphome/core/
    # defines.h entries -- libosdp's plain C sources don't include that
    # header, so a define written there is invisible to them.
    cg.add_build_flag("-DOPT_OSDP_USE_MBEDTLS")
    if trs_needed:
        cg.add_build_flag("-DOPT_BUILD_OSDP_TRS")

    for flag in _pkgconfig_mbedtls_flags():
        cg.add_build_flag(flag)

    if piv_needed:
        # osdp_gzip.cpp decompresses gzip-wrapped PIV certs via real zlib on
        # host (ESP-IDF bundles miniz instead -- see
        # _setup_libosdp_build_esp_idf).
        cg.add_build_flag("-lz")

    config_dir = CORE.relative_build_path("osdp_generated")
    os.makedirs(config_dir, exist_ok=True)
    with open(os.path.join(config_dir, "osdp_config.h"), "w", encoding="utf-8") as f:
        f.write(_render_osdp_config_h())
    cg.add_build_flag(f"-I{config_dir}")
