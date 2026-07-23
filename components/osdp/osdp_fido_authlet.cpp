#include "osdp_fido_authlet.h"

#include "esphome/core/defines.h"

#ifdef USE_OSDP_FIDO

#include <cstring>

#include <mbedtls/md.h>
#include <mbedtls/sha256.h>

#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#include "cbor.h"
#include "osdp_reader.h"

namespace esphome {
namespace osdp {

static const char *const TAG = "osdp.fido";

// FIDO2 NFC applet AID (FIDO Alliance CTAP2 spec, NFC transport binding).
static const uint8_t FIDO_AID[] = {0xA0, 0x00, 0x00, 0x06, 0x47, 0x2F, 0x00, 0x01};

static const uint8_t CTAP_CMD_GET_ASSERTION = 0x02;

// NFCCTAP_MSG, extended-length framing (FIDO NFC transport binding).
static void build_ctap_apdu(std::vector<uint8_t> &out, const std::vector<uint8_t> &payload) {
  out.clear();
  out.push_back(0x80);  // CLA
  out.push_back(0x10);  // INS: NFCCTAP_MSG
  out.push_back(0x00);  // P1
  out.push_back(0x00);  // P2
  out.push_back(0x00);  // extended-length marker
  out.push_back(static_cast<uint8_t>(payload.size() >> 8));
  out.push_back(static_cast<uint8_t>(payload.size()));
  out.insert(out.end(), payload.begin(), payload.end());
  out.push_back(0x00);  // Le hi (extended, 0000 == max)
  out.push_back(0x00);  // Le lo
}

void FidoAuthlet::add_handle(const std::vector<uint8_t> &credential_id, const char *pem,
                             Trigger<FidoAssertion *> *on_read_trigger) {
  FidoHandleEntry entry;
  entry.credential_id = credential_id;
  entry.on_read_trigger = on_read_trigger;
  mbedtls_pk_init(&entry.pubkey);
  // mbedtls's PEM parser wants the buffer length to include the
  // NUL terminator.
  int rc = mbedtls_pk_parse_public_key(&entry.pubkey, reinterpret_cast<const unsigned char *>(pem), strlen(pem) + 1);
  entry.pubkey_parsed = (rc == 0);
  if (rc != 0) {
    ESP_LOGE(TAG, "Failed to parse FIDO handle public key (mbedtls rc=%d), len=%u:\n%s", rc,
             static_cast<unsigned>(strlen(pem)), pem);
  }
  this->handles_.push_back(std::move(entry));
}

void FidoAuthlet::start(TrsEngine &engine) {
  this->step_ = Step::SELECT;
  iso7816_send_select(engine, FIDO_AID, sizeof(FIDO_AID));
}

void FidoAuthlet::send_get_assertion_(TrsEngine &engine) {
  this->on_detect_trigger_.trigger();

  this->client_data_hash_.resize(32);
  random_bytes(this->client_data_hash_.data(), this->client_data_hash_.size());

  CborWriter w;
  w.write_map_header(3);
  w.write_uint(1);
  w.write_tstr(this->relying_party_);
  w.write_uint(2);
  w.write_bstr(this->client_data_hash_.data(), this->client_data_hash_.size());
  w.write_uint(5);
  w.write_map_header(1);
  w.write_tstr("up");
  w.write_bool(true);

  std::vector<uint8_t> payload;
  payload.push_back(CTAP_CMD_GET_ASSERTION);
  payload.insert(payload.end(), w.data().begin(), w.data().end());

  std::vector<uint8_t> apdu;
  build_ctap_apdu(apdu, payload);

  this->response_buf_.clear();
  this->chain_rounds_ = 0;
  this->step_ = Step::GET_ASSERTION;
  engine.send_apdu(apdu.data(), static_cast<int>(apdu.size()));
}

void FidoAuthlet::on_apdu_reply(TrsEngine &engine, const ApduReply &reply) {
  if (!reply.ok) {
    this->fail_(engine, FidoFailureReason::READ_ERROR);
    return;
  }
  switch (this->step_) {
    case Step::SELECT: {
      if (reply.sw1 != 0x90 || reply.sw2 != 0x00) {
        // No FIDO applet on this card -- not an error, just not this authlet.
        engine.authlet_done(/*try_next=*/true);
        return;
      }
      this->send_get_assertion_(engine);
      break;
    }
    case Step::GET_ASSERTION:
      this->handle_assertion_reply_(engine, reply);
      break;
  }
}

void FidoAuthlet::handle_assertion_reply_(TrsEngine &engine, const ApduReply &reply) {
  if (this->response_buf_.size() + static_cast<size_t>(reply.length) > MAX_RESPONSE_BUF_BYTES) {
    ESP_LOGW(TAG, "FIDO getAssertion reply exceeded %u bytes, aborting", static_cast<unsigned>(MAX_RESPONSE_BUF_BYTES));
    this->fail_(engine, FidoFailureReason::READ_ERROR);
    return;
  }
  this->response_buf_.insert(this->response_buf_.end(), reply.data, reply.data + reply.length);
  if (reply.sw1 == 0x61) {
    if (++this->chain_rounds_ > MAX_CHAIN_ROUNDS) {
      ESP_LOGW(TAG, "FIDO getAssertion GET RESPONSE chained more than %u times, aborting",
               static_cast<unsigned>(MAX_CHAIN_ROUNDS));
      this->fail_(engine, FidoFailureReason::READ_ERROR);
      return;
    }
    iso7816_send_get_response(engine, reply.sw2);
    return;
  }
  if (reply.sw1 != 0x90 || reply.sw2 != 0x00 || this->response_buf_.empty()) {
    this->fail_(engine, FidoFailureReason::READ_ERROR);
    return;
  }

  uint8_t ctap_status = this->response_buf_[0];
  if (ctap_status != 0x00) {
    ESP_LOGD(TAG, "CTAP2 getAssertion returned status 0x%02X", ctap_status);
    this->fail_(engine, FidoFailureReason::NO_CREDENTIAL);
    return;
  }

  const uint8_t *cbor_buf = this->response_buf_.data() + 1;
  size_t cbor_len = this->response_buf_.size() - 1;

  FidoAssertion assertion;
  assertion.client_data_hash = this->client_data_hash_;

  const uint8_t *cbor_end = cbor_buf + cbor_len;

  // credential.id and user.id: cbor_map_get() leaves `.bytes` pointing at
  // the sub-map's first key (past its own header) -- cbor_submap_get_str()
  // is built for exactly that shape.
  CborValue cred_map = cbor_map_get(cbor_buf, cbor_len, 1);
  CborValue cred_id = cbor_submap_get_str(cred_map, cbor_end, "id");
  if (cred_id.valid && cred_id.major_type == 2)
    assertion.credential_id.assign(cred_id.bytes, cred_id.bytes + cred_id.length);

  CborValue auth_data = cbor_map_get(cbor_buf, cbor_len, 2);
  if (auth_data.valid && auth_data.major_type == 2)
    assertion.authenticator_data.assign(auth_data.bytes, auth_data.bytes + auth_data.length);

  CborValue sig = cbor_map_get(cbor_buf, cbor_len, 3);
  if (sig.valid && sig.major_type == 2)
    assertion.signature.assign(sig.bytes, sig.bytes + sig.length);

  CborValue user_map = cbor_map_get(cbor_buf, cbor_len, 4);
  CborValue user_id = cbor_submap_get_str(user_map, cbor_end, "id");
  if (user_id.valid && user_id.major_type == 2)
    assertion.user_handle.assign(user_id.bytes, user_id.bytes + user_id.length);

  if (assertion.credential_id.empty() || assertion.authenticator_data.empty() || assertion.signature.empty()) {
    this->fail_(engine, FidoFailureReason::READ_ERROR);
    return;
  }

  this->authorize_and_dispatch_(engine, assertion);
}

void FidoAuthlet::authorize_and_dispatch_(TrsEngine &engine, FidoAssertion &assertion) {
  // See PivAuthlet::authorize_and_dispatch_()'s identical backstop -- no
  // trigger of any kind fires once locked out.
  if (engine.reader()->is_locked_out()) {
    ESP_LOGW(TAG, "FIDO assertion read while locked out (tamper) -- discarding");
    engine.authlet_done(/*try_next=*/false);
    return;
  }

  this->on_read_trigger_.trigger(&assertion);

  if (this->handles_.empty()) {
    engine.authlet_done(/*try_next=*/false);
    return;
  }

  for (auto &entry : this->handles_) {
    if (entry.credential_id != assertion.credential_id)
      continue;
    if (!entry.pubkey_parsed) {
      this->on_failure_trigger_.trigger(static_cast<int>(FidoFailureReason::NOT_AUTHORIZED), &assertion);
      engine.authlet_done(false);
      return;
    }

    std::vector<uint8_t> signed_data = assertion.authenticator_data;
    signed_data.insert(signed_data.end(), assertion.client_data_hash.begin(), assertion.client_data_hash.end());
    uint8_t digest[32];
    mbedtls_sha256(signed_data.data(), signed_data.size(), digest, /*is224=*/0);

    int rc = mbedtls_pk_verify(&entry.pubkey, MBEDTLS_MD_SHA256, digest, sizeof(digest), assertion.signature.data(),
                                assertion.signature.size());
    if (rc != 0) {
      ESP_LOGW(TAG, "FIDO assertion signature verify failed (mbedtls rc=%d)", rc);
      this->on_failure_trigger_.trigger(static_cast<int>(FidoFailureReason::NOT_AUTHORIZED), &assertion);
      engine.authlet_done(false);
      return;
    }

    if (entry.on_read_trigger != nullptr)
      entry.on_read_trigger->trigger(&assertion);
    this->on_success_trigger_.trigger(&assertion);
    engine.authlet_done(false);
    return;
  }

  this->on_failure_trigger_.trigger(static_cast<int>(FidoFailureReason::NOT_AUTHORIZED), &assertion);
  engine.authlet_done(false);
}

void FidoAuthlet::fail_(TrsEngine &engine, FidoFailureReason reason) {
  FidoAssertion empty;
  this->on_failure_trigger_.trigger(static_cast<int>(reason), reason == FidoFailureReason::READ_ERROR ? nullptr : &empty);
  engine.authlet_done(/*try_next=*/true);
}

void FidoAuthlet::notify_timeout() {
  this->on_failure_trigger_.trigger(static_cast<int>(FidoFailureReason::READ_ERROR), nullptr);
}

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_FIDO
