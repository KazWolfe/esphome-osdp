#include "osdp_piv_authlet.h"

#include "esphome/core/defines.h"

#ifdef USE_OSDP_PIV

#include <algorithm>
#include <cstring>

#include <mbedtls/sha256.h>

#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#include "osdp_gzip.h"
#include "osdp_reader.h"

namespace esphome {
namespace osdp {

static const char *const TAG = "osdp.piv";

// PIV application AID (NIST SP800-73-4 Part 1, Table 3).
static const uint8_t PIV_AID[] = {0xA0, 0x00, 0x00, 0x03, 0x08, 0x00, 0x00, 0x10, 0x00, 0x01, 0x00};
// Slot 9E (Card Authentication) certificate object ID -- the only slot
// config-schema.md allows.
static const uint8_t PIV_9E_CERT_OID[] = {0x5F, 0xC1, 0x01};

// --- Minimal BER-TLV reader: single-level tag search within [buf, buf+len).
// Sufficient for PIV's shallow, single-byte-tag envelopes; does not handle
// multi-byte (constructed-class) tag numbers, which PIV doesn't use here.
static bool tlv_find(const uint8_t *buf, size_t len, uint8_t tag, const uint8_t **value, size_t *value_len) {
  size_t i = 0;
  while (i < len) {
    uint8_t t = buf[i++];
    if (i >= len)
      return false;
    size_t l;
    uint8_t first_len = buf[i++];
    if (first_len & 0x80) {
      uint8_t num_bytes = first_len & 0x7F;
      if (num_bytes == 0 || num_bytes > 2 || i + num_bytes > len)
        return false;
      l = 0;
      for (uint8_t b = 0; b < num_bytes; b++)
        l = (l << 8) | buf[i++];
    } else {
      l = first_len;
    }
    if (i + l > len)
      return false;
    if (t == tag) {
      *value = buf + i;
      *value_len = l;
      return true;
    }
    i += l;
  }
  return false;
}

// mbedtls_x509_crt_verify()'s f_vrfy callback, invoked once per certificate
// walked during the chain verify.
static int piv_ca_verify_cb(void *skip_temporal, mbedtls_x509_crt *crt, int depth, uint32_t *flags) {
  (void) crt;
  (void) depth;
  if (*static_cast<bool *>(skip_temporal))
    *flags &= ~(MBEDTLS_X509_BADCERT_EXPIRED | MBEDTLS_X509_BADCERT_FUTURE);
  return 0;
}

void PivAuthlet::add_authorized_ca(const std::vector<uint8_t> &leaf_aki, const char *ca_cert_pem, bool skip_temporal,
                                   const std::vector<std::vector<uint8_t>> &required_ekus,
                                   Trigger<mbedtls_x509_crt *> *on_read_trigger) {
  PivCaEntry entry;
  entry.leaf_aki = leaf_aki;
  entry.validation.skip_temporal = skip_temporal;
  entry.validation.required_ekus = required_ekus;
  entry.on_read_trigger = on_read_trigger;
  mbedtls_x509_crt_init(&entry.ca_cert);
  int rc = mbedtls_x509_crt_parse(&entry.ca_cert, reinterpret_cast<const unsigned char *>(ca_cert_pem),
                                   strlen(ca_cert_pem) + 1);
  entry.ca_parsed = (rc == 0);
  if (rc != 0) {
    ESP_LOGE(TAG, "Failed to parse authorized_cas certificate_pem (mbedtls rc=%d)", rc);
  }
  this->authorized_cas_.push_back(std::move(entry));
}

void PivAuthlet::request_get_data_(TrsEngine &engine, uint16_t le) {
  std::vector<uint8_t> apdu;
  apdu.push_back(0x00);  // CLA
  apdu.push_back(0xCB);  // INS GET DATA
  apdu.push_back(0x3F);  // P1
  apdu.push_back(0xFF);  // P2
  apdu.push_back(0x05);  // Lc
  apdu.push_back(0x5C);  // Tag list tag
  apdu.push_back(0x03);
  apdu.insert(apdu.end(), PIV_9E_CERT_OID, PIV_9E_CERT_OID + 3);
  apdu.push_back(static_cast<uint8_t>(le));
  engine.send_apdu(apdu.data(), static_cast<int>(apdu.size()));
}

void PivAuthlet::start(TrsEngine &engine) {
  this->step_ = Step::SELECT;
  iso7816_send_select(engine, PIV_AID, sizeof(PIV_AID));
}

void PivAuthlet::on_apdu_reply(TrsEngine &engine, const ApduReply &reply) {
  if (!reply.ok) {
    this->fail_(engine, PivFailureReason::READ_ERROR);
    return;
  }
  switch (this->step_) {
    case Step::SELECT: {
      if (reply.sw1 != 0x90 || reply.sw2 != 0x00) {
        // Not a PIV applet -- not an error, just not this authlet.
        engine.authlet_done(/*try_next=*/true);
        return;
      }
      this->on_detect_trigger_.trigger();
      this->cert_buf_.clear();
      this->chain_rounds_ = 0;
      this->step_ = Step::GET_CERT;
      // Deliberately tiny (0x04): proves whether this reader actually
      // honors ISO 7816-4 Le and chains via SW1=0x61 + GET RESPONSE.
      this->request_get_data_(engine, 0x04);
      break;
    }
    case Step::GET_CERT:
      this->handle_cert_reply_(engine, reply);
      break;
    case Step::GENAUTH:
      this->handle_genauth_reply_(engine, reply);
      break;
  }
}

void PivAuthlet::handle_cert_reply_(TrsEngine &engine, const ApduReply &reply) {
  if (this->cert_buf_.size() + static_cast<size_t>(reply.length) > MAX_CERT_BUF_BYTES) {
    ESP_LOGW(TAG, "PIV cert reply exceeded %u bytes, aborting", static_cast<unsigned>(MAX_CERT_BUF_BYTES));
    this->fail_(engine, PivFailureReason::READ_ERROR);
    return;
  }
  this->cert_buf_.insert(this->cert_buf_.end(), reply.data, reply.data + reply.length);
  ESP_LOGD(TAG, "GET DATA fragment: %d bytes, SW=%02X%02X, total so far %u", reply.length, reply.sw1, reply.sw2,
           static_cast<unsigned>(this->cert_buf_.size()));
  if (reply.sw1 == 0x61) {
    if (++this->chain_rounds_ > MAX_CHAIN_ROUNDS) {
      ESP_LOGW(TAG, "PIV cert GET RESPONSE chained more than %u times, aborting", static_cast<unsigned>(MAX_CHAIN_ROUNDS));
      this->fail_(engine, PivFailureReason::READ_ERROR);
      return;
    }
    iso7816_send_get_response(engine, reply.sw2);
    return;
  }
  if (reply.sw1 != 0x90 || reply.sw2 != 0x00) {
    this->fail_(engine, PivFailureReason::READ_ERROR);
    return;
  }

  const uint8_t *outer;
  size_t outer_len;
  const uint8_t *cert_der;
  size_t cert_len;
  if (!tlv_find(this->cert_buf_.data(), this->cert_buf_.size(), 0x53, &outer, &outer_len) ||
      !tlv_find(outer, outer_len, 0x70, &cert_der, &cert_len)) {
    ESP_LOGW(TAG, "PIV cert reply did not parse as expected TLV");
    this->fail_(engine, PivFailureReason::READ_ERROR);
    return;
  }

  // CertInfo bit 0 means gzip-compressed -- confirmed on real hardware
  // (cert bytes start with the gzip magic, not a DER SEQUENCE tag).
  std::vector<uint8_t> decompressed;
  const uint8_t *cert_info;
  size_t cert_info_len;
  bool compressed =
      tlv_find(outer, outer_len, 0x71, &cert_info, &cert_info_len) && cert_info_len >= 1 && (cert_info[0] & 0x01);
  if (compressed) {
    if (!gzip_inflate(cert_der, cert_len, decompressed)) {
      ESP_LOGW(TAG, "PIV cert CertInfo says gzip-compressed, but decompression failed");
      this->fail_(engine, PivFailureReason::READ_ERROR);
      return;
    }
    cert_der = decompressed.data();
    cert_len = decompressed.size();
  }

  if (this->working_cert_inited_)
    mbedtls_x509_crt_free(&this->working_cert_);
  mbedtls_x509_crt_init(&this->working_cert_);
  this->working_cert_inited_ = true;
  if (mbedtls_x509_crt_parse_der(&this->working_cert_, cert_der, cert_len) != 0) {
    ESP_LOGW(TAG, "PIV cert did not parse as X.509 DER");
    this->fail_(engine, PivFailureReason::READ_ERROR);
    return;
  }

  this->start_genauth_(engine);
}

void PivAuthlet::start_genauth_(TrsEngine &engine) {
  mbedtls_pk_type_t pk_type = mbedtls_pk_get_type(&this->working_cert_.pk);
  size_t bits = mbedtls_pk_get_bitlen(&this->working_cert_.pk);
  
  // Asymmetric algos from SP800-78-5.
  if (pk_type == MBEDTLS_PK_ECKEY && bits == 256) {
    this->algorithm_ref_ = 0x11;  // ECC256
    this->challenge_len_ = 32;
    this->challenge_md_ = MBEDTLS_MD_SHA256;
  } else if (pk_type == MBEDTLS_PK_ECKEY && bits == 384) {
    this->algorithm_ref_ = 0x14;  // ECC384
    this->challenge_len_ = 48;
    this->challenge_md_ = MBEDTLS_MD_SHA384;
  } else if (pk_type == MBEDTLS_PK_RSA && bits == 1024) {
    this->algorithm_ref_ = 0x06;  // RSA1024
    this->challenge_len_ = 32;
    this->challenge_md_ = MBEDTLS_MD_SHA256;
  } else if (pk_type == MBEDTLS_PK_RSA && bits == 2048) {
    this->algorithm_ref_ = 0x07;  // RSA2048
    this->challenge_len_ = 32;
    this->challenge_md_ = MBEDTLS_MD_SHA256;
  } else if (pk_type == MBEDTLS_PK_RSA && bits == 3072) {
    this->algorithm_ref_ = 0x05;  // RSA3072, SP800-78-5
    this->challenge_len_ = 32;
    this->challenge_md_ = MBEDTLS_MD_SHA256;
  } else {
    ESP_LOGW(TAG, "PIV cert key unsupported: mbedtls pk_type=%d bits=%u", static_cast<int>(pk_type),
              static_cast<unsigned>(bits));

    this->fail_(engine, PivFailureReason::KEY_UNSUPPORTED);
    return;
  }

  random_bytes(this->challenge_.data(), this->challenge_len_);

  std::vector<uint8_t> apdu;
  apdu.push_back(0x00);                  // CLA
  apdu.push_back(0x87);                  // INS GENERAL AUTHENTICATE
  apdu.push_back(this->algorithm_ref_);  // P1
  apdu.push_back(0x9E);                  // P2: key reference, slot 9E
  // Dynamic Authentication Template (7C): empty Response (82) + Challenge (81).
  std::vector<uint8_t> body;
  body.push_back(0x82);
  body.push_back(0x00);
  body.push_back(0x81);
  body.push_back(static_cast<uint8_t>(this->challenge_len_));
  body.insert(body.end(), this->challenge_.begin(), this->challenge_.begin() + this->challenge_len_);
  // Lc: length of the *whole* data field (the 7C tag + its own length byte
  // + body), not just the inner TLV's length -- omitting this and pushing
  // the 0x7C tag directly after P2 leaves the card reading 0x7C (124) as Lc
  // itself, which is far more than the actual payload and comes back
  // SW=6700 (wrong length).
  apdu.push_back(static_cast<uint8_t>(body.size() + 2));
  apdu.push_back(0x7C);
  apdu.push_back(static_cast<uint8_t>(body.size()));
  apdu.insert(apdu.end(), body.begin(), body.end());
  apdu.push_back(0x00);  // Le

  this->genauth_buf_.clear();
  this->chain_rounds_ = 0;
  this->step_ = Step::GENAUTH;
  engine.send_apdu(apdu.data(), static_cast<int>(apdu.size()));
}

void PivAuthlet::handle_genauth_reply_(TrsEngine &engine, const ApduReply &reply) {
  if (this->genauth_buf_.size() + static_cast<size_t>(reply.length) > MAX_GENAUTH_BUF_BYTES) {
    ESP_LOGW(TAG, "PIV GENERAL AUTHENTICATE reply exceeded %u bytes, aborting",
             static_cast<unsigned>(MAX_GENAUTH_BUF_BYTES));
    this->fail_(engine, PivFailureReason::AUTHENTICATION_FAILED);
    return;
  }
  this->genauth_buf_.insert(this->genauth_buf_.end(), reply.data, reply.data + reply.length);
  if (reply.sw1 == 0x61) {
    if (++this->chain_rounds_ > MAX_CHAIN_ROUNDS) {
      ESP_LOGW(TAG, "PIV GENERAL AUTHENTICATE GET RESPONSE chained more than %u times, aborting",
               static_cast<unsigned>(MAX_CHAIN_ROUNDS));
      this->fail_(engine, PivFailureReason::AUTHENTICATION_FAILED);
      return;
    }
    iso7816_send_get_response(engine, reply.sw2);
    return;
  }
  if (reply.sw1 != 0x90 || reply.sw2 != 0x00) {
    this->fail_(engine, PivFailureReason::AUTHENTICATION_FAILED);
    return;
  }

  const uint8_t *outer;
  size_t outer_len;
  const uint8_t *sig;
  size_t sig_len;
  if (!tlv_find(this->genauth_buf_.data(), this->genauth_buf_.size(), 0x7C, &outer, &outer_len) ||
      !tlv_find(outer, outer_len, 0x82, &sig, &sig_len)) {
    this->fail_(engine, PivFailureReason::AUTHENTICATION_FAILED);
    return;
  }

  // See the class-level comment: the challenge is treated as an already-
  // hashed digest for verification purposes, sized/algorithm-matched to the
  // cert's key type (set in start_genauth_()).
  int rc = mbedtls_pk_verify(&this->working_cert_.pk, this->challenge_md_, this->challenge_.data(),
                              this->challenge_len_, sig, sig_len);
  if (rc != 0) {
    ESP_LOGW(TAG, "PIV GENERAL AUTHENTICATE signature verify failed (mbedtls rc=%d)", rc);
    this->fail_(engine, PivFailureReason::AUTHENTICATION_FAILED);
    return;
  }

  this->authorize_and_dispatch_(engine);
}

namespace {
// ANY-match against one cert's ext_key_usage list, per config-schema.md.
bool eku_list_has_any(const mbedtls_x509_sequence &list, const std::vector<std::vector<uint8_t>> &required) {
  for (const mbedtls_x509_sequence *cur = &list; cur != nullptr; cur = cur->next) {
    if (cur->buf.p == nullptr || cur->buf.len == 0)
      continue;
    for (const auto &eku : required) {
      if (cur->buf.len == eku.size() && memcmp(cur->buf.p, eku.data(), eku.size()) == 0)
        return true;
    }
  }
  return false;
}

bool eku_list_empty(const mbedtls_x509_sequence &list) { return list.buf.p == nullptr || list.buf.len == 0; }
}  // namespace

bool PivAuthlet::check_required_ekus_(const std::vector<std::vector<uint8_t>> &required, const mbedtls_x509_crt &leaf,
                                      const mbedtls_x509_crt *ca_cert) {
  if (required.empty())
    return true;
  
  if (!eku_list_has_any(leaf.ext_key_usage, required))
    return false;
  
  if (ca_cert != nullptr && !eku_list_empty(ca_cert->ext_key_usage) &&
      !eku_list_has_any(ca_cert->ext_key_usage, required))
    return false;
  return true;
}

bool PivAuthlet::cert_temporally_valid_(bool skip_temporal) const {
  if (skip_temporal)
    return true;
  return !mbedtls_x509_time_is_past(&this->working_cert_.valid_to) &&
         !mbedtls_x509_time_is_future(&this->working_cert_.valid_from);
}

void PivAuthlet::authorize_and_dispatch_(TrsEngine &engine) {
  mbedtls_x509_crt *cert = &this->working_cert_;

  // Backstop for a lockout tamper latching mid-exchange, after
  // TrsEngine::try_authlet_at_() already let this authlet start: no
  // trigger of any kind (on_read/on_success/on_failure) fires once locked
  // out, regardless of how the credential itself checks out.
  if (engine.reader()->is_locked_out()) {
    ESP_LOGW(TAG, "PIV cert read while locked out (tamper) -- discarding");
    engine.authlet_done(/*try_next=*/false);
    return;
  }

  this->on_read_trigger_.trigger(cert);

  if (this->authorized_certs_.empty() && this->authorized_cas_.empty()) {
    engine.authlet_done(/*try_next=*/false);
    return;
  }

  uint8_t fingerprint[32];
  mbedtls_sha256(cert->raw.p, cert->raw.len, fingerprint, /*is224=*/0);

  for (auto &entry : this->authorized_certs_) {
    if (memcmp(fingerprint, entry.fingerprint.data(), 32) == 0) {
      if (!this->cert_temporally_valid_(entry.skip_temporal)) {
        this->on_failure_trigger_.trigger(static_cast<int>(PivFailureReason::NOT_AUTHORIZED), cert);
        engine.authlet_done(/*try_next=*/true);
        return;
      }
      if (entry.on_read_trigger != nullptr)
        entry.on_read_trigger->trigger(cert);
      this->on_success_trigger_.trigger(cert);
      engine.authlet_done(false);
      return;
    }
  }

  // authorized_cas: match by AKI, then verify the cert was actually signed
  // by that pinned CA's key. Single-hop only, per config-schema.md: both
  // working_cert_ and entry.ca_cert are always lone certs (no chain), so
  // mbedtls_x509_crt_verify() can only succeed via one direct signature
  // check.
  const mbedtls_x509_buf &aki = cert->authority_key_id.keyIdentifier;
  if (aki.len > 0) {
    for (auto &entry : this->authorized_cas_) {
      if (!entry.ca_parsed)
        continue;
      if (entry.leaf_aki.size() != aki.len || memcmp(entry.leaf_aki.data(), aki.p, aki.len) != 0)
        continue;
      if (cert->raw.len == entry.ca_cert.raw.len && memcmp(cert->raw.p, entry.ca_cert.raw.p, cert->raw.len) == 0) {
        ESP_LOGW(TAG, "PIV cert's AKI matches a pinned CA, but the cert IS that CA -- refusing self-validation");
        break;
      }
      uint32_t flags = 0;
      // piv_ca_verify_cb clears EXPIRED/FUTURE (if skip_temporal) for both
      // the leaf and the CA cert *before* mbedtls computes its return code
      // from `flags` -- masking `flags` after this call returns would be
      // too late to change `rc`.
      int rc = mbedtls_x509_crt_verify(cert, &entry.ca_cert, nullptr, nullptr, &flags, piv_ca_verify_cb,
                                        &entry.validation.skip_temporal);
      if (rc != 0) {
        ESP_LOGW(TAG, "PIV cert's AKI matched a pinned CA, but chain verify failed (rc=%d flags=0x%08X)", rc,
                 static_cast<unsigned>(flags));
        break;
      }
      if (!check_required_ekus_(entry.validation.required_ekus, *cert, &entry.ca_cert)) {
        ESP_LOGW(TAG, "PIV cert's AKI matched a pinned CA, but EKUs don't satisfy required_ekus");
        break;
      }
      if (entry.on_read_trigger != nullptr)
        entry.on_read_trigger->trigger(cert);
      this->on_success_trigger_.trigger(cert);
      engine.authlet_done(false);
      return;
    }
  }

  this->on_failure_trigger_.trigger(static_cast<int>(PivFailureReason::NOT_AUTHORIZED), cert);
  engine.authlet_done(/*try_next=*/true);
}

void PivAuthlet::fail_(TrsEngine &engine, PivFailureReason reason) {
  mbedtls_x509_crt *cert = (reason == PivFailureReason::READ_ERROR) ? nullptr : &this->working_cert_;
  this->on_failure_trigger_.trigger(static_cast<int>(reason), cert);
  engine.authlet_done(/*try_next=*/true);
}

void PivAuthlet::notify_timeout() { this->on_failure_trigger_.trigger(static_cast<int>(PivFailureReason::READ_ERROR), nullptr); }

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_PIV
