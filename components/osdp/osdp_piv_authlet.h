#pragma once

#include "esphome/core/defines.h"

#ifdef USE_OSDP_PIV

#include <array>
#include <string>
#include <vector>

#include <mbedtls/md.h>
#include <mbedtls/x509_crt.h>

#include "esphome/core/automation.h"

#include "osdp_trs_engine.h"

namespace esphome {
namespace osdp {

class OSDPReader;

// docs/greenfield/config-schema.md's PivFailureReason.
enum class PivFailureReason {
  READ_ERROR,
  AUTHENTICATION_FAILED,
  KEY_UNSUPPORTED,
  NOT_AUTHORIZED,
};

struct PivValidationOptions {
  bool skip_temporal{false};
  bool skip_revocation{false};
  // Raw DER OID *content* octets (no tag/length byte) -- __init__.py's
  // _dotted_oid_to_der() encodes each configured dotted OID this way so
  // it's directly memcmp-able against a parsed cert's ext_key_usage
  // entries (mbedtls stores those the same way). ANY-match, per
  // config-schema.md.
  std::vector<std::vector<uint8_t>> required_ekus;
};

struct PivCertEntry {
  std::array<uint8_t, 32> fingerprint{};  // SHA-256(DER)
  // EKU/revocation are N/A for a cert pinned by exact fingerprint (config-
  // schema.md) -- only temporal validity is meaningful here.
  bool skip_temporal{false};
  Trigger<mbedtls_x509_crt *> *on_read_trigger{nullptr};
};

struct PivCaEntry {
  std::vector<uint8_t> leaf_aki;  // matched against the presented cert's Authority Key Identifier ext
  mbedtls_x509_crt ca_cert;       // parsed at add_authorized_ca() time, owned here
  PivValidationOptions validation;
  Trigger<mbedtls_x509_crt *> *on_read_trigger{nullptr};
  bool ca_parsed{false};
};

// Runs the PIV half of a TRS card session: SELECT the PIV AID, GET DATA the
// slot-9E certificate, prove possession via GENERAL AUTHENTICATE, then
// dispatch per docs/greenfield/flows.md §7. Only exists (and is only
// compiled in) when a reader has piv_configuration.
//
// The GENERAL AUTHENTICATE challenge is sent as a random buffer treated as
// an already-hashed digest (the common PIV "external signing" convention).
// The digest size/algorithm must match the cert's key -- a fixed 32-byte/
// SHA-256 challenge verifies fine for ECC256 but is rejected for ECC384.
// See docs/greenfield/AGENT_NOTES.md for other assumptions needing
// hardware validation.
class PivAuthlet : public BaseAuthlet {
 public:
  explicit PivAuthlet(OSDPReader *reader) : reader_(reader) {}

  // The per-entry fallback default __init__.py resolves validation_options
  // against; not consulted directly here. skip_revocation is accepted but
  // not enforced yet (goals.md's "explicit deviations" section).
  void set_validation_options(bool skip_temporal, bool skip_revocation,
                               const std::vector<std::vector<uint8_t>> &required_ekus) {
    this->default_validation_.skip_temporal = skip_temporal;
    this->default_validation_.skip_revocation = skip_revocation;
    this->default_validation_.required_ekus = required_ekus;
  }
  void add_authorized_cert(const std::array<uint8_t, 32> &fingerprint, bool skip_temporal,
                            Trigger<mbedtls_x509_crt *> *on_read_trigger) {
    PivCertEntry entry;
    entry.fingerprint = fingerprint;
    entry.skip_temporal = skip_temporal;
    entry.on_read_trigger = on_read_trigger;
    this->authorized_certs_.push_back(std::move(entry));
  }
  // Parses ca_cert_pem immediately (setup()-time, like FidoAuthlet::add_handle) --
  // logs and marks the entry unusable (never matches) on a parse failure
  // rather than aborting the whole config.
  void add_authorized_ca(const std::vector<uint8_t> &leaf_aki, const char *ca_cert_pem, bool skip_temporal,
                          const std::vector<std::vector<uint8_t>> &required_ekus,
                          Trigger<mbedtls_x509_crt *> *on_read_trigger);

  Trigger<> *get_on_detect_trigger() { return &this->on_detect_trigger_; }
  Trigger<mbedtls_x509_crt *> *get_on_read_trigger() { return &this->on_read_trigger_; }
  Trigger<mbedtls_x509_crt *> *get_on_success_trigger() { return &this->on_success_trigger_; }
  Trigger<int, mbedtls_x509_crt *> *get_on_failure_trigger() { return &this->on_failure_trigger_; }

  // BaseAuthlet, driven by TrsEngine.
  void start(TrsEngine &engine) override;
  void on_apdu_reply(TrsEngine &engine, const ApduReply &reply) override;
  // A SEND_APDU command NAKed or timed out outright -- not a clean ISO 7816
  // SW1SW2 rejection (that's on_apdu_reply's job). See TrsEngine::
  // on_command_failed() for why this just fires on_failure, no try-next.
  void notify_timeout() override;

 private:
  enum class Step { SELECT, GET_CERT, GENAUTH };

  void request_get_data_(TrsEngine &engine, uint16_t le);
  void handle_cert_reply_(TrsEngine &engine, const ApduReply &reply);
  void handle_genauth_reply_(TrsEngine &engine, const ApduReply &reply);
  void start_genauth_(TrsEngine &engine);
  void fail_(TrsEngine &engine, PivFailureReason reason);
  void authorize_and_dispatch_(TrsEngine &engine);
  bool cert_temporally_valid_(bool skip_temporal) const;
  // Leaf must list one of `required` itself; `ca_cert` (nullptr for the
  // fingerprint-pinned path, where EKU is N/A) must too unless it declares
  // no EKU restriction at all -- config-schema.md.
  static bool check_required_ekus_(const std::vector<std::vector<uint8_t>> &required, const mbedtls_x509_crt &leaf,
                                    const mbedtls_x509_crt *ca_cert);

  OSDPReader *reader_;
  PivValidationOptions default_validation_;
  std::vector<PivCertEntry> authorized_certs_;
  std::vector<PivCaEntry> authorized_cas_;

  Trigger<> on_detect_trigger_;
  Trigger<mbedtls_x509_crt *> on_read_trigger_;
  Trigger<mbedtls_x509_crt *> on_success_trigger_;
  Trigger<int, mbedtls_x509_crt *> on_failure_trigger_;

  Step step_{Step::SELECT};
  std::vector<uint8_t> cert_buf_;
  mbedtls_x509_crt working_cert_;
  bool working_cert_inited_{false};
  // Sized for the largest digest we send (SHA-384, for ECC384); challenge_len_
  // marks how many bytes are actually in use for the current credential.
  std::array<uint8_t, 48> challenge_{};
  size_t challenge_len_{32};
  mbedtls_md_type_t challenge_md_{MBEDTLS_MD_SHA256};
  std::vector<uint8_t> genauth_buf_;
  uint8_t algorithm_ref_{0};
  // Caps GET RESPONSE chaining (SW1=0x61) so a PD that never terminates
  // with SW=9000 can't grow cert_buf_/genauth_buf_ without bound.
  size_t chain_rounds_{0};
  static constexpr size_t MAX_CHAIN_ROUNDS = 64;
  static constexpr size_t MAX_CERT_BUF_BYTES = 8192;
  static constexpr size_t MAX_GENAUTH_BUF_BYTES = 1024;
};

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_PIV
