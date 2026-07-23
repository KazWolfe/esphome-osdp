#pragma once

#include "esphome/core/defines.h"

#ifdef USE_OSDP_FIDO

#include <string>
#include <vector>

#include <mbedtls/pk.h>

#include "esphome/core/automation.h"

#include "osdp_trs_engine.h"

namespace esphome {
namespace osdp {

class OSDPReader;

// docs/greenfield/config-schema.md's FidoAssertion.
struct FidoAssertion {
  std::vector<uint8_t> credential_id;
  std::vector<uint8_t> user_handle;
  std::vector<uint8_t> authenticator_data;
  std::vector<uint8_t> client_data_hash;
  std::vector<uint8_t> signature;
};

// docs/greenfield/config-schema.md's FidoFailureReason.
enum class FidoFailureReason {
  READ_ERROR,
  NO_CREDENTIAL,
  NOT_AUTHORIZED,
};

struct FidoHandleEntry {
  std::vector<uint8_t> credential_id;
  mbedtls_pk_context pubkey;
  bool pubkey_parsed{false};
  Trigger<FidoAssertion *> *on_read_trigger{nullptr};
};

// Runs the FIDO2 half of a TRS card session: SELECT the FIDO applet, issue a
// usernameless authenticatorGetAssertion over CTAP2/NFC, then dispatch per
// docs/greenfield/flows.md §7. Only exists (and is only compiled in) when a
// reader has fido_configuration.
//
// Protocol notes / assumptions needing real-hardware validation (see
// docs/greenfield/AGENT_NOTES.md): NFCCTAP_MSG (CLA=0x80 INS=0x10) framing
// with extended-length APDUs; the signature is verified over
// authenticatorData || clientDataHash using ECDSA P-256, the CTAP2 default
// -- other algorithms (Ed25519, RSA) aren't handled.
class FidoAuthlet : public BaseAuthlet {
 public:
  explicit FidoAuthlet(OSDPReader *reader, std::string relying_party)
      : reader_(reader), relying_party_(std::move(relying_party)) {}

  // Parses `pem` (PEM SubjectPublicKeyInfo) once at setup() time -- simpler
  // for codegen (__init__.py) to call than building an FidoHandleEntry
  // (with its embedded mbedtls_pk_context) from Python directly.
  void add_handle(const std::vector<uint8_t> &credential_id, const char *pem,
                   Trigger<FidoAssertion *> *on_read_trigger);

  Trigger<> *get_on_detect_trigger() { return &this->on_detect_trigger_; }
  Trigger<FidoAssertion *> *get_on_read_trigger() { return &this->on_read_trigger_; }
  Trigger<FidoAssertion *> *get_on_success_trigger() { return &this->on_success_trigger_; }
  Trigger<int, FidoAssertion *> *get_on_failure_trigger() { return &this->on_failure_trigger_; }

  // BaseAuthlet, driven by TrsEngine.
  void start(TrsEngine &engine) override;
  void on_apdu_reply(TrsEngine &engine, const ApduReply &reply) override;
  void notify_timeout() override;

 private:
  enum class Step { SELECT, GET_ASSERTION };

  void send_get_assertion_(TrsEngine &engine);
  void handle_assertion_reply_(TrsEngine &engine, const ApduReply &reply);
  void fail_(TrsEngine &engine, FidoFailureReason reason);
  void authorize_and_dispatch_(TrsEngine &engine, FidoAssertion &assertion);

  OSDPReader *reader_;
  std::string relying_party_;
  std::vector<FidoHandleEntry> handles_;

  Trigger<> on_detect_trigger_;
  Trigger<FidoAssertion *> on_read_trigger_;
  Trigger<FidoAssertion *> on_success_trigger_;
  Trigger<int, FidoAssertion *> on_failure_trigger_;

  Step step_{Step::SELECT};
  std::vector<uint8_t> client_data_hash_;
  std::vector<uint8_t> response_buf_;
  size_t chain_rounds_{0};
  static constexpr size_t MAX_CHAIN_ROUNDS = 64;
  static constexpr size_t MAX_RESPONSE_BUF_BYTES = 8192;
};

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_FIDO
