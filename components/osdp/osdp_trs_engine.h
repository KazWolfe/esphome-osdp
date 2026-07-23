#pragma once

#include "esphome/core/defines.h"

#ifdef USE_OSDP_TRANSPARENT

#include <algorithm>
#include <vector>
#include <cstdint>

#include "osdp.h"

namespace esphome {
namespace osdp {

class OSDPReader;
class TrsEngine;

// One APDU exchange's result, handed to whichever authlet is currently
// driving the session.
struct ApduReply {
  bool ok{false};  // false: OSDP_TRS_REPLY_ERROR, or the command was NAKed.
  const uint8_t *data{nullptr};
  int length{0};
  uint8_t sw1{0};
  uint8_t sw2{0};
};

// One credential processor (PivAuthlet, FidoAuthlet, ...) that TrsEngine can
// drive through one card session. TrsEngine holds a list of these and tries
// them in the order they were registered (add_authlet()), falling through
// to the next on a clean "not this authlet" outcome (authlet_done(try_next=
// true)) rather than special-casing each concrete type by name.
class BaseAuthlet {
 public:
  virtual ~BaseAuthlet() = default;

  // Called once to begin this authlet's exchange (e.g. SELECT its applet).
  virtual void start(TrsEngine &engine) = 0;
  // Called for every reply while this authlet is the active one.
  virtual void on_apdu_reply(TrsEngine &engine, const ApduReply &reply) = 0;
  // A SEND_APDU command NAKed or timed out outright (not a clean ISO 7816
  // SW1SW2 rejection -- that's on_apdu_reply's job). See
  // TrsEngine::on_command_failed()'s comment for why this doesn't try the
  // next authlet itself.
  virtual void notify_timeout() = 0;
};

// NOT a passthrough of the card's reported SW2: this reader/card treats
// Le=0x00 and Le=0xFF as a "just send everything" sentinel rather than a
// literal byte count, which produced an oversized, unrecognized reply on
// real hardware. Capping well clear of both keeps every GET RESPONSE chunk
// small and reliable, at the cost of more round trips.
inline uint8_t iso7816_safe_get_response_le(uint8_t sw2) {
  return sw2 == 0x00 ? 0x80 : std::min<uint8_t>(sw2, 0x80);
}

// Drives one reader's TRS card session (docs/greenfield/flows.md §5/§6):
// reacts to background-scan sightings by opening a session, tries PIV then
// FIDO inside it via APDU exchanges, and closes the session when done.
//
// Card-departure detection is an *active* liveness probe (a trivial SELECT),
// not the background scan's passive card_present reports taken at face
// value -- real-hardware testing found at least one reader that kept
// reporting OSDP_TRS_CARD_PRESENT on every poll long after the card was
// physically lifted away, so passive-only detection never recovered.
//
// No separate timer drives the probe: WAIT_REMOVE just reacts to whatever
// the background scan next reports (on_trs_event(), on its own
// scan_interval cadence) by adopting that already-open window and sending
// the probe APDU there -- a second independent timer would just add a
// competing, redundant mode-swap cycle.
class TrsEngine {
 public:
  explicit TrsEngine(OSDPReader *reader) : reader_(reader) {}
  ~TrsEngine();

  // Registered authlets are tried in order (PivAuthlet before FidoAuthlet,
  // per how __init__.py builds a reader's configuration) each time a
  // session starts or authlet_done(try_next=true) falls through.
  void add_authlet(BaseAuthlet *authlet) { this->authlets_.push_back(authlet); }

  // Called by OSDPComponent once osdp_cp_trs_scan_enable() has been issued.
  void start_scanning() { this->phase_ = Phase::SCANNING; }

  // Event routing from OSDPComponent::handle_event_().
  void on_trs_event(const osdp_trs_reply &reply);
  void on_trs_status(osdp_trs_session_status_e status);
  // A TRS command (START/SEND_APDU/STOP) was NAKed, timed out, or flushed --
  // reported via the command-completion callback, not an event.
  void on_command_failed(osdp_trs_cmd_e which);

  // Used by PivAuthlet/FidoAuthlet to drive their own APDU exchanges.
  void send_apdu(const uint8_t *data, int length);
  // An authlet calls this once it's done with the card (found and
  // dispatched a credential, found nothing, or hit an unrecoverable error).
  // `try_next` requests falling through to the next configured authlet
  // (PIV -> FIDO) instead of closing the session outright.
  void authlet_done(bool try_next);

  OSDPReader *reader() { return this->reader_; }

 private:
  enum class Phase {
    IDLE,         // scan not enabled / engine inert
    SCANNING,     // background scan running, no card of interest yet
    OPENING,      // START submitted (real credential attempt), waiting for OPENED
    AUTHLET_ACTIVE,   // an authlet is mid-exchange
    CLOSING,      // STOP submitted, waiting for TRS_STATUS CLOSED
    WAIT_REMOVE,  // session closed; next scan sighting triggers a liveness probe
    PROBE_OPENING,// START submitted for a liveness probe, waiting for OPENED
    PROBE_SENT,   // trivial SELECT sent, waiting for a reply or a NAK
  };

  void begin_session_();
  // Starts the authlet at `index` in authlets_, or closes the session if
  // none remain -- the single place that both "start fresh"
  // (advance_to_next_authlet_) and "the active one gave up, try the next"
  // (authlet_done) funnel through.
  void try_authlet_at_(size_t index);
  void advance_to_next_authlet_() { this->try_authlet_at_(0); }
  void close_session_();
  // Hands `r` to whichever authlet is currently active; used by the
  // CARD_DATA/ERROR event replies and by on_command_failed()'s SEND_APDU
  // case.
  void deliver_apdu_reply_(const ApduReply &r);
  void begin_liveness_probe_();

  OSDPReader *reader_;
  std::vector<BaseAuthlet *> authlets_;
  Phase phase_{Phase::IDLE};
  BaseAuthlet *active_authlet_{nullptr};
  size_t active_authlet_index_{0};
  // Set right before close_session_() when the reason we're closing is a
  // liveness probe NAK (card already confirmed gone) -- on_trs_status's
  // CLOSED/FAILED handler consults this to go straight back to SCANNING
  // instead of the default WAIT_REMOVE (which would just re-probe a card
  // we've already proven isn't there).
  bool probe_confirmed_gone_{false};
  // millis() timestamp of the most recent transition into WAIT_REMOVE. Past
  // REPRESENT_TIMEOUT_MS, a probe answering "still there" is treated as a
  // fresh tap rather than the same continuous hold -- deliberately coarse
  // to avoid re-running the authlet exchange on every scan_interval tick of
  // one hold, per flows.md.
  uint32_t wait_remove_entered_ms_{0};
  static constexpr uint32_t REPRESENT_TIMEOUT_MS = 3000;
};

// ISO 7816 SELECT-by-AID, built and sent directly -- shared by PivAuthlet and
// FidoAuthlet, both of which SELECT an applet the same way against the same
// reader.
inline void iso7816_send_select(TrsEngine &engine, const uint8_t *aid, size_t aid_len) {
  std::vector<uint8_t> apdu;
  apdu.push_back(0x00);  // CLA
  apdu.push_back(0xA4);  // INS SELECT
  apdu.push_back(0x04);  // P1: select by AID
  apdu.push_back(0x00);  // P2
  apdu.push_back(static_cast<uint8_t>(aid_len));
  apdu.insert(apdu.end(), aid, aid + aid_len);
  apdu.push_back(0x00);  // Le
  engine.send_apdu(apdu.data(), static_cast<int>(apdu.size()));
}

// ISO 7816 GET RESPONSE, built and sent directly using
// iso7816_safe_get_response_le()'s capped Le -- shared by PivAuthlet and
// FidoAuthlet, both of which chain GET RESPONSE the same way.
inline void iso7816_send_get_response(TrsEngine &engine, uint8_t sw2) {
  const uint8_t apdu[] = {0x00, 0xC0, 0x00, 0x00, iso7816_safe_get_response_le(sw2)};
  engine.send_apdu(apdu, sizeof(apdu));
}

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_TRANSPARENT
