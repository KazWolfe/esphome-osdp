#include "osdp_trs_engine.h"

#include "esphome/core/defines.h"

#ifdef USE_OSDP_TRANSPARENT

#include <cstring>

#include "esphome/core/alloc_helpers.h"
#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#include "osdp_reader.h"

namespace esphome {
namespace osdp {

static const char *const TAG = "osdp.trs";

// A trivial, universally-valid SELECT (empty AID) -- any real card answers
// something, even an error SW.
static const uint8_t PROBE_APDU[] = {0x00, 0xA4, 0x04, 0x00, 0x00};

TrsEngine::~TrsEngine() = default;

void TrsEngine::begin_liveness_probe_() {
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_XWR;
  cmd.trs.command = OSDP_TRS_CMD_START;
  this->reader_->submit_trs_command(new osdp_cmd(cmd));
  this->phase_ = Phase::PROBE_OPENING;
}

void TrsEngine::on_trs_event(const osdp_trs_reply &reply) {
  switch (reply.reply) {
    case OSDP_TRS_REPLY_CARD_INFO:
      if (this->phase_ == Phase::SCANNING) {
        this->begin_session_();
      } else if (this->phase_ == Phase::WAIT_REMOVE) {
        this->begin_liveness_probe_();
      }
      break;
    case OSDP_TRS_REPLY_CARD_PRESENT: {
      // Whitelist the explicit "present" values rather than blacklisting
      // NOT_PRESENT: a zeroed/garbage status doesn't equal NOT_PRESENT(1)
      // either, and "!= NOT_PRESENT" would misread that as a real sighting.
      bool present = reply.card_present.status == OSDP_TRS_CARD_PRESENT ||
                     reply.card_present.status == OSDP_TRS_CARD_PRESENT_CONTACTLESS ||
                     reply.card_present.status == OSDP_TRS_CARD_PRESENT_CONTACT;
      if (this->phase_ == Phase::SCANNING && present) {
        this->begin_session_();
      } else if (this->phase_ == Phase::WAIT_REMOVE) {
        if (reply.card_present.status == OSDP_TRS_CARD_NOT_PRESENT) {
          ESP_LOGI(TAG, "Reader 0x%02X: card left, re-arming scan", this->reader_->get_address());
          this->phase_ = Phase::SCANNING;
        } else {
          this->begin_liveness_probe_();
        }
      }
      break;
    }
    case OSDP_TRS_REPLY_CARD_DATA: {
      ApduReply r{};
      r.ok = true;
      r.data = reply.card_data.apdu.data;
      r.length = reply.card_data.apdu.length >= 2 ? reply.card_data.apdu.length - 2 : 0;
      if (reply.card_data.apdu.length >= 2) {
        r.sw1 = reply.card_data.apdu.data[reply.card_data.apdu.length - 2];
        r.sw2 = reply.card_data.apdu.data[reply.card_data.apdu.length - 1];
      }
      ESP_LOGD(TAG, "Reader 0x%02X: <- APDU %s", this->reader_->get_address(),
               format_hex_pretty(reply.card_data.apdu.data, reply.card_data.apdu.length).c_str());
      this->deliver_apdu_reply_(r);
      break;
    }
    case OSDP_TRS_REPLY_ERROR: {
      ApduReply r{};
      r.ok = false;
      this->deliver_apdu_reply_(r);
      break;
    }
    case OSDP_TRS_REPLY_PIN_COMPLETE:
      // Secure PIN entry is out of scope (goals.md's MFA roadmap item) --
      // nothing submits OSDP_TRS_CMD_ENTER_PIN, so this shouldn't arrive,
      // but ignore it rather than leave the switch non-exhaustive.
      break;
  }
}

void TrsEngine::on_trs_status(osdp_trs_session_status_e status) {
  switch (status) {
    case OSDP_TRS_SESSION_OPENED:
      if (this->phase_ == Phase::OPENING) {
        this->advance_to_next_authlet_();
      } else if (this->phase_ == Phase::PROBE_OPENING) {
        this->phase_ = Phase::PROBE_SENT;
        this->send_apdu(PROBE_APDU, sizeof(PROBE_APDU));
      }
      break;
    case OSDP_TRS_SESSION_CLOSED:
    case OSDP_TRS_SESSION_FAILED:
      // A late notification for a session we've already moved on from
      // (e.g. on_command_failed already confirmed the card gone).
      if (this->phase_ == Phase::SCANNING)
        break;
      if (this->probe_confirmed_gone_) {
        // Tail end of the probe-NAK cleanup in on_command_failed(): the
        // card is already known gone, so skip WAIT_REMOVE's re-probe.
        this->probe_confirmed_gone_ = false;
        this->phase_ = Phase::SCANNING;
        break;
      }
      this->wait_remove_entered_ms_ = millis();
      this->phase_ = Phase::WAIT_REMOVE;
      break;
    case OSDP_TRS_SCAN_SUSPENDED:
      ESP_LOGW(TAG, "Reader 0x%02X: TRS probe refused, backing off", this->reader_->get_address());
      break;
  }
}

void TrsEngine::deliver_apdu_reply_(const ApduReply &r) {
  if (this->phase_ == Phase::PROBE_SENT) {
    // Any real reply -- even an error SW -- means a card is there. See
    // wait_remove_entered_ms_'s comment for why "still present" past
    // REPRESENT_TIMEOUT_MS is treated as a fresh tap instead.
    uint32_t elapsed = millis() - this->wait_remove_entered_ms_;
    if (elapsed >= REPRESENT_TIMEOUT_MS) {
      ESP_LOGI(TAG, "Reader 0x%02X: liveness probe answered after %ums -- treating as a fresh presentation",
               this->reader_->get_address(), static_cast<unsigned>(elapsed));
      this->advance_to_next_authlet_();
      return;
    }
    ESP_LOGD(TAG, "Reader 0x%02X: liveness probe answered, card still present", this->reader_->get_address());
    this->close_session_();
    return;
  }
  if (this->phase_ != Phase::AUTHLET_ACTIVE || this->active_authlet_ == nullptr)
    return;
  this->active_authlet_->on_apdu_reply(*this, r);
}

void TrsEngine::on_command_failed(osdp_trs_cmd_e which) {
  ESP_LOGW(TAG, "Reader 0x%02X: TRS command %d NAKed/timed out", this->reader_->get_address(),
           static_cast<int>(which));

  if (which == OSDP_TRS_CMD_SEND_APDU && this->phase_ == Phase::PROBE_SENT) {
    // This *is* the departure signal: the reader can't relay our liveness
    // probe to anything. The probe's own START left a TRS session open
    // PD-side, though -- jumping straight to SCANNING without a STOP left
    // libosdp's session tracking stuck open, rejecting the next real tap's
    // START outright. Close it for real and let on_trs_status's CLOSED
    // handler re-arm once libosdp confirms the session is actually gone.
    ESP_LOGI(TAG, "Reader 0x%02X: liveness probe NAKed, card gone; closing session", this->reader_->get_address());
    this->probe_confirmed_gone_ = true;
    this->close_session_();
    return;
  }

  if (which == OSDP_TRS_CMD_SEND_APDU && this->phase_ == Phase::AUTHLET_ACTIVE) {
    // A NAK/timeout on the command itself (not a clean ISO 7816 SW1SW2
    // rejection, handled separately by deliver_apdu_reply_) is a genuine
    // protocol problem -- chaining a new command into this same band right
    // after one desynced CP/PD sequence numbering on real hardware badly
    // enough to take the PD offline for five minutes. Fail this credential
    // type and close outright; the next type has to wait for a fresh tap.
    if (this->active_authlet_ != nullptr)
      this->active_authlet_->notify_timeout();
    this->close_session_();
    return;
  }

  // A failed START or STOP is otherwise inconclusive -- not "card confirmed
  // gone" -- so just wait for the next scan sighting to try again.
  this->probe_confirmed_gone_ = false;
  this->wait_remove_entered_ms_ = millis();
  this->phase_ = Phase::WAIT_REMOVE;
}

void TrsEngine::begin_session_() {
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_XWR;
  cmd.trs.command = OSDP_TRS_CMD_START;
  auto *heap_cmd = new osdp_cmd(cmd);
  this->reader_->submit_trs_command(heap_cmd);
  this->phase_ = Phase::OPENING;
}

void TrsEngine::try_authlet_at_(size_t index) {
  // flows.md §4: a latched `lockout` tamper must not let any authlet run --
  // this is the single place a new one actually starts (fresh session,
  // resumed liveness-probe session, or authlet_done's try-next fallthrough
  // all funnel through here), so this is the only lockout check TrsEngine
  // needs. The TRS session itself is still allowed to open/close around it;
  // only the credential exchange inside is gated.
  if (index >= this->authlets_.size() || this->reader_->is_locked_out()) {
    this->close_session_();
    return;
  }
  this->phase_ = Phase::AUTHLET_ACTIVE;
  this->active_authlet_index_ = index;
  this->active_authlet_ = this->authlets_[index];
  this->active_authlet_->start(*this);
}

void TrsEngine::authlet_done(bool try_next) {
  if (try_next && this->phase_ == Phase::AUTHLET_ACTIVE) {
    this->try_authlet_at_(this->active_authlet_index_ + 1);
    return;
  }
  this->close_session_();
}

void TrsEngine::close_session_() {
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_XWR;
  cmd.trs.command = OSDP_TRS_CMD_STOP;
  auto *heap_cmd = new osdp_cmd(cmd);
  this->reader_->submit_trs_command(heap_cmd);
  this->phase_ = Phase::CLOSING;
  this->active_authlet_ = nullptr;
  this->active_authlet_index_ = 0;
}

void TrsEngine::send_apdu(const uint8_t *data, int length) {
  // cmd.trs.apdu.data below is a fixed OSDP_TRS_APDU_MAX_LEN buffer --
  // guard against overflowing it via memcpy.
  if (length < 0 || length > OSDP_TRS_APDU_MAX_LEN) {
    ESP_LOGE(TAG, "Reader 0x%02X: refusing to send %d-byte APDU (max %d)", this->reader_->get_address(), length,
             OSDP_TRS_APDU_MAX_LEN);
    return;
  }
  ESP_LOGD(TAG, "Reader 0x%02X: -> APDU %s", this->reader_->get_address(),
           format_hex_pretty(data, static_cast<size_t>(length)).c_str());
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_XWR;
  cmd.trs.command = OSDP_TRS_CMD_SEND_APDU;
  cmd.trs.apdu.length = static_cast<uint16_t>(length);
  memcpy(cmd.trs.apdu.data, data, length);
  auto *heap_cmd = new osdp_cmd(cmd);
  this->reader_->submit_trs_command(heap_cmd);
}

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_TRANSPARENT
