#include "osdp_component.h"

#include "esphome/core/alloc_helpers.h"
#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"


namespace esphome {
namespace osdp {

static const char *const TAG = "osdp";

void OSDPComponent::register_reader(OSDPReader *reader) {
  reader->set_parent(this);
  reader->set_pd_offset(static_cast<int>(this->readers_.size()));
  this->readers_.push_back(reader);
}

int OSDPComponent::channel_recv(void *data, uint8_t *buf, int max_len) {
  auto *self = static_cast<OSDPComponent *>(data);
  size_t available = self->uart_->available();
  if (available == 0)
    return 0;
  size_t to_read = std::min(available, static_cast<size_t>(max_len));
  if (!self->uart_->read_array(buf, to_read))
    return 0;

  ESP_LOGV(TAG, "RX %s", format_hex_pretty(buf, to_read).c_str());
  return static_cast<int>(to_read);
}

int OSDPComponent::channel_send(void *data, uint8_t *buf, int len) {
  auto *self = static_cast<OSDPComponent *>(data);
  ESP_LOGV(TAG, "TX %s", format_hex_pretty(buf, static_cast<size_t>(len)).c_str());
  self->uart_->write_array(buf, static_cast<size_t>(len));
  return len;
}

void OSDPComponent::log_cb(int pd, int log_level, const char *msg, const char *file, unsigned long line) {
  // libosdp's levels follow syslog severity (0=emerg .. 7=debug). Mapping
  // its DEBUG (7) to ESP_LOGD rather than ESP_LOGV surfaces per-packet wire
  // traces at ESPHome's default logger: level, without needing VERBOSE.
  if (log_level <= 3) {
    ESP_LOGE(TAG, "[pd%d] %s", pd, msg);
  } else if (log_level <= 4) {
    ESP_LOGW(TAG, "[pd%d] %s", pd, msg);
  } else if (log_level <= 6) {
    ESP_LOGI(TAG, "[pd%d] %s", pd, msg);
  } else {
    ESP_LOGD(TAG, "[pd%d] %s", pd, msg);
  }
}

void OSDPComponent::cp_command_completion_cb(void *arg, int pd, osdp_cmd *cmd, osdp_completion_status status) {
  auto *self = static_cast<OSDPComponent *>(arg);
  self->handle_command_completion_(pd, cmd, status);
  // We only ever submit heap-allocated commands (see submit_command); this is
  // the only place that's safe to free them, per osdp_cp_submit_command()'s
  // ownership contract -- every accepted command is reported exactly once.
  delete cmd;
}

void OSDPComponent::handle_command_completion_(int pd, const osdp_cmd *cmd, osdp_completion_status status) {
#ifdef USE_OSDP_TRANSPARENT
  if (status == OSDP_COMPLETION_OK || cmd->id != OSDP_CMD_XWR)
    return;
  if (pd < 0 || static_cast<size_t>(pd) >= this->readers_.size())
    return;
  OSDPReader *reader = this->readers_[pd];
  if (!reader->has_trs_engine())
    return;
  // A NAK/timeout/flush on a TRS command (START/SEND_APDU/STOP) is reported
  // here, not via the event callback -- without this, a NAK'd exchange left
  // the engine wedged in whatever phase it was in forever (no STOP ever
  // issued, reader stuck in transparent mode, prox reads dead until reboot).
  reader->trs_engine().on_command_failed(cmd->trs.command);
#endif
}

int OSDPComponent::cp_event_cb(void *arg, int pd, osdp_event *ev) {
  auto *self = static_cast<OSDPComponent *>(arg);
  self->handle_event_(pd, ev);
  return 0;
}

void OSDPComponent::handle_event_(int pd, osdp_event *ev) {
  if (pd < 0 || static_cast<size_t>(pd) >= this->readers_.size())
    return;
  OSDPReader *reader = this->readers_[pd];

  switch (ev->type) {
    case OSDP_EVENT_CARDREAD: {
      auto &cr = ev->cardread;
      // cr.length is the card data length in bits; the data array itself is
      // always byte-packed regardless of format.
      int byte_len = (cr.length + 7) / 8;
      reader->on_card_read(cr.data, byte_len, static_cast<uint8_t>(cr.format), cr.length);
      break;
    }
    case OSDP_EVENT_KEYPRESS: {
      auto &kp = ev->keypress;
      reader->on_keypress_data(kp.data, kp.length);
      break;
    }
    case OSDP_EVENT_STATUS: {
      auto &st = ev->status;
      if (st.type == OSDP_STATUS_REPORT_LOCAL && st.nr_entries >= 2) {
        reader->on_tamper_report(st.report[0] != 0);
        reader->on_power_report(st.report[1] != 0);
      }
      break;
    }
    case OSDP_EVENT_NOTIFICATION: {
      auto &notif = ev->notif;
      switch (notif.type) {
        case OSDP_NOTIFICATION_PD_STATUS:
          if (notif.pd_status.online) {
            reader->on_link_online();
          } else {
            reader->on_link_offline();
          }
          break;
        case OSDP_NOTIFICATION_SC_STATUS:
          reader->on_secure_channel_active(notif.sc_status.active);
          break;
#ifdef USE_OSDP_TRANSPARENT
        case OSDP_NOTIFICATION_TRS_STATUS:
          // Always delivered, even while locked out -- dropping it here
          // would wedge TrsEngine's phase machine on a session that's
          // already open. flows.md §4's lockout instead applies where a
          // *new* session would start (TrsEngine::on_trs_event).
          reader->trs_engine().on_trs_status(notif.trs_status.status);
          break;
#endif
        default:
          break;
      }
      break;
    }
#ifdef USE_OSDP_TRANSPARENT
    case OSDP_EVENT_TRS:
      reader->trs_engine().on_trs_event(ev->trs);
      break;
#endif
    default:
      break;
  }
}

void OSDPComponent::submit_command(int pd_offset, osdp_cmd *cmd) {
  if (this->ctx_ == nullptr) {
    delete cmd;
    return;
  }
  if (osdp_cp_submit_command(this->ctx_, pd_offset, cmd) != 0) {
    // Rejected outright (bad args, PD offset out of range, ...) -- never
    // queued, so ownership stays with us. Commands are fire-and-forget from
    // the YAML's point of view (flows.md §3): drop it silently.
    delete cmd;
  }
}

void OSDPComponent::setup() {
  ESP_LOGCONFIG(TAG, "Setting up OSDP CP...");

  for (auto *reader : this->readers_)
    reader->restore_tamper_state();

  // Must precede osdp_cp_setup(). Threshold tied to this build's actual
  // configured logger: level (ESPHOME_LOG_LEVEL) rather than hardcoded to
  // OSDP_LOG_DEBUG -- otherwise libosdp would generate (and call back with)
  // its most verbose wire/session traces on every build regardless of what
  // the user asked ESPHome to log.
#if ESPHOME_LOG_LEVEL >= ESPHOME_LOG_LEVEL_VERY_VERBOSE
  osdp_logger_init("osdp", OSDP_LOG_DEBUG, nullptr);
#elif ESPHOME_LOG_LEVEL >= ESPHOME_LOG_LEVEL_VERBOSE
  osdp_logger_init("osdp", OSDP_LOG_INFO, nullptr);
#elif ESPHOME_LOG_LEVEL >= ESPHOME_LOG_LEVEL_DEBUG
  osdp_logger_init("osdp", OSDP_LOG_NOTICE, nullptr);
#else
  osdp_logger_init("osdp", OSDP_LOG_WARNING, nullptr);
#endif
  osdp_set_log_callback(&OSDPComponent::log_cb);

  this->channel_.data = this;
  this->channel_.recv = &OSDPComponent::channel_recv;
  this->channel_.send = &OSDPComponent::channel_send;
  this->channel_.flush = nullptr;
  this->channel_.close = nullptr;

  std::vector<osdp_pd_info_t> pd_info;
  pd_info.reserve(this->readers_.size());
  for (auto *reader : this->readers_) {
    osdp_pd_info_t info{};
    info.name = nullptr;
    info.baud_rate = this->uart_->get_baud_rate();
    info.address = reader->get_address();
    info.flags = OSDP_FLAG_ENABLE_NOTIFICATION | OSDP_FLAG_IGN_UNSOLICITED;
    info.cap = nullptr;
    info.scbk = reader->get_scbk_ptr();
    if (reader->get_install_mode())
      info.flags |= OSDP_FLAG_INSTALL_MODE;
    if (reader->get_enforce_secure())
      info.flags |= OSDP_FLAG_ENFORCE_SECURE;
    pd_info.push_back(info);
  }

  this->ctx_ = osdp_cp_setup(&this->channel_, static_cast<int>(pd_info.size()), pd_info.data());
  if (this->ctx_ == nullptr) {
    ESP_LOGE(TAG, "osdp_cp_setup() failed");
    this->mark_failed();
    return;
  }

  osdp_cp_set_event_callback(this->ctx_, &OSDPComponent::cp_event_cb, this);
  osdp_cp_set_command_completion_callback(this->ctx_, &OSDPComponent::cp_command_completion_cb, this);

#ifdef USE_OSDP_TRANSPARENT
  for (auto *reader : this->readers_) {
    if (!reader->has_trs_engine())
      continue;
    osdp_trs_scan_params params{};
    // scan_interval maps directly onto libosdp's own mode0/mode1 dwell --
    // no separate app-level scheduler.
    params.mode0_dwell_ms = static_cast<uint16_t>(reader->get_scan_interval());
    params.mode1_dwell_ms = static_cast<uint16_t>(reader->get_scan_interval());
    params.hold_ms = 0;  // library default
    if (osdp_cp_trs_scan_enable(this->ctx_, reader->get_pd_offset(), &params) != 0) {
      ESP_LOGE(TAG, "Reader 0x%02X: osdp_cp_trs_scan_enable() failed", reader->get_address());
      continue;
    }
    reader->trs_engine().start_scanning();
  }
#endif
}

void OSDPComponent::loop() {
  if (this->ctx_ == nullptr)
    return;
  osdp_cp_refresh(this->ctx_);

  uint32_t now = millis();
  if (now - this->last_status_poll_ms_ >= STATUS_POLL_INTERVAL_MS) {
    this->last_status_poll_ms_ = now;
    for (auto *reader : this->readers_)
      reader->request_local_status();
  }
}

void OSDPComponent::dump_config() {
  ESP_LOGCONFIG(TAG, "OSDP:");
  ESP_LOGCONFIG(TAG, "  Readers: %u", static_cast<unsigned>(this->readers_.size()));
  for (auto *reader : this->readers_) {
    ESP_LOGCONFIG(TAG, "    - Address: %u", reader->get_address());
  }
}

}  // namespace osdp
}  // namespace esphome
