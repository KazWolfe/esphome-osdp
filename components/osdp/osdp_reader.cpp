#include "osdp_reader.h"

#include <cstdarg>
#include <cstdio>
#include <string>

#include "esphome/core/hal.h"
#include "esphome/core/helpers.h"
#include "esphome/core/log.h"

#include "osdp_component.h"

namespace esphome {
namespace osdp {

static const char *const TAG = "osdp.reader";

// Formats `fmt`/`...` into a shared-size buffer (large enough for every
// identity field this is used for) and publishes it to every sensor in
// `sensors` -- the common tail of each publish_identity_() field.
static void publish_formatted_(const std::vector<text_sensor::TextSensor *> &sensors, const char *fmt, ...) {
  if (sensors.empty())
    return;
  char buf[32];
  va_list args;
  va_start(args, fmt);
  vsnprintf(buf, sizeof(buf), fmt, args);
  va_end(args);
  for (auto *s : sensors)
    s->publish_state(buf);
}

// A held card re-presented on a later poll must not re-fire on_read/
// on_success every time (flows.md §2). libosdp's TRS-less card path
// re-reports identical data on every poll of a held card; debounce on a
// window rather than a single-shot re-arm.
static const uint32_t CARD_DEBOUNCE_MS = 3000;

#ifdef USE_OSDP_TRANSPARENT
void OSDPReader::submit_trs_command(osdp_cmd *cmd) {
  if (this->parent_ == nullptr) {
    delete cmd;
    return;
  }
  this->parent_->submit_command(this->pd_offset_, cmd);
}
#endif

osdp_led_color_e led_color_to_osdp(LedColor color) {
  switch (color) {
    case LedColor::LED_COLOR_RED:
      return OSDP_LED_COLOR_RED;
    case LedColor::LED_COLOR_GREEN:
      return OSDP_LED_COLOR_GREEN;
    case LedColor::LED_COLOR_AMBER:
      return OSDP_LED_COLOR_AMBER;
    case LedColor::LED_COLOR_BLUE:
      return OSDP_LED_COLOR_BLUE;
    case LedColor::LED_COLOR_MAGENTA:
      return OSDP_LED_COLOR_MAGENTA;
    case LedColor::LED_COLOR_CYAN:
      return OSDP_LED_COLOR_CYAN;
    case LedColor::LED_COLOR_WHITE:
      return OSDP_LED_COLOR_WHITE;
    default:
      return OSDP_LED_COLOR_NONE;
  }
}

void OSDPReader::submit_cmd_(osdp_cmd &cmd) {
  if (this->parent_ == nullptr)
    return;
  auto *heap_cmd = new osdp_cmd(cmd);  // NOLINT -- freed in OSDPComponent::cp_command_completion_cb
  this->parent_->submit_command(this->pd_offset_, heap_cmd);
}

// --- Link lifecycle ---

void OSDPReader::on_link_online() {
  ESP_LOGI(TAG, "Reader 0x%02X online", this->address_);
  for (auto *s : this->online_sensors_)
    s->publish_state(true);
  this->publish_identity_();

#ifdef USE_OSDP_TRANSPARENT
  // libosdp's own scan-enable capability check (osdp_cp_trs_scan_enable())
  // only fires its warning if the PD is already online at the moment we
  // call it -- ours never is, since scan-enable happens once in
  // OSDPComponent::setup(), before any bringup has run. Check here instead,
  // now that the capability report is actually known.
  if (this->has_trs_engine() && !this->has_capability(OSDP_PD_CAP_SMART_CARD_SUPPORT)) {
    ESP_LOGE(TAG, "Reader 0x%02X: PIV/FIDO configured but PD does not advertise smart-card support; transparent "
                  "mode will never activate",
             this->address_);
  }
#endif
}

void OSDPReader::on_link_offline() {
  ESP_LOGW(TAG, "Reader 0x%02X offline", this->address_);
  for (auto *s : this->online_sensors_)
    s->publish_state(false);
}

void OSDPReader::on_secure_channel_active(bool active) {
  // Reports the raw state (true = secure channel established); any display
  // polarity flip belongs in the YAML (e.g. `inverted:`), not here.
  for (auto *s : this->secure_channel_sensors_)
    s->publish_state(active);
}

bool OSDPReader::has_capability(osdp_pd_cap_function_code_e function_code) const {
  if (this->parent_ == nullptr)
    return false;
  osdp_pd_cap cap{};
  cap.function_code = function_code;
  if (osdp_cp_get_capability(this->parent_->get_context(), this->pd_offset_, &cap) != 0)
    return false;
  return cap.compliance_level > 0 || cap.num_items > 0;
}

void OSDPReader::publish_identity_() {
  if (this->parent_ == nullptr)
    return;
  osdp_pd_id id{};
  if (osdp_cp_get_pd_id(this->parent_->get_context(), this->pd_offset_, &id) != 0)
    return;

  publish_formatted_(this->firmware_version_sensors_, "%u.%u.%u",
                      static_cast<unsigned>((id.firmware_version >> 16) & 0xFF),
                      static_cast<unsigned>((id.firmware_version >> 8) & 0xFF),
                      static_cast<unsigned>(id.firmware_version & 0xFF));
  publish_formatted_(this->serial_number_sensors_, "%08X", static_cast<unsigned>(id.serial_number));
  publish_formatted_(this->vendor_code_sensors_, "%06X", static_cast<unsigned>(id.vendor_code));
  publish_formatted_(this->model_sensors_, "%d", id.model);
  publish_formatted_(this->version_sensors_, "%d", id.version);
}

// --- Tamper (flows.md §4) ---

void OSDPReader::publish_tamper_state_() {
  bool visible = this->tamper_behavior_ == TamperBehavior::TAMPER_BEHAVIOR_NONE ? this->tamper_raw_
                                                                                  : this->tamper_latched_;
  for (auto *s : this->tamper_sensors_)
    s->publish_state(visible);
}

void OSDPReader::on_tamper_report(bool raw_tampered) {
  bool rising_edge = raw_tampered && !this->tamper_raw_;
  this->tamper_raw_ = raw_tampered;

  if (this->tamper_behavior_ != TamperBehavior::TAMPER_BEHAVIOR_NONE) {
    if (rising_edge) {
      this->tamper_latched_ = true;
      this->save_tamper_state_();
    }
  }

  if (rising_edge) {
    ESP_LOGW(TAG, "Reader 0x%02X tamper detected", this->address_);
    this->tamper_trigger_.trigger();
  }

  this->publish_tamper_state_();
}

void OSDPReader::on_power_report(bool raw_fault) {
  for (auto *s : this->power_sensors_)
    s->publish_state(raw_fault);
}

void OSDPReader::clear_tamper() {
  this->tamper_latched_ = false;
  this->save_tamper_state_();
  this->publish_tamper_state_();
}

void OSDPReader::restore_tamper_state() {
  if (!this->tamper_flash_store_)
    return;
  // Keyed on bus address only -- collides if two buses in the same build
  // both have a reader at the same address, which is an accepted edge case
  // (no other stable per-reader identifier is available at runtime).
  uint32_t key = fnv1a_hash("osdp_tamper_" + std::to_string(this->address_));
  this->tamper_pref_ = global_preferences->make_preference<bool>(key);
  bool latched = false;
  if (this->tamper_pref_.load(&latched))
    this->tamper_latched_ = latched;
  this->publish_tamper_state_();
}

void OSDPReader::save_tamper_state_() {
  if (!this->tamper_flash_store_)
    return;
  bool latched = this->tamper_latched_;
  this->tamper_pref_.save(&latched);
}

void OSDPReader::request_local_status() {
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_STATUS;
  cmd.status.type = OSDP_STATUS_REPORT_LOCAL;
  this->submit_cmd_(cmd);
}

// --- Keypress (flows.md §2) ---

void OSDPReader::on_keypress_data(const uint8_t *data, int length) {
  if (this->is_locked_out())
    return;
  for (int i = 0; i < length; i++)
    this->keypress_trigger_.trigger(data[i]);
}

// --- Simple card (flows.md §2, §7) ---

void OSDPReader::on_card_read(const uint8_t *data, int length, uint8_t format, uint16_t bits) {
  if (this->is_locked_out())
    return;
  if (!this->simple_card_configured_)
    return;

  std::vector<uint8_t> card_data(data, data + length);
  uint32_t now = millis();

  bool same_as_last = this->card_present_ && card_data == this->last_card_data_ &&
                       (now - this->last_card_time_) < CARD_DEBOUNCE_MS;
  this->last_card_time_ = now;
  if (same_as_last)
    return;
  this->last_card_data_ = card_data;
  this->card_present_ = true;

  this->card_on_read_trigger_.trigger(card_data, format, bits);

  if (this->simple_cards_.empty())
    return;

  for (auto &entry : this->simple_cards_) {
    if (entry.data == card_data) {
      if (entry.on_read_trigger != nullptr)
        entry.on_read_trigger->trigger();
      this->card_on_success_trigger_.trigger(card_data, format, bits);
      return;
    }
  }
  this->card_on_failure_trigger_.trigger(card_data, format, bits);
}

// --- Commands (flows.md §3) ---

void OSDPReader::set_led(uint8_t led_number, LedColor on_color, LedColor off_color, uint8_t on_count,
                          uint8_t off_count, bool has_duration, uint32_t duration_ms) {
  if (!this->has_capability(OSDP_PD_CAP_READER_LED_CONTROL)) {
    ESP_LOGE(TAG, "Reader 0x%02X: PD does not advertise LED control support; ignoring LED command", this->address_);
    return;
  }
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_LED;
  cmd.led.reader = 0;
  cmd.led.led_number = led_number;
  if (has_duration) {
    cmd.led.temporary.control_code = OSDP_CMD_LED_TEMPORARY_CC_SET;
    cmd.led.temporary.on_count = on_count;
    cmd.led.temporary.off_count = off_count;
    cmd.led.temporary.on_color = led_color_to_osdp(on_color);
    cmd.led.temporary.off_color = led_color_to_osdp(off_color);
    cmd.led.temporary.timer_count = static_cast<uint16_t>(duration_ms / 100);
    cmd.led.permanent.control_code = OSDP_CMD_LED_PERMANENT_CC_NOP;
  } else {
    cmd.led.permanent.control_code = OSDP_CMD_LED_PERMANENT_CC_SET;
    cmd.led.permanent.on_count = on_count;
    cmd.led.permanent.off_count = off_count;
    cmd.led.permanent.on_color = led_color_to_osdp(on_color);
    cmd.led.permanent.off_color = led_color_to_osdp(off_color);
    cmd.led.temporary.control_code = OSDP_CMD_LED_TEMPORARY_CC_CANCEL;
  }
  this->submit_cmd_(cmd);
}

void OSDPReader::beep(uint8_t on_count, uint8_t off_count, uint8_t rep_count) {
  if (!this->has_capability(OSDP_PD_CAP_READER_AUDIBLE_OUTPUT)) {
    ESP_LOGE(TAG, "Reader 0x%02X: PD does not advertise audible output support; ignoring beep command",
             this->address_);
    return;
  }
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_BUZZER;
  cmd.buzzer.reader = 0;
  cmd.buzzer.control_code = OSDP_CMD_BUZZER_CC_DEFAULT_TONE;
  cmd.buzzer.on_count = on_count;
  cmd.buzzer.off_count = off_count;
  cmd.buzzer.rep_count = rep_count;
  this->submit_cmd_(cmd);
}

void OSDPReader::set_output(uint8_t output_number, bool state, bool has_duration, uint32_t duration_ms,
                             bool immediate) {
  if (!this->has_capability(OSDP_PD_CAP_OUTPUT_CONTROL)) {
    ESP_LOGE(TAG, "Reader 0x%02X: PD does not advertise output control support; ignoring output command",
             this->address_);
    return;
  }
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_OUTPUT;
  cmd.output.output_no = output_number;
  cmd.output.timer_count = 0;
  if (has_duration) {
    cmd.output.control_code = state ? OSDP_CMD_OUTPUT_CC_TEMPORARY_ON : OSDP_CMD_OUTPUT_CC_TEMPORARY_OFF;
    cmd.output.timer_count = static_cast<uint16_t>(duration_ms / 100);
  } else if (immediate) {
    cmd.output.control_code = state ? OSDP_CMD_OUTPUT_CC_PERMANENT_ON : OSDP_CMD_OUTPUT_CC_PERMANENT_OFF;
  } else {
    cmd.output.control_code =
        state ? OSDP_CMD_OUTPUT_CC_PERMANENT_ON_ALLOW_TIMED : OSDP_CMD_OUTPUT_CC_PERMANENT_OFF_ALLOW_TIMED;
  }
  this->submit_cmd_(cmd);
}

void OSDPReader::display_text(uint8_t reader_number, const std::string &text, uint8_t row, uint8_t column, bool wrap,
                               bool has_duration, uint32_t duration_ms) {
  if (!this->has_capability(OSDP_PD_CAP_READER_TEXT_OUTPUT)) {
    ESP_LOGE(TAG, "Reader 0x%02X: PD does not advertise text output support; ignoring display_text command",
             this->address_);
    return;
  }
  osdp_cmd cmd{};
  cmd.id = OSDP_CMD_TEXT;
  cmd.text.reader = reader_number;
  cmd.text.offset_row = row;
  cmd.text.offset_col = column;
  cmd.text.temp_time = has_duration ? static_cast<uint8_t>(std::min<uint32_t>(duration_ms / 1000, 255)) : 0;
  if (has_duration) {
    cmd.text.control_code = wrap ? OSDP_CMD_TEXT_CC_TEMPORARY_WRAP : OSDP_CMD_TEXT_CC_TEMPORARY_NO_WRAP;
  } else {
    cmd.text.control_code = wrap ? OSDP_CMD_TEXT_CC_PERMANENT_WRAP : OSDP_CMD_TEXT_CC_PERMANENT_NO_WRAP;
  }
  size_t len = std::min(text.size(), static_cast<size_t>(OSDP_CMD_TEXT_MAX_LEN));
  cmd.text.length = static_cast<uint8_t>(len);
  memcpy(cmd.text.data, text.data(), len);
  this->submit_cmd_(cmd);
}

}  // namespace osdp
}  // namespace esphome
