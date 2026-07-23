#pragma once

#include <map>
#include <string>
#include <vector>

#include "esphome/core/automation.h"
#include "esphome/core/component.h"
#include "esphome/core/preferences.h"
#include "esphome/components/binary_sensor/binary_sensor.h"
#include "esphome/components/text_sensor/text_sensor.h"

#include "osdp.h"
#include "osdp_trs_engine.h"

namespace esphome {
namespace osdp {

class OSDPComponent;

// Mirrors osdp_led_color_e without exposing libosdp's raw C enum to codegen.
enum class LedColor : uint8_t {
  LED_COLOR_NONE = 0,
  LED_COLOR_RED,
  LED_COLOR_GREEN,
  LED_COLOR_AMBER,
  LED_COLOR_BLUE,
  LED_COLOR_MAGENTA,
  LED_COLOR_CYAN,
  LED_COLOR_WHITE,
};

osdp_led_color_e led_color_to_osdp(LedColor color);

enum class TamperBehavior {
  TAMPER_BEHAVIOR_NONE = 0,
  TAMPER_BEHAVIOR_LATCH,
  TAMPER_BEHAVIOR_LOCKOUT,
};

// One allow-listed simple-card entry: matched by raw card data, optionally
// firing its own trigger before the reader-wide on_success trigger.
struct SimpleCardEntry {
  std::vector<uint8_t> data;
  Trigger<> *on_read_trigger{nullptr};
};

// A single OSDP PD (reader) attached to the bus. Owns the business logic in
// docs/greenfield/flows.md that sits on top of the raw libosdp event stream:
// link lifecycle, tamper edge/latch tracking, simple-card dedupe + allow-list
// matching, and (when piv_configuration/fido_configuration is present) the
// PIV/FIDO transparent-mode credential exchange via TrsEngine.
class OSDPReader {
 public:
  void set_parent(OSDPComponent *parent) { this->parent_ = parent; }
  void set_pd_offset(int pd_offset) { this->pd_offset_ = pd_offset; }
  int get_pd_offset() const { return this->pd_offset_; }
  void set_address(uint8_t address) { this->address_ = address; }
  uint8_t get_address() const { return this->address_; }

  // --- Secure channel ---
  void set_scbk(const std::vector<uint8_t> &key) { this->scbk_ = key; }
  const uint8_t *get_scbk_ptr() const { return this->scbk_.empty() ? nullptr : this->scbk_.data(); }
  void set_install_mode(bool install_mode) { this->install_mode_ = install_mode; }
  bool get_install_mode() const { return this->install_mode_; }
  void set_enforce_secure(bool enforce_secure) { this->enforce_secure_ = enforce_secure; }
  bool get_enforce_secure() const { return this->enforce_secure_; }

  // --- Link lifecycle (flows.md §1) ---
  void on_link_online();
  void on_link_offline();
  void on_secure_channel_active(bool active);

  // Reflects the PD's own capability report (osdp_cp_get_capability()),
  // which libosdp fetches automatically during bringup and re-fetches on
  // every reconnect -- no separate cache needed here, this always reads
  // live state. Returns false before the PD has ever come online.
  bool has_capability(osdp_pd_cap_function_code_e function_code) const;

  // --- Tamper (flows.md §4) ---
  void set_tamper_behavior(TamperBehavior behavior) { this->tamper_behavior_ = behavior; }
  void set_tamper_flash_store(bool flash_store) { this->tamper_flash_store_ = flash_store; }
  Trigger<> *get_tamper_trigger() { return &this->tamper_trigger_; }
  void on_tamper_report(bool raw_tampered);
  void on_power_report(bool raw_fault);
  void clear_tamper();
  // Loads a persisted tamper-latch state from flash, if flash_store is
  // configured -- call once per reader, after set_address() but before any
  // tamper events can arrive. See OSDPComponent::setup().
  void restore_tamper_state();
  // While a `lockout` tamper is latched, keypress/card events are dropped
  // before they reach automations -- status/link events are never gated.
  bool is_locked_out() const {
    return this->tamper_behavior_ == TamperBehavior::TAMPER_BEHAVIOR_LOCKOUT && this->tamper_latched_;
  }
  // Submits an OSDP_CMD_STATUS(OSDP_STATUS_REPORT_LOCAL) query -- tamper/
  // power state is only ever reported in reply to one of these, so nothing
  // populates those sensors without something calling this periodically.
  // See OSDPComponent::loop().
  void request_local_status();

  // --- Ordinary reader events (flows.md §2) ---
  Trigger<uint8_t> *get_keypress_trigger() { return &this->keypress_trigger_; }
  void on_keypress_data(const uint8_t *data, int length);

  bool has_simple_card_config() const { return this->simple_card_configured_; }
  void set_simple_card_configured(bool configured) { this->simple_card_configured_ = configured; }
  Trigger<std::vector<uint8_t>, uint8_t, uint16_t> *get_card_on_read_trigger() { return &this->card_on_read_trigger_; }
  Trigger<std::vector<uint8_t>, uint8_t, uint16_t> *get_card_on_success_trigger() {
    return &this->card_on_success_trigger_;
  }
  Trigger<std::vector<uint8_t>, uint8_t, uint16_t> *get_card_on_failure_trigger() {
    return &this->card_on_failure_trigger_;
  }
  void add_simple_card_entry(SimpleCardEntry entry) { this->simple_cards_.push_back(std::move(entry)); }
  void on_card_read(const uint8_t *data, int length, uint8_t format, uint16_t bits);

#ifdef USE_OSDP_TRANSPARENT
  // --- PIV / FIDO (flows.md §5/§6) ---
  // USE_OSDP_TRANSPARENT is a build-wide flag (set if *any* reader needs
  // it); this is the per-reader flag that actually gates scan-enable/engine
  // use, since not every reader on a bus necessarily has piv/fido configured.
  void set_trs_enabled(bool enabled) { this->trs_enabled_ = enabled; }
  bool has_trs_engine() const { return this->trs_enabled_; }
  void set_scan_interval(uint32_t ms) { this->scan_interval_ms_ = ms; }
  uint32_t get_scan_interval() const { return this->scan_interval_ms_; }
  TrsEngine &trs_engine() { return this->trs_engine_; }
  // Submits a raw OSDP_CMD_XWR command, bypassing the queue-ownership dance
  // simple commands use (submit_cmd_ copy-constructs; TRS engine builds its
  // own heap command directly since it already owns the lifetime).
  void submit_trs_command(osdp_cmd *cmd);
  // Registers a PIV/FIDO/... authlet to try during a card session -- see
  // TrsEngine::add_authlet().
  void add_authlet(BaseAuthlet *authlet) { this->trs_engine_.add_authlet(authlet); }
#endif  // USE_OSDP_TRANSPARENT

  // --- Commands (flows.md §3) ---
  void set_led(uint8_t led_number, LedColor on_color, LedColor off_color, uint8_t on_count, uint8_t off_count,
               bool has_duration, uint32_t duration_ms);
  void beep(uint8_t on_count, uint8_t off_count, uint8_t rep_count);
  void set_output(uint8_t output_number, bool state, bool has_duration, uint32_t duration_ms, bool immediate);
  void display_text(uint8_t reader_number, const std::string &text, uint8_t row, uint8_t column, bool wrap,
                     bool has_duration, uint32_t duration_ms);

  // --- Sensors ---
  void add_online_binary_sensor(binary_sensor::BinarySensor *sensor) { this->online_sensors_.push_back(sensor); }
  void add_secure_channel_binary_sensor(binary_sensor::BinarySensor *sensor) {
    this->secure_channel_sensors_.push_back(sensor);
  }
  void add_tamper_binary_sensor(binary_sensor::BinarySensor *sensor) { this->tamper_sensors_.push_back(sensor); }
  void add_power_binary_sensor(binary_sensor::BinarySensor *sensor) { this->power_sensors_.push_back(sensor); }
  void add_firmware_version_text_sensor(text_sensor::TextSensor *sensor) {
    this->firmware_version_sensors_.push_back(sensor);
  }
  void add_serial_number_text_sensor(text_sensor::TextSensor *sensor) { this->serial_number_sensors_.push_back(sensor); }
  void add_vendor_code_text_sensor(text_sensor::TextSensor *sensor) { this->vendor_code_sensors_.push_back(sensor); }
  void add_model_text_sensor(text_sensor::TextSensor *sensor) { this->model_sensors_.push_back(sensor); }
  void add_version_text_sensor(text_sensor::TextSensor *sensor) { this->version_sensors_.push_back(sensor); }

 protected:
  void publish_tamper_state_();
  void publish_identity_();
  void submit_cmd_(osdp_cmd &cmd);

  OSDPComponent *parent_{nullptr};
  int pd_offset_{-1};
  uint8_t address_{0};

  // Secure channel.
  std::vector<uint8_t> scbk_;
  bool install_mode_{false};
  bool enforce_secure_{false};

  // Tamper state.
  TamperBehavior tamper_behavior_{TamperBehavior::TAMPER_BEHAVIOR_NONE};
  bool tamper_flash_store_{false};
  bool tamper_raw_{false};
  bool tamper_latched_{false};
  Trigger<> tamper_trigger_;
  // Only allocated (via global_preferences->make_preference<bool>()) when
  // flash_store is configured -- see restore_tamper_state().
  ESPPreferenceObject tamper_pref_;
  void save_tamper_state_();

  // Keypress.
  Trigger<uint8_t> keypress_trigger_;

  // Simple card.
  bool simple_card_configured_{false};
  Trigger<std::vector<uint8_t>, uint8_t, uint16_t> card_on_read_trigger_;
  Trigger<std::vector<uint8_t>, uint8_t, uint16_t> card_on_success_trigger_;
  Trigger<std::vector<uint8_t>, uint8_t, uint16_t> card_on_failure_trigger_;
  std::vector<SimpleCardEntry> simple_cards_;
  std::vector<uint8_t> last_card_data_;
  uint32_t last_card_time_{0};
  bool card_present_{false};

#ifdef USE_OSDP_TRANSPARENT
  // PIV / FIDO.
  bool trs_enabled_{false};
  uint32_t scan_interval_ms_{200};
  TrsEngine trs_engine_{this};
#endif

  // Sensors.
  std::vector<binary_sensor::BinarySensor *> online_sensors_;
  std::vector<binary_sensor::BinarySensor *> secure_channel_sensors_;
  std::vector<binary_sensor::BinarySensor *> tamper_sensors_;
  std::vector<binary_sensor::BinarySensor *> power_sensors_;
  std::vector<text_sensor::TextSensor *> firmware_version_sensors_;
  std::vector<text_sensor::TextSensor *> serial_number_sensors_;
  std::vector<text_sensor::TextSensor *> vendor_code_sensors_;
  std::vector<text_sensor::TextSensor *> model_sensors_;
  std::vector<text_sensor::TextSensor *> version_sensors_;
};

}  // namespace osdp
}  // namespace esphome
