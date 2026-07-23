#pragma once

#include "esphome/core/automation.h"

#include "osdp_reader.h"

namespace esphome {
namespace osdp {

template<typename... Ts> class SetLedAction : public Action<Ts...>, public Parented<OSDPReader> {
 public:
  TEMPLATABLE_VALUE(uint8_t, led_number)
  TEMPLATABLE_VALUE(LedColor, on_color)
  TEMPLATABLE_VALUE(LedColor, off_color)
  TEMPLATABLE_VALUE(uint8_t, on_count)
  TEMPLATABLE_VALUE(uint8_t, off_count)
  TEMPLATABLE_VALUE(uint32_t, duration)
  void set_has_duration(bool has_duration) { this->has_duration_ = has_duration; }

  void play(const Ts &...x) override {
    this->parent_->set_led(this->led_number_.value(x...), this->on_color_.value(x...), this->off_color_.value(x...),
                            this->on_count_.value(x...), this->off_count_.value(x...), this->has_duration_,
                            this->has_duration_ ? this->duration_.value(x...) : 0);
  }

 protected:
  bool has_duration_{false};
};

template<typename... Ts> class BeepAction : public Action<Ts...>, public Parented<OSDPReader> {
 public:
  TEMPLATABLE_VALUE(uint8_t, on_count)
  TEMPLATABLE_VALUE(uint8_t, off_count)
  TEMPLATABLE_VALUE(uint8_t, rep_count)

  void play(const Ts &...x) override {
    this->parent_->beep(this->on_count_.value(x...), this->off_count_.value(x...), this->rep_count_.value(x...));
  }
};

template<typename... Ts> class ClearTamperAction : public Action<Ts...>, public Parented<OSDPReader> {
 public:
  void play(const Ts &...x) override { this->parent_->clear_tamper(); }
};

template<typename... Ts> class SetOutputAction : public Action<Ts...>, public Parented<OSDPReader> {
 public:
  TEMPLATABLE_VALUE(uint8_t, output_number)
  TEMPLATABLE_VALUE(bool, state)
  TEMPLATABLE_VALUE(uint32_t, duration)
  void set_has_duration(bool has_duration) { this->has_duration_ = has_duration; }
  void set_immediate(bool immediate) { this->immediate_ = immediate; }

  void play(const Ts &...x) override {
    this->parent_->set_output(this->output_number_.value(x...), this->state_.value(x...), this->has_duration_,
                               this->has_duration_ ? this->duration_.value(x...) : 0, this->immediate_);
  }

 protected:
  bool has_duration_{false};
  bool immediate_{false};
};

template<typename... Ts> class DisplayTextAction : public Action<Ts...>, public Parented<OSDPReader> {
 public:
  TEMPLATABLE_VALUE(uint8_t, reader_number)
  TEMPLATABLE_VALUE(std::string, text)
  TEMPLATABLE_VALUE(uint8_t, row)
  TEMPLATABLE_VALUE(uint8_t, column)
  TEMPLATABLE_VALUE(bool, wrap)
  TEMPLATABLE_VALUE(uint32_t, duration)
  void set_has_duration(bool has_duration) { this->has_duration_ = has_duration; }

  void play(const Ts &...x) override {
    this->parent_->display_text(this->reader_number_.value(x...), this->text_.value(x...), this->row_.value(x...),
                                 this->column_.value(x...), this->wrap_.value(x...), this->has_duration_,
                                 this->has_duration_ ? this->duration_.value(x...) : 0);
  }

 protected:
  bool has_duration_{false};
};

}  // namespace osdp
}  // namespace esphome
