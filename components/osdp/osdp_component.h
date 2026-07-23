#pragma once

#include <vector>

#include "esphome/core/component.h"
#include "esphome/components/uart/uart.h"

#include "osdp_reader.h"
#include "osdp.h"  // NOLINT -- libosdp's public header; resolved via the symlinked library's include dir.

namespace esphome {
namespace osdp {

// Owns one OSDP CP context on one UART bus, driving 1+ readers. See
// docs/greenfield/config-schema.md ("Component: osdp") and flows.md for the
// contract this implements; docs/greenfield/libosdp-question.md for why this
// is an event-driven adapter over libosdp rather than a hand-rolled protocol
// stack (libosdp owns the wire, we own the business logic on top of it).
class OSDPComponent : public Component {
 public:
  void set_uart(uart::UARTComponent *uart) { this->uart_ = uart; }
  void register_reader(OSDPReader *reader);

  void setup() override;
  void loop() override;
  void dump_config() override;
  // Runs after every other Component's loop(), so a freshly-set-up bus gets
  // its first refresh() in the same iteration it's configured.
  float get_setup_priority() const override { return setup_priority::AFTER_CONNECTION; }

  osdp_t *get_context() { return this->ctx_; }
  // Takes ownership of `cmd` (must be heap-allocated); freed from the
  // command-completion callback once libosdp is done with it, per
  // osdp_cp_submit_command()'s "queued by reference" contract.
  void submit_command(int pd_offset, osdp_cmd *cmd);

 protected:
  static int channel_recv(void *data, uint8_t *buf, int max_len);
  static int channel_send(void *data, uint8_t *buf, int len);
  static int cp_event_cb(void *arg, int pd, osdp_event *ev);
  static void cp_command_completion_cb(void *arg, int pd, const osdp_cmd *cmd, osdp_completion_status status);
  static void log_cb(int pd, int log_level, const char *msg, const char *file, unsigned long line);

  void handle_event_(int pd, osdp_event *ev);
  void handle_command_completion_(int pd, const osdp_cmd *cmd, osdp_completion_status status);

  uart::UARTComponent *uart_{nullptr};
  osdp_t *ctx_{nullptr};
  osdp_channel channel_{};
  std::vector<OSDPReader *> readers_;
  // millis() timestamp of the last time request_local_status() was queried
  // across all readers -- see OSDPReader::request_local_status()'s comment;
  // nothing else ever triggers a tamper/power report.
  uint32_t last_status_poll_ms_{0};
  static constexpr uint32_t STATUS_POLL_INTERVAL_MS = 5000;
};

}  // namespace osdp
}  // namespace esphome
