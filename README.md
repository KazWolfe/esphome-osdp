# OSDP Component for ESPHome

> [!WARNING]
> This code is a **proof-of-concept** for a simple Physical Access Control System (PACS) using ESPHome and OSDP-compatible readers.
>
> The code as-is should not be used to secure anything more important than a garage or shed. Significant portions were AI-generated and little to no formal validation was done yet.
>
> This code will eventually be rewritten from the ground up to be far more reliable, but for now, it just exists to show that these concepts can be done.

This repository contains an ESPHome component designed to allow an ESP32 (or other supported microprocessor) to host a simple access control solution. It aims for compatibility with OSDP v2 (specifically v2.1.5, but with more planned). It's based on the [`libosdp` project](https://github.com/osdp-dev/libosdp), without which this project would not exist.

While this component aims to be secure and reliable, it's important to note that it does **not** carry security guarantees and promises that you would get with a production access control solution. If you need actual security, please go contact a security integrator.

## Usage

Samples of various configurations are present in the [`docs/samples`](./docs/samples/) directory. [`kitchen-sink.yaml`](./docs/samples/kitchen-sink.yaml) shows all options available to this component.

At a bare minimum, however:

```yml
uart:
  id: rs485_uart
  tx_pin: GPIO17
  rx_pin: GPIO18
  baud_rate: 38400
  flow_control_pin: GPIO21

osdp:
  uart_id: rs485_uart
  readers:
    - id: my_reader
      address: 1

      on_simple_card:
        on_read:
          - lambda: |-
              ESP_LOGI("card", "Card read: %s (%u bits, fmt %u)",
                       format_hex_pretty(data).c_str(), bits, format);
```

## Supported Features

This component supports:

- [x] Scanning standard cards (`osdp_RAW`) to `on_simple_card`
- [x] Reading keypresses (`osdp_KEYPAD`) to `on_keypress`
- [x] Setting LED state (`osdp_LED`) via `osdp.set_led`
  - [x] Permanent LED changes
  - [x] Temporary LED changes (with `duration` set)
- [x] Commanding buzzer/beeper (`osdp_BUZ`) via `osdp.beep`
- [ ] [UNTESTED] Toggling OSDP outputs (`osdp_OUT`) via `osdp.set_output`
- [ ] [UNTESTED] Sending display information (`osdp_TEXT`) via `osdp.display_text`
- [x] Tamper reporting (`osdp_RSTATR`)
  - [x] Reader lockout options
  - [x] Tamper flag reset via `osdp.clear_tamper`
  - [x] Cross-reboot tamper persistence
- [x] Transparent mode management
- [x] Authentication via PIV (x.509 smartcards)
  - [x] `on_read` channel for dynamic/advanced use cases.
  - [x] Standalone PIV verification via `authorized_certs` (individual fingerprints)
  - [x] Standalone PIV verification via `authorized_cas`
    - [x] Support for temporal validation (`notBefore`/`notAfter`)
    - [x] Support for EKU verification
    - [ ] Support for certificate chains (via AIA)
    - [ ] Support for OCSP/CRL validation
- [x] Authentication via FIDO2 (Yubikeys et al)
  - [x] `on_read` channel for dynamic/advanced use cases.
  - [x] Standalone FIDO verification via key handle

## Testing and Development

This project was tested against an HID pivClass RPK40. 
