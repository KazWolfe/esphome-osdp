#pragma once

#include "esphome/core/defines.h"

#ifdef USE_OSDP_PIV

#include <cstdint>
#include <vector>

namespace esphome {
namespace osdp {

// Decompresses a gzip-wrapped buffer (RFC 1952) into `out`. Returns false on
// malformed input or a decompression error. PIV certificates may be stored
// gzip-compressed on the card (NIST SP800-73-4's CertInfo byte, bit 0).
bool gzip_inflate(const uint8_t *in, size_t in_len, std::vector<uint8_t> &out);

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_PIV
