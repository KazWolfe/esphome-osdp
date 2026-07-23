#pragma once

#include "esphome/core/defines.h"

#ifdef USE_OSDP_FIDO

#include <cstdint>
#include <string>
#include <vector>

namespace esphome {
namespace osdp {

// Minimal CBOR (RFC 8949) helpers -- just enough to build a CTAP2
// authenticatorGetAssertion request and parse its response map. Not a
// general-purpose CBOR library: no indefinite-length items, no negative
// integers, no floats, no tags.
class CborWriter {
 public:
  void write_uint(uint64_t v);
  void write_bstr(const uint8_t *data, size_t len);
  void write_tstr(const std::string &s);
  void write_bool(bool v);
  void write_map_header(size_t num_pairs);
  void write_array_header(size_t num_items);

  const std::vector<uint8_t> &data() const { return this->buf_; }

 private:
  void write_type_and_len_(uint8_t major_type, uint64_t len);
  std::vector<uint8_t> buf_;
};

// A parsed CBOR value's location within the source buffer, or "not found."
struct CborValue {
  bool valid{false};
  uint8_t major_type{0};
  uint64_t uint_value{0};
  const uint8_t *bytes{nullptr};  // for bstr/tstr: pointer into source buffer
  size_t length{0};               // byte length (bstr/tstr) or item count (array/map)
};

// Reads one CBOR item starting at `buf[offset]`; returns the number of bytes
// consumed (0 on malformed input). `out` describes the item; for
// array/map, the caller must walk `out.length` sub-items themselves by
// repeatedly calling this again at the returned offset.
size_t cbor_read_value(const uint8_t *buf, size_t len, size_t offset, CborValue *out);

// Walks a single top-level map, looking for `key` among its (assumed
// unsigned-integer) keys, returning that key's value. Skips values it
// doesn't need via cbor_read_value's declared lengths (nested
// arrays/maps' sub-items are skipped generically, not interpreted).
CborValue cbor_map_get(const uint8_t *map_buf, size_t map_len, uint64_t key);

// Looks up a text-string key within a map CborValue that cbor_map_get()/
// cbor_read_value() already produced (`.bytes` pointing past the map's own
// header, at its first key; `.length` the pair count) -- CTAP2's
// PublicKeyCredentialDescriptor/UserEntity sub-maps use "id"/"type"/... text
// keys rather than integers. `buf_end` bounds the walk (the end of the
// overall source buffer the sub-map was parsed from).
CborValue cbor_submap_get_str(const CborValue &map, const uint8_t *buf_end, const char *key);

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_FIDO
