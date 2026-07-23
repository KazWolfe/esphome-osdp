#include "cbor.h"

#include "esphome/core/defines.h"

#ifdef USE_OSDP_FIDO

#include <cstring>

namespace esphome {
namespace osdp {

void CborWriter::write_type_and_len_(uint8_t major_type, uint64_t len) {
  uint8_t mt = static_cast<uint8_t>(major_type << 5);
  if (len < 24) {
    this->buf_.push_back(mt | static_cast<uint8_t>(len));
  } else if (len <= 0xFF) {
    this->buf_.push_back(mt | 24);
    this->buf_.push_back(static_cast<uint8_t>(len));
  } else if (len <= 0xFFFF) {
    this->buf_.push_back(mt | 25);
    this->buf_.push_back(static_cast<uint8_t>(len >> 8));
    this->buf_.push_back(static_cast<uint8_t>(len));
  } else if (len <= 0xFFFFFFFFULL) {
    this->buf_.push_back(mt | 26);
    for (int shift = 24; shift >= 0; shift -= 8)
      this->buf_.push_back(static_cast<uint8_t>(len >> shift));
  } else {
    this->buf_.push_back(mt | 27);
    for (int shift = 56; shift >= 0; shift -= 8)
      this->buf_.push_back(static_cast<uint8_t>(len >> shift));
  }
}

void CborWriter::write_uint(uint64_t v) { this->write_type_and_len_(0, v); }

void CborWriter::write_bstr(const uint8_t *data, size_t len) {
  this->write_type_and_len_(2, len);
  this->buf_.insert(this->buf_.end(), data, data + len);
}

void CborWriter::write_tstr(const std::string &s) {
  this->write_type_and_len_(3, s.size());
  this->buf_.insert(this->buf_.end(), s.begin(), s.end());
}

void CborWriter::write_bool(bool v) { this->buf_.push_back(v ? 0xF5 : 0xF4); }

void CborWriter::write_map_header(size_t num_pairs) { this->write_type_and_len_(5, num_pairs); }

void CborWriter::write_array_header(size_t num_items) { this->write_type_and_len_(4, num_items); }

// Reads one item's header (major type + argument), NOT descending into
// array/map contents. Returns bytes consumed by the header alone (0 on
// malformed input).
static size_t read_header(const uint8_t *buf, size_t len, size_t offset, uint8_t *major_type, uint64_t *arg) {
  if (offset >= len)
    return 0;
  uint8_t b0 = buf[offset];
  *major_type = b0 >> 5;
  uint8_t info = b0 & 0x1F;
  if (info < 24) {
    *arg = info;
    return 1;
  }
  size_t nbytes;
  if (info == 24)
    nbytes = 1;
  else if (info == 25)
    nbytes = 2;
  else if (info == 26)
    nbytes = 4;
  else if (info == 27)
    nbytes = 8;
  else
    return 0;  // indefinite-length / reserved: unsupported
  if (offset + 1 + nbytes > len)
    return 0;
  uint64_t v = 0;
  for (size_t i = 0; i < nbytes; i++)
    v = (v << 8) | buf[offset + 1 + i];
  *arg = v;
  return 1 + nbytes;
}

// Real CTAP2 responses this parses nest a few levels deep at most (a
// top-level map, a credential/user sub-map, and their string/byte values);
// this is generous headroom over that, not a tight fit.
static constexpr size_t MAX_CBOR_NESTING_DEPTH = 16;

// Skips one full item (including nested array/map contents), returning the
// total bytes consumed (0 on malformed input, or on exceeding
// MAX_CBOR_NESTING_DEPTH -- `arg` array/map counts are attacker-controlled,
// and this recurses per nesting level, so an unbounded depth is a stack
// exhaustion crash on a small embedded task stack).
static size_t skip_item(const uint8_t *buf, size_t len, size_t offset, size_t depth = 0) {
  if (depth > MAX_CBOR_NESTING_DEPTH)
    return 0;
  uint8_t major_type;
  uint64_t arg;
  size_t header_len = read_header(buf, len, offset, &major_type, &arg);
  if (header_len == 0)
    return 0;
  size_t pos = offset + header_len;
  switch (major_type) {
    case 0:  // unsigned int
    case 1:  // negative int
      return header_len;
    case 2:  // byte string
    case 3:  // text string
      // `arg` is attacker-controlled (up to 8 length bytes, so up to
      // UINT64_MAX) -- bound it against `len` first so `pos + arg` can't
      // wrap back under `len` and pass a bogus huge length through.
      if (arg > len || pos > len - arg)
        return 0;
      return header_len + arg;
    case 4:  // array: `arg` items
      for (uint64_t i = 0; i < arg; i++) {
        size_t item_len = skip_item(buf, len, pos, depth + 1);
        if (item_len == 0)
          return 0;
        pos += item_len;
      }
      return pos - offset;
    case 5:  // map: `arg` key/value pairs
      for (uint64_t i = 0; i < arg; i++) {
        size_t key_len = skip_item(buf, len, pos, depth + 1);
        if (key_len == 0)
          return 0;
        pos += key_len;
        size_t val_len = skip_item(buf, len, pos, depth + 1);
        if (val_len == 0)
          return 0;
        pos += val_len;
      }
      return pos - offset;
    case 7:  // simple/bool/null
      return header_len;
    default:
      return 0;
  }
}

size_t cbor_read_value(const uint8_t *buf, size_t len, size_t offset, CborValue *out) {
  uint8_t major_type;
  uint64_t arg;
  size_t header_len = read_header(buf, len, offset, &major_type, &arg);
  if (header_len == 0)
    return 0;
  out->valid = true;
  out->major_type = major_type;
  out->uint_value = arg;
  switch (major_type) {
    case 2:
    case 3: {
      size_t pos = offset + header_len;
      if (arg > len || pos > len - arg) {
        out->valid = false;
        return 0;
      }
      out->bytes = buf + pos;
      out->length = arg;
      return header_len + arg;
    }
    case 4:
    case 5:
      out->bytes = buf + offset + header_len;  // start of first sub-item
      out->length = arg;                       // item (array) or pair (map) count
      return skip_item(buf, len, offset);
    default:
      out->bytes = nullptr;
      out->length = 0;
      return header_len;
  }
}

CborValue cbor_map_get(const uint8_t *map_buf, size_t map_len, uint64_t key) {
  CborValue map_header{};
  size_t consumed = cbor_read_value(map_buf, map_len, 0, &map_header);
  CborValue not_found{};
  if (consumed == 0 || map_header.major_type != 5)
    return not_found;

  size_t pos = map_header.bytes - map_buf;
  for (uint64_t i = 0; i < map_header.length; i++) {
    CborValue key_val{};
    size_t key_len = cbor_read_value(map_buf, map_len, pos, &key_val);
    if (key_len == 0)
      return not_found;
    pos += key_len;

    if (key_val.major_type == 0 && key_val.uint_value == key) {
      CborValue value{};
      cbor_read_value(map_buf, map_len, pos, &value);
      return value;
    }
    size_t val_len = skip_item(map_buf, map_len, pos);
    if (val_len == 0)
      return not_found;
    pos += val_len;
  }
  return not_found;
}

CborValue cbor_submap_get_str(const CborValue &map, const uint8_t *buf_end, const char *key) {
  CborValue not_found{};
  if (!map.valid || map.major_type != 5 || map.bytes == nullptr)
    return not_found;

  size_t key_str_len = strlen(key);
  const uint8_t *p = map.bytes;
  for (uint64_t i = 0; i < map.length && p < buf_end; i++) {
    CborValue key_val{};
    size_t key_len = cbor_read_value(p, buf_end - p, 0, &key_val);
    if (key_len == 0)
      return not_found;
    p += key_len;

    CborValue value{};
    size_t val_len = cbor_read_value(p, buf_end - p, 0, &value);
    if (val_len == 0)
      return not_found;

    if (key_val.major_type == 3 && key_val.length == key_str_len &&
        memcmp(key_val.bytes, key, key_str_len) == 0) {
      return value;
    }
    p += val_len;
  }
  return not_found;
}

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_FIDO
