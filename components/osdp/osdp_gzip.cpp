#include "osdp_gzip.h"

#include "esphome/core/defines.h"

#ifdef USE_OSDP_PIV

#include "esphome/core/log.h"

// ESP-IDF bundles miniz (via esp_rom) rather than real zlib. That header
// unconditionally sets MINIZ_NO_ZLIB_APIS (no mz_stream/mz_inflate*
// zlib-style API at all, just the low-level tinfl_* coroutine) and
// MINIZ_NO_MALLOC (rules out tinfl_decompress_mem_to_heap()), so the two
// platforms can't share one inflate loop the way a real-zlib-on-both-sides
// port could -- host uses zlib's streaming inflate() into a growable
// buffer, ESP-IDF uses miniz's tinfl_decompress_mem_to_mem() into a
// pre-sized buffer instead. Both agree on the *raw DEFLATE* convention (no
// zlib/gzip wrapper), which is what lets the hand-rolled gzip header parse
// below feed either backend identically.
#ifdef USE_ESP32
#include "miniz.h"
#else
#include <zlib.h>
#endif

namespace esphome {
namespace osdp {

static const char *const TAG = "osdp.gzip";

bool gzip_inflate(const uint8_t *in, size_t in_len, std::vector<uint8_t> &out) {
  // RFC 1952 gzip header: magic (2) + method (1) + flags (1) + mtime (4) +
  // xfl (1) + os (1) = 10 fixed bytes, then optional fields per `flags`,
  // then the raw DEFLATE stream, then an 8-byte CRC32+ISIZE trailer that
  // isn't needed just to recover the decompressed bytes.
  if (in_len < 10 || in[0] != 0x1F || in[1] != 0x8B || in[2] != 0x08) {
    ESP_LOGW(TAG, "Not a gzip stream (bad magic/method)");
    return false;
  }
  uint8_t flags = in[3];
  size_t pos = 10;
  if (flags & 0x04) {  // FEXTRA
    if (pos + 2 > in_len)
      return false;
    uint16_t xlen = static_cast<uint16_t>(in[pos] | (in[pos + 1] << 8));
    pos += 2 + xlen;
  }
  if (flags & 0x08) {  // FNAME, NUL-terminated
    while (pos < in_len && in[pos] != 0)
      pos++;
    pos++;
  }
  if (flags & 0x10) {  // FCOMMENT, NUL-terminated
    while (pos < in_len && in[pos] != 0)
      pos++;
    pos++;
  }
  if (flags & 0x02) {  // FHCRC
    pos += 2;
  }
  if (pos >= in_len) {
    ESP_LOGW(TAG, "gzip header parsing ran past the buffer");
    return false;
  }

  const uint8_t *deflate_in = in + pos;
  size_t deflate_len = in_len - pos;

#ifdef USE_ESP32
  // miniz's zlib-style streaming API is compiled out on ESP-IDF
  // (MINIZ_NO_ZLIB_APIS), so this uses the low-level tinfl_decompress()
  // coroutine directly instead, into a fixed dictionary-sized buffer -- PIV
  // certs are a few KB at most, well under TINFL_LZ_DICT_SIZE (32KB).
  out.assign(TINFL_LZ_DICT_SIZE, 0);
  tinfl_decompressor decomp;
  tinfl_init(&decomp);
  size_t in_bytes = deflate_len;
  size_t out_bytes = out.size();
  tinfl_status status = tinfl_decompress(&decomp, deflate_in, &in_bytes, out.data(), out.data(), &out_bytes,
                                          0 /* raw deflate, output buffer holds the whole stream */);
  if (status != TINFL_STATUS_DONE) {
    ESP_LOGW(TAG, "gzip inflate failed (tinfl status=%d)", static_cast<int>(status));
    return false;
  }
  out.resize(out_bytes);
#else
  z_stream strm{};
  if (inflateInit2(&strm, -15) != Z_OK) {
    ESP_LOGW(TAG, "inflateInit2 failed");
    return false;
  }
  strm.next_in = const_cast<uint8_t *>(deflate_in);
  strm.avail_in = static_cast<unsigned>(deflate_len);

  out.clear();
  uint8_t chunk[512];
  int rc;
  do {
    strm.next_out = chunk;
    strm.avail_out = sizeof(chunk);
    rc = inflate(&strm, Z_NO_FLUSH);
    if (rc != Z_OK && rc != Z_STREAM_END) {
      ESP_LOGW(TAG, "gzip inflate failed (rc=%d)", rc);
      inflateEnd(&strm);
      return false;
    }
    size_t produced = sizeof(chunk) - strm.avail_out;
    out.insert(out.end(), chunk, chunk + produced);
  } while (rc != Z_STREAM_END && strm.avail_in > 0);

  inflateEnd(&strm);
  if (rc != Z_STREAM_END) {
    ESP_LOGW(TAG, "gzip stream ended without a final block (truncated input?)");
    return false;
  }
#endif
  return true;
}

}  // namespace osdp
}  // namespace esphome

#endif  // USE_OSDP_PIV
