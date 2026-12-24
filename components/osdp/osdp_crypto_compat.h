#pragma once

/// mbedTLS 3.x / 4.x differences used by the PIV and FIDO authlets.
/// mbedTLS 4 removed mbedtls/sha256.h and mbedtls_pk_get_type(); hashing goes through PSA instead.

#include <cstddef>
#include <cstdint>

#include <mbedtls/build_info.h>
#include <mbedtls/md.h>
#include <mbedtls/pk.h>

#if MBEDTLS_VERSION_MAJOR >= 4
#include <psa/crypto.h>
#else
#include <mbedtls/sha256.h>
#endif

namespace esphome {
namespace osdp {

enum class PkKind : uint8_t { OTHER, EC, RSA };

/// Initialize the crypto library. mbedTLS 4 needs this before any key or certificate parsing. Safe to call repeatedly.
inline void crypto_init() {
#if MBEDTLS_VERSION_MAJOR >= 4
  psa_crypto_init();
#endif
}

/// SHA-256 of `data` into `out` (32 bytes).
inline void sha256(const uint8_t *data, size_t len, uint8_t *out) {
#if MBEDTLS_VERSION_MAJOR >= 4
  size_t out_len = 0;
  psa_hash_compute(PSA_ALG_SHA_256, data, len, out, 32, &out_len);
#else
  mbedtls_sha256(data, len, out, /*is224=*/0);
#endif
}

inline PkKind pk_kind(const mbedtls_pk_context *pk) {
#if MBEDTLS_VERSION_MAJOR >= 4
  psa_key_type_t type = mbedtls_pk_get_key_type(pk);
  if (PSA_KEY_TYPE_IS_ECC(type))
    return PkKind::EC;
  if (PSA_KEY_TYPE_IS_RSA(type))
    return PkKind::RSA;
#else
  mbedtls_pk_type_t type = mbedtls_pk_get_type(pk);
  if (type == MBEDTLS_PK_ECKEY)
    return PkKind::EC;
  if (type == MBEDTLS_PK_RSA)
    return PkKind::RSA;
#endif
  return PkKind::OTHER;
}

}  // namespace osdp
}  // namespace esphome
