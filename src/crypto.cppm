module;

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <expected>
#include <format>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <vector>

export module nax.crypto;

import nax.core;

namespace nax {

export using Key256 = std::array<std::byte, 32>;
export using Nonce96 = std::array<std::byte, 12>;
export using GcmTag128 = std::array<std::byte, 16>;

export enum class KdfAlg : std::uint8_t {
  None = 0,
  Argon2id = 1,
  Scrypt = 2,
};

export struct KdfParams {
  KdfAlg alg = KdfAlg::Argon2id;
  std::uint32_t mem_kib = 65536;   // 64 MiB
  std::uint32_t iterations = 3;
  std::uint32_t lanes = 4;
  std::array<std::byte, 16> salt{};
};

inline std::string last_openssl_error() {
  unsigned long err = ERR_get_error();
  if (err == 0) return "unknown OpenSSL error";
  char buf[256]{};
  ERR_error_string_n(err, buf, sizeof(buf));
  return std::string(buf);
}

struct EvpMdCtxDeleter {
  void operator()(EVP_MD_CTX* p) const noexcept { EVP_MD_CTX_free(p); }
};
struct EvpCipherCtxDeleter {
  void operator()(EVP_CIPHER_CTX* p) const noexcept { EVP_CIPHER_CTX_free(p); }
};
struct EvpKdfDeleter {
  void operator()(EVP_KDF* p) const noexcept { EVP_KDF_free(p); }
};
struct EvpKdfCtxDeleter {
  void operator()(EVP_KDF_CTX* p) const noexcept { EVP_KDF_CTX_free(p); }
};

export class Sha256Hasher {
 public:
  Sha256Hasher() { reset(); }

  void reset() {
    ctx_.reset(EVP_MD_CTX_new());
    if (ctx_) {
      EVP_DigestInit_ex(ctx_.get(), EVP_sha256(), nullptr);
    }
  }

  void update(std::span<const std::byte> data) {
    if (!ctx_ || data.empty()) return;
    EVP_DigestUpdate(ctx_.get(), data.data(), data.size());
  }

  [[nodiscard]] Sha256Digest finalize() {
    Sha256Digest out{};
    if (!ctx_) return out;
    unsigned int out_len = 0;
    EVP_DigestFinal_ex(ctx_.get(), reinterpret_cast<unsigned char*>(out.data()), &out_len);
    return out;
  }

 private:
  std::unique_ptr<EVP_MD_CTX, EvpMdCtxDeleter> ctx_;
};

export [[nodiscard]] inline Sha256Digest sha256(std::span<const std::byte> data) {
  Sha256Hasher h;
  h.update(data);
  return h.finalize();
}

export [[nodiscard]] inline Result<void> random_bytes(std::span<std::byte> out) {
  if (out.empty()) return {};
  if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(out.size())) != 1) {
    return fail(ErrorCode::CryptoError, std::format("RAND_bytes failed: {}", last_openssl_error()));
  }
  return {};
}

export [[nodiscard]] inline Result<Key256> derive_kek(std::string_view password, KdfParams& params,
                                              bool allow_fallback = false) {
  Key256 kek{};
  if (params.alg == KdfAlg::Argon2id) {
    std::unique_ptr<EVP_KDF, EvpKdfDeleter> kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr));
    if (kdf) {
      std::unique_ptr<EVP_KDF_CTX, EvpKdfCtxDeleter> kctx(EVP_KDF_CTX_new(kdf.get()));
      if (!kctx) {
        return fail(ErrorCode::CryptoError, std::format("EVP_KDF_CTX_new failed: {}", last_openssl_error()));
      }
      std::uint32_t threads = 1;  // Output depends solely on lanes, avoids OSSL_set_max_threads requirement
      std::uint32_t memcost = params.mem_kib;
      std::uint32_t iter = params.iterations;
      std::uint32_t lanes = params.lanes;
      std::array<OSSL_PARAM, 7> kdf_params{
          OSSL_PARAM_construct_octet_string(
              OSSL_KDF_PARAM_PASSWORD,
              const_cast<char*>(password.data()), password.size()),
          OSSL_PARAM_construct_octet_string(
              OSSL_KDF_PARAM_SALT,
              params.salt.data(), params.salt.size()),
          OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memcost),
          OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
          OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
          OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_THREADS, &threads),
          OSSL_PARAM_construct_end(),
      };
      if (EVP_KDF_derive(kctx.get(), reinterpret_cast<unsigned char*>(kek.data()), kek.size(),
                         kdf_params.data()) == 1) {
        return kek;
      }
      return fail(ErrorCode::CryptoError, std::format("Argon2id derive failed: {}", last_openssl_error()));
    }
    if (!allow_fallback) return fail(ErrorCode::Unsupported, "Argon2id provider unavailable");
    params.alg = KdfAlg::Scrypt;
  }

  if (params.alg == KdfAlg::Scrypt) {
    const std::uint64_t N = 1ULL << 15;
    const std::uint64_t r = 8;
    const std::uint64_t p = 1;
    if (EVP_PBE_scrypt(password.data(), password.size(),
                       reinterpret_cast<const unsigned char*>(params.salt.data()), params.salt.size(),
                       N, r, p, 64ULL * 1024 * 1024,
                       reinterpret_cast<unsigned char*>(kek.data()), kek.size()) != 1) {
      return fail(ErrorCode::CryptoError, std::format("EVP_PBE_scrypt failed: {}", last_openssl_error()));
    }
    return kek;
  }

  return fail(ErrorCode::CryptoError, "Unsupported KDF algorithm");
}

export [[nodiscard]] inline Result<std::vector<std::byte>> aead_encrypt(
    const Key256& key,
    const Nonce96& nonce,
    std::span<const std::byte> aad,
    std::span<const std::byte> plaintext) {
  std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) {
    return fail(ErrorCode::CryptoError, "EVP_CIPHER_CTX_new failed");
  }
  if (EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  if (EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr,
                         reinterpret_cast<const unsigned char*>(key.data()),
                         reinterpret_cast<const unsigned char*>(nonce.data())) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  int len = 0;
  if (!aad.empty()) {
    if (EVP_EncryptUpdate(ctx.get(), nullptr, &len,
                          reinterpret_cast<const unsigned char*>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
      return fail(ErrorCode::CryptoError, last_openssl_error());
    }
  }

  std::vector<std::byte> out(plaintext.size() + 16);
  int out_len = 0;
  if (!plaintext.empty()) {
    if (EVP_EncryptUpdate(ctx.get(),
                          reinterpret_cast<unsigned char*>(out.data()), &out_len,
                          reinterpret_cast<const unsigned char*>(plaintext.data()),
                          static_cast<int>(plaintext.size())) != 1) {
      return fail(ErrorCode::CryptoError, last_openssl_error());
    }
  }
  int final_len = 0;
  if (EVP_EncryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(out.data()) + out_len, &final_len) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  const int total_ct = out_len + final_len;
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16,
                          reinterpret_cast<unsigned char*>(out.data()) + total_ct) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  out.resize(static_cast<std::size_t>(total_ct) + 16);
  return out;
}

export [[nodiscard]] inline Result<std::vector<std::byte>> aead_decrypt(
    const Key256& key,
    const Nonce96& nonce,
    std::span<const std::byte> aad,
    std::span<const std::byte> ciphertext_and_tag) {
  if (ciphertext_and_tag.size() < 16) {
    return fail(ErrorCode::AuthFailed, "Ciphertext truncated (missing GCM authentication tag)");
  }
  const std::size_t ct_size = ciphertext_and_tag.size() - 16;
  const auto ct = ciphertext_and_tag.subspan(0, ct_size);
  const auto tag = ciphertext_and_tag.subspan(ct_size, 16);

  std::unique_ptr<EVP_CIPHER_CTX, EvpCipherCtxDeleter> ctx(EVP_CIPHER_CTX_new());
  if (!ctx) {
    return fail(ErrorCode::CryptoError, "EVP_CIPHER_CTX_new failed");
  }
  if (EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, static_cast<int>(nonce.size()), nullptr) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  if (EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr,
                         reinterpret_cast<const unsigned char*>(key.data()),
                         reinterpret_cast<const unsigned char*>(nonce.data())) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }
  int len = 0;
  if (!aad.empty()) {
    if (EVP_DecryptUpdate(ctx.get(), nullptr, &len,
                          reinterpret_cast<const unsigned char*>(aad.data()),
                          static_cast<int>(aad.size())) != 1) {
      return fail(ErrorCode::CryptoError, last_openssl_error());
    }
  }

  std::vector<std::byte> out(ct_size);
  int out_len = 0;
  if (ct_size > 0) {
    if (EVP_DecryptUpdate(ctx.get(),
                          reinterpret_cast<unsigned char*>(out.data()), &out_len,
                          reinterpret_cast<const unsigned char*>(ct.data()),
                          static_cast<int>(ct_size)) != 1) {
      return fail(ErrorCode::CryptoError, last_openssl_error());
    }
  }
  std::array<unsigned char, 16> tag_copy{};
  std::memcpy(tag_copy.data(), tag.data(), 16);
  if (EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, tag_copy.data()) != 1) {
    return fail(ErrorCode::CryptoError, last_openssl_error());
  }

  int final_len = 0;
  if (EVP_DecryptFinal_ex(ctx.get(), reinterpret_cast<unsigned char*>(out.data()) + out_len, &final_len) <= 0) {
    return fail(ErrorCode::AuthFailed, "AES-256-GCM authentication failed (wrong password or corrupted data)");
  }
  out.resize(static_cast<std::size_t>(out_len) + static_cast<std::size_t>(final_len));
  return out;
}

export [[nodiscard]] inline Result<void> wrap_master_key(
    const Key256& master_key,
    std::string_view password,
    KdfParams& params,
    Nonce96& out_nonce,
    std::array<std::byte, 32>& out_wrapped,
    GcmTag128& out_tag) {
  auto rsalt = random_bytes(params.salt);
  if (!rsalt) return std::unexpected(rsalt.error());
  auto rnonce = random_bytes(out_nonce);
  if (!rnonce) return std::unexpected(rnonce.error());

  auto kek = derive_kek(password, params, true);
  if (!kek) return std::unexpected(kek.error());

  static constexpr std::array<std::byte, 12> kWrapAad{
      std::byte{'N'}, std::byte{'A'}, std::byte{'X'}, std::byte{'1'},
      std::byte{'_'}, std::byte{'M'}, std::byte{'K'}, std::byte{'_'},
      std::byte{'W'}, std::byte{'R'}, std::byte{'A'}, std::byte{'P'},
  };
  auto ct = aead_encrypt(*kek, out_nonce, kWrapAad, master_key);
  if (!ct) return std::unexpected(ct.error());
  if (ct->size() != 48) {
    return fail(ErrorCode::CryptoError, "Unexpected wrapped key size");
  }
  std::memcpy(out_wrapped.data(), ct->data(), 32);
  std::memcpy(out_tag.data(), ct->data() + 32, 16);
  return {};
}

export [[nodiscard]] inline Result<Key256> unwrap_master_key(
    std::string_view password,
    KdfParams params,
    const Nonce96& nonce,
    std::span<const std::byte, 32> wrapped,
    const GcmTag128& tag) {
  auto kek = derive_kek(password, params);
  if (!kek) return std::unexpected(kek.error());

  std::array<std::byte, 48> combined{};
  std::memcpy(combined.data(), wrapped.data(), 32);
  std::memcpy(combined.data() + 32, tag.data(), 16);

  static constexpr std::array<std::byte, 12> kWrapAad{
      std::byte{'N'}, std::byte{'A'}, std::byte{'X'}, std::byte{'1'},
      std::byte{'_'}, std::byte{'M'}, std::byte{'K'}, std::byte{'_'},
      std::byte{'W'}, std::byte{'R'}, std::byte{'A'}, std::byte{'P'},
  };
  auto pt = aead_decrypt(*kek, nonce, kWrapAad, combined);
  if (!pt) return std::unexpected(pt.error());
  if (pt->size() != 32) {
    return fail(ErrorCode::CryptoError, "Unexpected master key length");
  }
  Key256 mk{};
  std::memcpy(mk.data(), pt->data(), 32);
  return mk;
}

export [[nodiscard]] inline std::array<std::byte, 33> build_page_aad(
    std::span<const std::byte, 16> archive_uuid,
    std::uint32_t group_id,
    std::uint32_t page_id,
    std::uint8_t codec,
    std::uint64_t raw_size) {
  BinaryWriter w;
  w.reserve(33);
  w.write_bytes(archive_uuid);
  w.write_u32(group_id);
  w.write_u32(page_id);
  w.write_u8(codec);
  w.write_u64(raw_size);
  std::array<std::byte, 33> aad{};
  std::memcpy(aad.data(), w.data().data(), 33);
  return aad;
}

export [[nodiscard]] inline std::array<std::byte, 36> build_index_aad(
    std::span<const std::byte, 16> archive_uuid,
    std::uint64_t raw_index_size) {
  BinaryWriter w;
  w.reserve(36);
  w.write_bytes(archive_uuid);
  w.write_string_raw("INDEX_NAX_V1");
  w.write_u64(raw_index_size);
  std::array<std::byte, 36> aad{};
  std::memcpy(aad.data(), w.data().data(), 36);
  return aad;
}

}  // namespace nax
