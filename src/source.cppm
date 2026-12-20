module;

#include <openssl/bio.h>
#include <openssl/http.h>
#include <openssl/ssl.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <charconv>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <ctime>
#include <expected>
#include <filesystem>
#include <format>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

export module nax.source;

import nax.core;
import nax.platform;

namespace nax {

namespace fs = std::filesystem;

export inline bool is_remote(std::string_view name) {
  return name.starts_with("https://") || name.starts_with("http://");
}

// Keep URL credentials and query parameters out of diagnostics and JSON.
export inline std::string source_label(std::string_view name) {
  if (!is_remote(name)) return std::string(name);
  name = name.substr(0, name.find_first_of("?#"));
  if (name.contains('@')) return "<remote archive>";
  return std::string(name);
}

namespace http {

using TLS = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
using Connection = std::unique_ptr<BIO, decltype(&BIO_free_all)>;

struct Origin {
  std::string host, port, target;
  TLS tls{nullptr, SSL_CTX_free};
};

inline Result<Origin> parse(const std::string& url) {
  if (url.size() > 16384 || url.contains('#') || url.contains('\\') ||
      std::ranges::any_of(url, [](unsigned char c) { return c <= 32 || c >= 127; }))
    return fail(ErrorCode::InvalidArgument, "Expected a percent-encoded HTTP(S) URL without a fragment");
  int secure = 0, number = 0;
  char *user = nullptr, *host = nullptr, *path = nullptr;
  if (!OSSL_HTTP_parse_url(url.c_str(), &secure, &user, &host, nullptr, &number, &path, nullptr, nullptr))
    return fail(ErrorCode::InvalidArgument, "Invalid archive URL");
  Origin origin{host, std::to_string(number), path};
  const bool credentials = *user != 0;
  OPENSSL_free(host);
  OPENSSL_free(user);
  OPENSSL_free(path);
  if (credentials || origin.host.empty() || number <= 0 || number > 65535)
    return fail(ErrorCode::InvalidArgument, "Expected a host and no user information in archive URL");
  if (secure) {
    origin.tls.reset(SSL_CTX_new(TLS_client_method()));
    if (!origin.tls) return fail(ErrorCode::IoError, "Cannot initialize TLS");
    SSL_CTX_set_verify(origin.tls.get(), SSL_VERIFY_PEER, nullptr);
    const char* ca = std::getenv("SSL_CERT_FILE");
#if defined(__APPLE__)
    if (!ca) ca = "/etc/ssl/cert.pem";
#endif
    if (!(ca ? SSL_CTX_load_verify_file(origin.tls.get(), ca)
             : SSL_CTX_set_default_verify_paths(origin.tls.get())))
      return fail(ErrorCode::IoError, "Cannot load TLS trust roots");
  }
  return origin;
}

inline Result<Connection> connect(const Origin& origin, std::time_t deadline) {
  Connection conn(origin.tls ? BIO_new_ssl_connect(origin.tls.get()) : BIO_new(BIO_s_connect()), BIO_free_all);
  auto* bio = conn.get();
  if (!bio || BIO_set_conn_hostname(bio, origin.host.c_str()) <= 0 ||
      BIO_set_conn_port(bio, origin.port.c_str()) <= 0 || BIO_set_nbio(bio, 1) <= 0)
    return fail(ErrorCode::IoError, "Cannot initialize HTTP connection");
  if (origin.tls) {
    SSL* ssl = nullptr;
    BIO_get_ssl(bio, &ssl);
    if (!ssl) return fail(ErrorCode::IoError, "Cannot initialize TLS connection");
    auto name = origin.host;
    if (name.starts_with('[') && name.ends_with(']')) name = name.substr(1, name.size() - 2);
    if (!X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), name.c_str()) &&
        (!SSL_set1_host(ssl, name.c_str()) || !SSL_set_tlsext_host_name(ssl, name.c_str())))
      return fail(ErrorCode::IoError, "Cannot set TLS server name");
  }
  while (BIO_do_connect(bio) <= 0) {
    if (!BIO_should_retry(bio) || BIO_wait(bio, deadline, 10) != 1)
      return fail(ErrorCode::IoError, "Connection or TLS handshake failed");
  }
  return conn;
}

struct Response {
  std::uint64_t size = 0;
  std::string etag;
};

// Accept a single, unencoded range. Never reinterpret a full-body reply as
// a range or use a weak validator to stitch different versions together.
inline Result<Response> validate(std::string_view headers, std::uint64_t offset, std::size_t count) {
  const auto line = headers.substr(0, headers.find("\r\n"));
  if (!line.starts_with("HTTP/1.0 ") && !line.starts_with("HTTP/1.1 "))
    return fail(ErrorCode::IoError, "Invalid HTTP response");
  const auto code = line.substr(9, 3);
  if (code == "412") return fail(ErrorCode::IoError, "Remote archive changed");
  if (code == "404") return fail(ErrorCode::NotFound, "Remote archive not found");
  if (code != "206" || (line.size() > 12 && line[12] != ' '))
    return fail(ErrorCode::Unsupported, "Expected HTTP 206 for a byte range");
  headers.remove_prefix(line.size());
  std::string_view range, tag, length;
  while (headers.starts_with("\r\n")) {
    headers.remove_prefix(2);
    if (headers.empty()) break;
    auto field = headers.substr(0, headers.find("\r\n"));
    headers.remove_prefix(field.size());
    const auto colon = field.find(':');
    if (!colon || colon == field.npos || field.substr(0, colon).find_first_of(" \t") != field.npos)
      return fail(ErrorCode::IoError, "Invalid HTTP response header");
    const auto name = to_ascii_lower(field.substr(0, colon));
    auto value = field.substr(colon + 1);
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t')) value.remove_prefix(1);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t')) value.remove_suffix(1);
    if (name == "transfer-encoding" || (name == "content-encoding" && to_ascii_lower(value) != "identity"))
      return fail(ErrorCode::Unsupported, "Expected an identity-encoded range with a fixed length");
    auto* slot = name == "content-range" ? &range : name == "etag" ? &tag :
                 name == "content-length" ? &length : nullptr;
    if (slot) {
      if (!slot->empty() || value.empty()) return fail(ErrorCode::IoError, "Ambiguous HTTP range headers");
      *slot = value;
    }
  }
  if (tag.size() < 2 || tag.front() != '"' || tag.back() != '"' ||
      std::ranges::any_of(tag.substr(1, tag.size() - 2), [](unsigned char c) { return c <= 32 || c == 127 || c == '"'; }))
    return fail(ErrorCode::Unsupported, "Remote archive requires a strong ETag");
  const auto expected = std::format("bytes {}-{}/", offset, offset + count - 1);
  if (!range.starts_with(expected) || length != std::to_string(count))
    return fail(ErrorCode::IoError, "Unexpected HTTP byte range or length");
  range.remove_prefix(expected.size());
  std::uint64_t size = 0;
  const auto [end, ec] = std::from_chars(range.data(), range.data() + range.size(), size);
  if (ec != std::errc{} || end != range.data() + range.size() || offset > size || count > size - offset)
    return fail(ErrorCode::IoError, "Invalid remote archive size");
  return Response{size, std::string(tag)};
}

inline Result<Response> fetch(const Origin& origin, const Response& pinned,
                              std::uint64_t offset, std::span<std::byte> bytes) {
  const auto deadline = std::time(nullptr) + 30;
  auto connection = connect(origin, deadline);
  if (!connection) return std::unexpected(connection.error());
  auto* bio = connection->get();
  auto request = std::format("GET {} HTTP/1.1\r\nHost: {}:{}\r\nRange: bytes={}-{}\r\n"
                             "Accept-Encoding: identity\r\nConnection: close\r\n",
                             origin.target, origin.host, origin.port, offset, offset + bytes.size() - 1);
  if (!pinned.etag.empty()) request += "If-Match: " + pinned.etag + "\r\n";
  request += "\r\n";
  auto retry = [&] { return BIO_should_retry(bio) && BIO_wait(bio, deadline, 10) == 1; };
  for (std::string_view rest = request; !rest.empty();) {
    std::size_t n = 0;
    if (BIO_write_ex(bio, rest.data(), rest.size(), &n)) rest.remove_prefix(n);
    else if (!retry()) return fail(ErrorCode::IoError, "HTTP request failed");
  }
  auto read = [&](void* dest, std::size_t count) {
    std::size_t n = 0;
    while (std::time(nullptr) < deadline) {
      if (BIO_read_ex(bio, dest, count, &n)) return n;
      if (!retry()) break;
    }
    return std::size_t{};
  };
  std::string buffer;
  for (;;) {
    char chunk[2048];
    auto n = read(chunk, sizeof(chunk));
    if (!n || buffer.size() + n > 32768) return fail(ErrorCode::IoError, "Missing or oversized HTTP headers");
    buffer.append(chunk, n);
    auto boundary = buffer.find("\r\n\r\n");
    if (boundary == buffer.npos) continue;
    auto result = validate(std::string_view(buffer).substr(0, boundary), offset, bytes.size());
    if (!result) return std::unexpected(result.error());
    if (pinned.size && (pinned.size != result->size || pinned.etag != result->etag))
      return fail(ErrorCode::IoError, "Remote archive changed");
    auto body = std::string_view(buffer).substr(boundary + 4);
    if (body.size() > bytes.size()) return fail(ErrorCode::IoError, "Oversized HTTP range");
    std::ranges::copy(std::as_bytes(std::span(body)), bytes.begin());
    bytes = bytes.subspan(body.size());
    while (!bytes.empty()) {
      auto received = read(bytes.data(), bytes.size());
      if (!received) return fail(ErrorCode::IoError, "Incomplete HTTP range");
      bytes = bytes.subspan(received);
    }
    return result;
  }
}

struct Remote {
  Origin origin;
  Response version;
  std::vector<std::byte> prefix;
};

}  // namespace http

// An immutable, positionally readable source. Only explicit read operations
// opt into URLs. Mutation and staging always open a real local file.
export class ArchiveSource {
 public:
  static Result<ArchiveSource> open(const fs::path& path, std::size_t prefix_size = 0) {
    ArchiveSource source;
    if (prefix_size && is_remote(path.string())) {
      auto origin = http::parse(path.string());
      if (!origin) return std::unexpected(origin.error());
      std::vector<std::byte> prefix(prefix_size);
      auto version = http::fetch(*origin, {}, 0, prefix);
      if (!version) return std::unexpected(version.error());
      source.remote_ = std::make_unique<http::Remote>(std::move(*origin), std::move(*version), std::move(prefix));
    } else {
      auto file = RandomAccessFile::open(path, FileOpenMode::ReadOnly);
      if (!file) return std::unexpected(file.error());
      source.local_ = std::move(*file);
    }
    return source;
  }

  bool remote() const { return remote_ != nullptr; }
  Result<std::uint64_t> size() const {
    if (remote_) return remote_->version.size;
    return local_.size();
  }

  Result<void> read_at(std::uint64_t offset, std::span<std::byte> bytes) const {
    if (!remote_) return local_.read_at(offset, bytes);
    if (bytes.empty()) return {};
    if (offset == 0 && bytes.size() <= remote_->prefix.size()) {
      std::copy_n(remote_->prefix.begin(), bytes.size(), bytes.begin());
      return {};
    }
    if (offset > remote_->version.size || bytes.size() > remote_->version.size - offset)
      return fail(ErrorCode::FormatError, "Range exceeds remote archive");
    auto r = http::fetch(remote_->origin, remote_->version, offset, bytes);
    if (!r) return std::unexpected(r.error());
    return {};
  }

  FileMapping map_readonly(ReadPattern pattern) const {
    return remote_ ? FileMapping{} : local_.map_readonly(pattern);
  }
  void close() { local_.close(); remote_.reset(); }

 private:
  RandomAccessFile local_;
  std::unique_ptr<http::Remote> remote_;
};

}  // namespace nax
