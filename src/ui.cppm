module;

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <format>
#include <iostream>
#include <mutex>
#include <string>
#include <string_view>

export module nax.ui;

import nax.core;
import nax.platform;

namespace nax {

export class Style {
 public:
  explicit Style(bool enabled) noexcept : enabled_(enabled) {}

  [[nodiscard]] std::string bold(std::string_view s) const {
    return enabled_ ? std::format("\033[1m{}\033[0m", s) : std::string(s);
  }
  [[nodiscard]] std::string dim(std::string_view s) const {
    return enabled_ ? std::format("\033[2m{}\033[0m", s) : std::string(s);
  }
  [[nodiscard]] std::string cyan(std::string_view s) const {
    return enabled_ ? std::format("\033[36m{}\033[0m", s) : std::string(s);
  }
  [[nodiscard]] std::string green(std::string_view s) const {
    return enabled_ ? std::format("\033[32m{}\033[0m", s) : std::string(s);
  }
  [[nodiscard]] std::string yellow(std::string_view s) const {
    return enabled_ ? std::format("\033[33m{}\033[0m", s) : std::string(s);
  }
  [[nodiscard]] std::string red(std::string_view s) const {
    return enabled_ ? std::format("\033[31m{}\033[0m", s) : std::string(s);
  }

 private:
  bool enabled_ = false;
};

export class ProgressTracker {
 public:
  ProgressTracker(TerminalInfo term, std::string label, std::uint64_t total_bytes, std::uint64_t total_files,
                  bool quiet)
      : term_(term),
        label_(std::move(label)),
        total_bytes_(total_bytes),
        total_files_(total_files),
        quiet_(quiet),
        start_(std::chrono::steady_clock::now()),
        last_draw_(start_ - std::chrono::milliseconds(100)) {}

  void set_totals(std::uint64_t total_bytes, std::uint64_t total_files) noexcept {
    total_bytes_.store(total_bytes, std::memory_order_relaxed);
    total_files_.store(total_files, std::memory_order_relaxed);
  }

  void advance(std::uint64_t delta_bytes, std::uint64_t delta_files, std::string_view item) {
    done_bytes_.fetch_add(delta_bytes, std::memory_order_relaxed);
    done_files_.fetch_add(delta_files, std::memory_order_relaxed);
    if (!term_.is_tty || quiet_) return;

    std::lock_guard lk(mu_);
    if (!item.empty()) current_item_ = std::string(item);
    const auto now = std::chrono::steady_clock::now();
    if (now - last_draw_ < std::chrono::milliseconds(50)) return;
    last_draw_ = now;
    draw_locked(now);
  }

  void set_item(std::string_view item) {
    if (!term_.is_tty || quiet_) return;
    std::lock_guard lk(mu_);
    current_item_ = std::string(item);
    const auto now = std::chrono::steady_clock::now();
    if (now - last_draw_ < std::chrono::milliseconds(50)) return;
    last_draw_ = now;
    draw_locked(now);
  }

  void finish() {
    if (!term_.is_tty || quiet_) return;
    std::lock_guard lk(mu_);
    if (drew_once_) {
      std::cerr << "\r\033[K" << std::flush;
      drew_once_ = false;
    }
  }

  [[nodiscard]] double elapsed_seconds() const {
    const auto now = std::chrono::steady_clock::now();
    return std::chrono::duration<double>(now - start_).count();
  }

 private:
  void draw_locked(std::chrono::steady_clock::time_point now) {
    const std::uint64_t done_b = done_bytes_.load(std::memory_order_relaxed);
    const std::uint64_t tot_b = total_bytes_.load(std::memory_order_relaxed);
    const std::uint64_t done_f = done_files_.load(std::memory_order_relaxed);
    const std::uint64_t tot_f = total_files_.load(std::memory_order_relaxed);

    const double secs = std::max(0.001, std::chrono::duration<double>(now - start_).count());
    const double rate = static_cast<double>(done_b) / secs;
    double frac = 0.0;
    if (tot_b > 0) {
      frac = std::clamp(static_cast<double>(done_b) / static_cast<double>(tot_b), 0.0, 1.0);
    } else if (tot_f > 0) {
      frac = std::clamp(static_cast<double>(done_f) / static_cast<double>(tot_f), 0.0, 1.0);
    }

    constexpr int kBarWidth = 18;
    const int filled = static_cast<int>(frac * kBarWidth);
    std::string bar;
    bar.reserve(kBarWidth * 3);
    for (int i = 0; i < kBarWidth; ++i) {
      bar += (i < filled) ? "█" : "░";
    }

    std::string line = std::format(
        "{} [{}] {:5.1f}% | {}/{} | {} | {}",
        label_, bar, frac * 100.0,
        format_bytes(done_b), format_bytes(tot_b),
        format_rate(rate), current_item_);

    const std::size_t max_cols = static_cast<std::size_t>(std::max(32, term_.width - 1));
    if (line.size() > max_cols) {
      line.resize(max_cols > 3 ? max_cols - 3 : max_cols);
      if (max_cols > 3) line += "...";
    }

    std::cerr << "\r\033[K" << line << std::flush;
    drew_once_ = true;
  }

  TerminalInfo term_;
  std::string label_;
  std::atomic<std::uint64_t> total_bytes_{0};
  std::atomic<std::uint64_t> total_files_{0};
  std::atomic<std::uint64_t> done_bytes_{0};
  std::atomic<std::uint64_t> done_files_{0};
  bool quiet_ = false;
  std::chrono::steady_clock::time_point start_;
  std::chrono::steady_clock::time_point last_draw_;
  std::mutex mu_;
  std::string current_item_;
  bool drew_once_ = false;
};

}  // namespace nax
