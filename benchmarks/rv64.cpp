// Freestanding QEMU virt probe. Only the scanner runs between rdinstret reads.
import nax.cpu;

using Word = unsigned long;
alignas(64) unsigned char data[4096 + 8];

extern "C" __attribute__((naked, section(".start"))) void _start() {
  asm volatile("li sp, 0x81000000\nli t0, 0x6600\ncsrs mstatus, t0\ncall check\n");
}

[[noreturn]] static void finish(bool ok) {
  *reinterpret_cast<volatile unsigned*>(0x100000) = ok ? 0x5555 : 0x13333;
  for (;;) asm volatile("wfi");
}

[[gnu::noinline]] bool scan(const unsigned char* p, Word n) {
  return nax::cpu::text_sample(p, n);
}

static bool reference(const unsigned char* p, Word n) {
  Word bad = 0;
  for (Word i = 0; i < n; ++i) {
    auto c = p[i];
    if (!c) return false;
    if ((c < 32 && c != 9 && c != 10 && c != 13) || c == 127) ++bad;
  }
  return n && bad <= n / 10;
}

#if defined(MEASURE)
static void number(Word x) {
  if (x > 9) number(x / 10);
  *reinterpret_cast<volatile unsigned char*>(0x10000000) = '0' + x % 10;
}

static Word counter() {
  Word value;
  asm volatile("rdinstret %0" : "=r"(value) :: "memory");
  return value;
}

extern "C" void check() {
  for (unsigned mode = 0; mode < 5; ++mode) {
    for (unsigned j = 0; j < sizeof(data); ++j) {
      unsigned char c = 'A' + j % 26;
      if (mode == 1 && j % 30 == 0) c = 10;
      if (mode == 2 && j % 8 == 0) c = 9;
      if (mode == 3 && j % 11 == 0) c = 127;
      if (mode == 4 && j == 2048) c = 0;
      data[j] = c;
    }
    Word total = 0;
    for (unsigned off = 0; off < 8; ++off) {
      bool expected = reference(data + off, 4096);
      auto start = counter();
      bool result = scan(data + off, 4096);
      total += counter() - start;
      if (result != expected) finish(false);
    }
    number(total / 8);
    *reinterpret_cast<volatile unsigned char*>(0x10000000) = ' ';
  }
  finish(true);
}
#else
extern "C" void check() {
  unsigned state = 42;
  for (unsigned i = 0; i < 16000; ++i) {
    unsigned n = i % 4097;
    auto* p = data + (i / 7) % 8;
    for (unsigned j = 0; j < n; ++j) {
      state = state * 1664525 + 1013904223;
      p[j] = (state & 31) < i % 32 ? state >> 24 : 'x';
    }
    if (scan(p, n) != reference(p, n)) finish(false);
  }
  for (unsigned off = 0; off < 8; ++off) {
    for (unsigned c = 0; c < 256; ++c) {
      for (unsigned n = 1; n <= 128; ++n) {
        auto* p = data + off;
        for (unsigned j = 0; j < n; ++j) p[j] = j % 10 == 0 ? c : 'x';
        if (scan(p, n) != reference(p, n)) finish(false);
        p[n - 1] = 0;
        if (scan(p, n)) finish(false);
      }
    }
  }
  finish(true);
}
#endif
