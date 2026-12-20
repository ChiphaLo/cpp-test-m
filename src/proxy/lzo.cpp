// LZO1X decompression with bounds checks on every read and copy.
//
// The stream is a sequence of literal runs and back references. The first
// byte may encode a leading literal run (values above 17). After that each
// instruction byte t selects:
//   t <  16 : a literal run (directly after a match: a 2- or 3-byte M1 match)
//   t >= 64 : M2, a short match within 2 KiB
//   t >= 32 : M3, a match within 16 KiB
//   t >= 16 : M4, a match within 48 KiB, or the end-of-stream marker
// The low two bits of the last distance byte give 0 to 3 trailing literals.
#include "proxy/lzo.hpp"

#include <cstdint>

namespace ms::proxy::lzo {
namespace {

class Decoder {
public:
    Decoder(std::string_view in, std::string& out, std::size_t limit) : in_(in), out_(out), limit_(limit) {}

    bool run() {
        out_.clear();
        std::size_t t = 0;
        // State: which step comes next.
        enum class Step { Instruction, FirstLiteralRun, Match, MatchNext } step = Step::Instruction;
        if (in_.empty()) return false;
        if (byte(0) > 17) {
            t = byte(0) - 17;
            ip_ = 1;
            if (t < 4) {
                step = Step::MatchNext;
            } else {
                if (!literals(t)) return false;
                step = Step::FirstLiteralRun;
            }
        }
        for (;;) {
            switch (step) {
            case Step::Instruction: {
                if (!next(t)) return false;
                if (t >= 16) {
                    step = Step::Match;
                    break;
                }
                if (t == 0) {
                    if (!long_length(t, 15)) return false;
                }
                if (!literals(t + 3)) return false;
                step = Step::FirstLiteralRun;
                break;
            }
            case Step::FirstLiteralRun: {
                if (!next(t)) return false;
                if (t >= 16) {
                    step = Step::Match;
                    break;
                }
                // A 3-byte match 2 KiB + 1 back or more.
                std::size_t hi = 0;
                if (!next(hi)) return false;
                const std::size_t dist = 1 + 0x0800 + (t >> 2) + (hi << 2);
                if (!copy_match(dist, 3)) return false;
                if (!trailing(t)) return false;
                step = t ? Step::MatchNext : Step::Instruction;
                break;
            }
            case Step::Match: {
                std::size_t dist = 0, len = 0;
                if (t >= 64) {
                    std::size_t hi = 0;
                    if (!next(hi)) return false;
                    dist = 1 + ((t >> 2) & 7) + (hi << 3);
                    len = (t >> 5) - 1 + 2;
                } else if (t >= 32) {
                    len = t & 31;
                    if (len == 0 && !long_length(len, 31)) return false;
                    len += 2;
                    std::size_t lo = 0, hi = 0;
                    if (!next(lo) || !next(hi)) return false;
                    dist = 1 + (lo >> 2) + (hi << 6);
                } else if (t >= 16) {
                    std::size_t base = (t & 8) << 11;
                    len = t & 7;
                    if (len == 0 && !long_length(len, 7)) return false;
                    len += 2;
                    std::size_t lo = 0, hi = 0;
                    if (!next(lo) || !next(hi)) return false;
                    dist = base + (lo >> 2) + (hi << 6);
                    if (dist == 0) return ip_ == in_.size();  // end of stream
                    dist += 0x4000;
                } else {
                    // M1 directly after a match: 2 bytes within 1 KiB.
                    std::size_t hi = 0;
                    if (!next(hi)) return false;
                    dist = 1 + (t >> 2) + (hi << 2);
                    len = 2;
                }
                if (!copy_match(dist, len)) return false;
                // Trailing literals come from the low bits of the byte two
                // positions back (the first distance byte for M3 and M4).
                t = static_cast<unsigned char>(in_[ip_ - 2]) & 3;
                step = t ? Step::MatchNext : Step::Instruction;
                break;
            }
            case Step::MatchNext: {
                if (!literals(t)) return false;
                if (!next(t)) return false;
                step = Step::Match;
                break;
            }
            }
        }
    }

private:
    std::size_t byte(std::size_t i) const { return static_cast<unsigned char>(in_[i]); }

    bool next(std::size_t& v) {
        if (ip_ >= in_.size()) return false;
        v = byte(ip_++);
        return true;
    }

    // Zero bytes each add 255, then a final non-zero byte adds itself.
    bool long_length(std::size_t& t, std::size_t base) {
        std::size_t extra = 0;
        for (;;) {
            if (ip_ >= in_.size()) return false;
            if (in_[ip_] != 0) break;
            extra += 255;
            if (extra > limit_ + 255) return false;
            ++ip_;
        }
        t = extra + base + byte(ip_++);
        return true;
    }

    bool literals(std::size_t n) {
        if (n > in_.size() - ip_ || out_.size() + n > limit_) return false;
        out_.append(in_.data() + ip_, n);
        ip_ += n;
        return true;
    }

    bool copy_match(std::size_t dist, std::size_t len) {
        if (dist == 0 || dist > out_.size() || out_.size() + len > limit_) return false;
        std::size_t from = out_.size() - dist;
        // Overlapping copies repeat the pattern, so copy byte by byte.
        for (std::size_t i = 0; i < len; ++i) out_.push_back(out_[from + i]);
        return true;
    }

    bool trailing(std::size_t& t) {
        t = static_cast<unsigned char>(in_[ip_ - 2]) & 3;
        return true;
    }

    std::string_view in_;
    std::string& out_;
    std::size_t limit_;
    std::size_t ip_ = 0;
};

}  // namespace

bool decompress1x(std::string_view in, std::string& out, std::size_t limit) {
    Decoder d(in, out, limit);
    return d.run();
}

}  // namespace ms::proxy::lzo
