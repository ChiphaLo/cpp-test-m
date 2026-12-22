#pragma once

#include <algorithm>
#include <cstddef>
#include <cstring>
#include <memory>
#include <utility>

namespace ms::core {

// A reusable byte buffer whose storage is never zero-filled: callers
// overwrite every byte that extend() returns.
class RawBuffer {
public:
    const char* data() const { return data_.get(); }
    std::size_t size() const { return size_; }
    bool empty() const { return size_ == 0; }
    void clear() { size_ = 0; }

    // Grows by n bytes and returns the start of the new part.
    char* extend(std::size_t n) {
        if (capacity_ - size_ < n) {
            const std::size_t want = std::max(capacity_ * 2, size_ + n);
            auto grown = std::make_unique_for_overwrite<char[]>(want);
            if (size_) std::memcpy(grown.get(), data_.get(), size_);
            data_ = std::move(grown);
            capacity_ = want;
        }
        char* const start = data_.get() + size_;
        size_ += n;
        return start;
    }
    void append(const char* p, std::size_t n) {
        if (n) std::memcpy(extend(n), p, n);
    }

private:
    std::unique_ptr<char[]> data_;
    std::size_t size_ = 0, capacity_ = 0;
};

}  // namespace ms::core
