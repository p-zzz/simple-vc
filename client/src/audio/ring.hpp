#pragma once
// A lock-free ring of float samples for exactly one writer thread and one
// reader thread (single producer, single consumer). This is how audio moves
// between the device callbacks and the network thread: no locks, no
// allocation after construction, so the callbacks never wait.
//
// Each side only writes its own index (the writer head_, the reader tail_)
// and reads the other one with acquire/release order, which makes the
// samples written before an index update visible to the other thread.

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <memory>

namespace audio {

class FloatRing {
public:
    // capacity is rounded up to a power of two (index math with a mask).
    explicit FloatRing(std::size_t capacity) {
        std::size_t c = 1;
        while (c < capacity) c <<= 1;
        buf_ = std::make_unique<float[]>(c);
        mask_ = c - 1;
    }
    FloatRing(const FloatRing&) = delete;
    FloatRing& operator=(const FloatRing&) = delete;

    std::size_t capacity() const { return mask_ + 1; }

    // Samples that can be read now. Either side may call it; the answer is
    // only a lower bound for the reader and an upper bound for the writer.
    std::size_t size() const {
        return head_.load(std::memory_order_acquire) - tail_.load(std::memory_order_acquire);
    }

    // Writer side. Writes as many of the n samples as fit; returns how many.
    std::size_t write(const float* data, std::size_t n) {
        std::size_t head = head_.load(std::memory_order_relaxed);
        std::size_t tail = tail_.load(std::memory_order_acquire);
        n = std::min(n, capacity() - (head - tail));
        for (std::size_t i = 0; i < n; i++) buf_[(head + i) & mask_] = data[i];
        head_.store(head + n, std::memory_order_release);
        return n;
    }

    // Reader side. Reads up to n samples; returns how many.
    std::size_t read(float* out, std::size_t n) {
        std::size_t tail = tail_.load(std::memory_order_relaxed);
        std::size_t head = head_.load(std::memory_order_acquire);
        n = std::min(n, head - tail);
        for (std::size_t i = 0; i < n; i++) out[i] = buf_[(tail + i) & mask_];
        tail_.store(tail + n, std::memory_order_release);
        return n;
    }

    // Reader side: throws away everything that is there now.
    void drain() { tail_.store(head_.load(std::memory_order_acquire), std::memory_order_release); }

private:
    std::unique_ptr<float[]> buf_;
    std::size_t mask_ = 0;
    // The indexes only grow. head - tail is the number of samples in the
    // ring; unsigned arithmetic keeps that right even when they wrap.
    std::atomic<std::size_t> head_{0};
    std::atomic<std::size_t> tail_{0};
};

}   // namespace audio
