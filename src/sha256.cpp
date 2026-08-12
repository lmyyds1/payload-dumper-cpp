#include "payload_dumper_cpp/sha256.hpp"

#include <array>
#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>

namespace pdc {
namespace {

constexpr std::array<uint32_t, 64> K = {
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
};

uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

uint32_t load_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

void store_be32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v >> 24);
    p[1] = static_cast<uint8_t>(v >> 16);
    p[2] = static_cast<uint8_t>(v >> 8);
    p[3] = static_cast<uint8_t>(v);
}

void transform(std::array<uint32_t, 8>& state, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = load_be32(block + i * 4);
    }
    for (int i = 16; i < 64; ++i) {
        const uint32_t s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3);
        const uint32_t s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
    for (int i = 0; i < 64; ++i) {
        const uint32_t s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        const uint32_t ch = (e & f) ^ (~e & g);
        const uint32_t temp1 = h + s1 + ch + K[i] + w[i];
        const uint32_t s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        const uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        const uint32_t temp2 = s0 + maj;
        h = g;
        g = f;
        f = e;
        e = d + temp1;
        d = c;
        c = b;
        b = a;
        a = temp1 + temp2;
    }
    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

} // namespace

namespace {

class Sha256Context {
public:
    Sha256Context()
        : state_{
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    } {
    }

    void update(const uint8_t* data, size_t size) {
        if (size > std::numeric_limits<uint64_t>::max() - total_size_) {
            throw std::runtime_error("SHA-256 input is too large");
        }
        total_size_ += size;
        size_t pos = 0;
        if (buffer_size_ != 0) {
            const size_t n = std::min<size_t>(64 - buffer_size_, size);
            std::memcpy(buffer_.data() + buffer_size_, data, n);
            buffer_size_ += n;
            pos += n;
            if (buffer_size_ == 64) {
                transform(state_, buffer_.data());
                buffer_size_ = 0;
            }
        }
        while (size - pos >= 64) {
            transform(state_, data + pos);
            pos += 64;
        }
        if (pos < size) {
            buffer_size_ = size - pos;
            std::memcpy(buffer_.data(), data + pos, buffer_size_);
        }
    }

    std::array<uint8_t, 32> finalize() const {
        if (total_size_ > std::numeric_limits<uint64_t>::max() / 8) {
            throw std::runtime_error("SHA-256 input is too large");
        }
        auto state = state_;
        uint8_t block[128] = {};
        if (buffer_size_ != 0) {
            std::memcpy(block, buffer_.data(), buffer_size_);
        }
        block[buffer_size_] = 0x80;
        const uint64_t bit_len = total_size_ * 8;
        const size_t total = buffer_size_ + 1 + 8 <= 64 ? 64 : 128;
        for (int i = 0; i < 8; ++i) {
            block[total - 1 - i] = static_cast<uint8_t>(bit_len >> (i * 8));
        }
        transform(state, block);
        if (total == 128) {
            transform(state, block + 64);
        }

        std::array<uint8_t, 32> digest = {};
        for (int i = 0; i < 8; ++i) {
            store_be32(digest.data() + i * 4, state[i]);
        }
        return digest;
    }

private:
    std::array<uint32_t, 8> state_;
    std::array<uint8_t, 64> buffer_{};
    size_t buffer_size_ = 0;
    uint64_t total_size_ = 0;
};

} // namespace

std::array<uint8_t, 32> sha256(const std::vector<uint8_t>& data) {
    Sha256Context context;
    if (!data.empty()) {
        context.update(data.data(), data.size());
    }
    return context.finalize();
}

std::array<uint8_t, 32> sha256_reader(RandomAccessReader& reader, uint64_t size, size_t chunk_size) {
    if (chunk_size == 0) {
        throw std::invalid_argument("SHA-256 reader chunk size must be non-zero");
    }
    Sha256Context context;
    uint64_t offset = 0;
    while (offset < size) {
        const size_t length = static_cast<size_t>(std::min<uint64_t>(size - offset, chunk_size));
        const std::vector<uint8_t> chunk = reader.read(offset, length);
        if (chunk.size() != length) {
            throw std::runtime_error("truncated data while computing SHA-256");
        }
        context.update(chunk.data(), chunk.size());
        offset += length;
    }
    return context.finalize();
}

} // namespace pdc
