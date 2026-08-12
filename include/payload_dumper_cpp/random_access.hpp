#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace pdc {

class RandomAccessReader {
public:
    virtual ~RandomAccessReader() = default;
    virtual uint64_t size() const = 0;
    virtual std::vector<uint8_t> read(uint64_t offset, size_t length) = 0;
    virtual void close() {}
};

class RandomAccessWriter {
public:
    virtual ~RandomAccessWriter() = default;
    virtual void write(uint64_t offset, const std::vector<uint8_t>& bytes) = 0;
    virtual void write(uint64_t offset, const uint8_t* data, size_t size) = 0;
    virtual void set_size(uint64_t size) = 0;
    virtual void close() {}
};

std::unique_ptr<RandomAccessReader> open_local_reader(const std::string& path);
std::unique_ptr<RandomAccessWriter> open_local_writer(const std::string& path);

} // namespace pdc
