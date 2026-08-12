#pragma once

#include <array>
#include <cstdint>
#include <vector>

#include "payload_dumper_cpp/random_access.hpp"

namespace pdc {

std::array<uint8_t, 32> sha256(const std::vector<uint8_t>& data);
std::array<uint8_t, 32> sha256_reader(RandomAccessReader& reader, uint64_t size,
                                      size_t chunk_size = 4 * 1024 * 1024);

} // namespace pdc
