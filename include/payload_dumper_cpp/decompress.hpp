#pragma once

#include <cstdint>
#include <vector>

#include "payload_dumper_cpp/types.hpp"

namespace pdc {

std::vector<uint8_t> decompress_payload(OperationType type, const std::vector<uint8_t>& data);
std::vector<uint8_t> apply_bsdiff(OperationType type, const std::vector<uint8_t>& old_data, const std::vector<uint8_t>& patch);

} // namespace pdc
