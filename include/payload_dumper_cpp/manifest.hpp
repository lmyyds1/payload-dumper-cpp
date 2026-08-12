#pragma once

#include <cstdint>
#include <vector>

#include "payload_dumper_cpp/types.hpp"

namespace pdc {

Manifest parse_manifest(const std::vector<uint8_t>& bytes);

} // namespace pdc
