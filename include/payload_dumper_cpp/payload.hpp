#pragma once

#include <cstdint>

#include "payload_dumper_cpp/random_access.hpp"
#include "payload_dumper_cpp/types.hpp"

namespace pdc {

Payload parse_payload(RandomAccessReader& reader, uint64_t base_offset);
uint64_t detect_payload_base_offset(RandomAccessReader& reader);

} // namespace pdc
