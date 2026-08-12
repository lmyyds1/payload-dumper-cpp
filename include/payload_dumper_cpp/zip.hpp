#pragma once

#include <cstdint>
#include <string>

#include "payload_dumper_cpp/random_access.hpp"

namespace pdc {

struct ZipEntryRange {
    uint64_t offset = 0;
    uint64_t size = 0;
};

ZipEntryRange find_stored_zip_entry(RandomAccessReader& file, const std::string& name);

} // namespace pdc
