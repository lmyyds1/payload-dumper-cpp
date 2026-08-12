#pragma once

#include <map>
#include <memory>
#include <string>

#include "payload_dumper_cpp/random_access.hpp"

namespace pdc {

std::unique_ptr<RandomAccessReader> open_http_range_reader(
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    int max_retries = 10);

} // namespace pdc
