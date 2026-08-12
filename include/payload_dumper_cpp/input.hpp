#pragma once

#include <map>
#include <memory>
#include <string>

#include "payload_dumper_cpp/random_access.hpp"

namespace pdc {

enum class InputKind {
    LocalPath,
    HttpUrl,
};

struct InputSpec {
    InputKind kind = InputKind::LocalPath;
    std::string original;
    std::string normalized;
};

InputSpec classify_input(const std::string& value);

std::unique_ptr<RandomAccessReader> open_input_reader(
    const std::string& value,
    const std::map<std::string, std::string>& headers);

} // namespace pdc
