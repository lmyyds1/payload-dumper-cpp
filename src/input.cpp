#include "payload_dumper_cpp/input.hpp"

#include <algorithm>
#include <cctype>
#include <stdexcept>

#include "payload_dumper_cpp/http_range_reader.hpp"

namespace pdc {
namespace {

bool is_windows_drive_path(const std::string& value) {
    return value.size() >= 3 &&
           std::isalpha(static_cast<unsigned char>(value[0])) &&
           value[1] == ':' &&
           (value[2] == '\\' || value[2] == '/');
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

size_t first_path_separator(const std::string& value) {
    const size_t slash = value.find('/');
    const size_t backslash = value.find('\\');
    if (slash == std::string::npos) {
        return backslash;
    }
    if (backslash == std::string::npos) {
        return slash;
    }
    return std::min(slash, backslash);
}

void validate_http_url(const std::string& value, const std::string& scheme) {
    const std::string prefix = scheme + "://";
    if (value.size() <= prefix.size() || lower(value.substr(0, prefix.size())) != prefix) {
        throw std::invalid_argument("malformed " + scheme + " URL: expected " + prefix + "<host>");
    }

    const size_t host_begin = prefix.size();
    size_t host_end = value.find_first_of("/?#", host_begin);
    if (host_end == std::string::npos) {
        host_end = value.size();
    }
    if (host_end == host_begin) {
        throw std::invalid_argument("malformed " + scheme + " URL: host is empty");
    }
}

} // namespace

InputSpec classify_input(const std::string& value) {
    if (value.empty()) {
        throw std::invalid_argument("input path or URL is empty");
    }
    if (is_windows_drive_path(value)) {
        return {InputKind::LocalPath, value, value};
    }

    const size_t colon = value.find(':');
    const size_t sep = first_path_separator(value);
    if (colon == std::string::npos || (sep != std::string::npos && colon > sep)) {
        return {InputKind::LocalPath, value, value};
    }

    const std::string scheme = lower(value.substr(0, colon));
    if (scheme == "http" || scheme == "https") {
        validate_http_url(value, scheme);
        return {InputKind::HttpUrl, value, value};
    }

    throw std::invalid_argument("unsupported URL scheme: " + scheme);
}

std::unique_ptr<RandomAccessReader> open_input_reader(
    const std::string& value,
    const std::map<std::string, std::string>& headers) {
    InputSpec spec = classify_input(value);
    if (spec.kind == InputKind::HttpUrl) {
        return open_http_range_reader(spec.normalized, headers);
    }
    return open_local_reader(spec.normalized);
}

} // namespace pdc
