#include "payload_dumper_cpp/http_range_reader.hpp"

#include <algorithm>
#include <cctype>
#include <sstream>
#include <stdexcept>
#include <map>
#include <limits>
#include <string>
#include <vector>

#ifdef PDC_WITH_HTTP
#include <curl/curl.h>
#endif

#if !defined(PDC_WITH_HTTP) && defined(_WIN32)
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#endif

namespace pdc {

namespace {

bool content_range_matches(const std::string& value, uint64_t start, uint64_t end, uint64_t total) {
    const std::string prefix = "bytes ";
    if (value.rfind(prefix, 0) != 0) {
        return false;
    }
    const size_t dash = value.find('-', prefix.size());
    const size_t slash = value.find('/', dash == std::string::npos ? prefix.size() : dash + 1);
    if (dash == std::string::npos || slash == std::string::npos || dash == prefix.size() || slash <= dash + 1) {
        return false;
    }
    try {
        return std::stoull(value.substr(prefix.size(), dash - prefix.size())) == start &&
               std::stoull(value.substr(dash + 1, slash - dash - 1)) == end &&
               std::stoull(value.substr(slash + 1)) == total;
    } catch (const std::exception&) {
        return false;
    }
}

} // namespace

#ifdef PDC_WITH_HTTP
namespace {

struct CurlGlobal {
    CurlGlobal() {
        if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) {
            throw std::runtime_error("failed to initialize curl globally");
        }
    }
    ~CurlGlobal() {
        curl_global_cleanup();
    }
};

CurlGlobal& curl_global() {
    static CurlGlobal global;
    return global;
}

struct BodySink {
    std::vector<uint8_t>* out = nullptr;
    size_t limit = std::numeric_limits<size_t>::max();
};

size_t write_bytes(char* ptr, size_t size, size_t nmemb, void* userdata) {
    auto* sink = static_cast<BodySink*>(userdata);
    if (size != 0 && nmemb > std::numeric_limits<size_t>::max() / size) {
        return 0;
    }
    const size_t bytes = size * nmemb;
    if (bytes > sink->limit || sink->out->size() > sink->limit - bytes) {
        return 0;
    }
    sink->out->insert(sink->out->end(), reinterpret_cast<uint8_t*>(ptr), reinterpret_cast<uint8_t*>(ptr) + bytes);
    return bytes;
}

size_t write_header(char* buffer, size_t size, size_t nitems, void* userdata) {
    auto* headers = static_cast<std::vector<std::string>*>(userdata);
    headers->emplace_back(buffer, size * nitems);
    return size * nitems;
}

std::string trim(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.erase(s.begin());
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.pop_back();
    }
    return s;
}

std::string lower(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string header_value(const std::vector<std::string>& headers, const std::string& wanted) {
    const std::string key = lower(wanted);
    for (auto it = headers.rbegin(); it != headers.rend(); ++it) {
        const size_t colon = it->find(':');
        if (colon == std::string::npos) {
            continue;
        }
        if (lower(trim(it->substr(0, colon))) == key) {
            return trim(it->substr(colon + 1));
        }
    }
    return {};
}

curl_slist* build_headers(const std::map<std::string, std::string>& headers, curl_slist* list = nullptr) {
    bool has_user_agent = false;
    for (const auto& [key, value] : headers) {
        if (lower(key) == "user-agent") {
            has_user_agent = true;
        }
        const std::string line = key + ": " + value;
        list = curl_slist_append(list, line.c_str());
    }
    if (!has_user_agent) {
        list = curl_slist_append(list, "User-Agent: paydump");
    }
    return list;
}

class HttpRangeReader final : public RandomAccessReader {
public:
    HttpRangeReader(std::string url, std::map<std::string, std::string> headers, int max_retries)
        : url_(std::move(url)), headers_(std::move(headers)), max_retries_(max_retries) {
        (void)curl_global();
        validate_url();
        probe();
    }

    uint64_t size() const override {
        return size_;
    }

    std::vector<uint8_t> read(uint64_t offset, size_t length) override {
        if (length == 0) {
            return {};
        }
        if (offset >= size_) {
            return {};
        }
        const uint64_t requested = std::min<uint64_t>(size_ - offset, length);
        const uint64_t end = offset + requested - 1;
        const std::string range = std::to_string(offset) + "-" + std::to_string(end);
        if (requested > std::numeric_limits<size_t>::max()) {
            throw std::runtime_error("HTTP range is too large");
        }
        const size_t expected = static_cast<size_t>(requested);
        std::vector<uint8_t> body;
        long status = 0;
        for (int attempt = 0; attempt < max_retries_; ++attempt) {
            body.clear();
            std::vector<std::string> response_headers;
            CURLcode code = perform(false, range, body, response_headers, status, expected);
            const std::string content_range = header_value(response_headers, "Content-Range");
            if (code == CURLE_OK && status == 206 && body.size() == expected &&
                content_range_matches(content_range, offset, end, size_)) {
                return body;
            }
            if (code != CURLE_OPERATION_TIMEDOUT && code != CURLE_COULDNT_CONNECT && code != CURLE_RECV_ERROR) {
                break;
            }
        }
        throw std::runtime_error("remote did not return partial content for range " + range + ": HTTP " + std::to_string(status));
    }

private:
    void validate_url() {
        CURLU* handle = curl_url();
        if (!handle) {
            throw std::runtime_error("failed to allocate curl URL parser");
        }
        CURLUcode rc = curl_url_set(handle, CURLUPART_URL, url_.c_str(), 0);
        if (rc != CURLUE_OK) {
            curl_url_cleanup(handle);
            throw std::invalid_argument("invalid URL for curl: " + url_);
        }

        char* scheme = nullptr;
        char* host = nullptr;
        curl_url_get(handle, CURLUPART_SCHEME, &scheme, 0);
        curl_url_get(handle, CURLUPART_HOST, &host, 0);
        const std::string scheme_str = scheme ? lower(scheme) : "";
        const bool ok = (scheme_str == "http" || scheme_str == "https") && host && *host;
        if (scheme) {
            curl_free(scheme);
        }
        if (host) {
            curl_free(host);
        }
        curl_url_cleanup(handle);
        if (!ok) {
            throw std::invalid_argument("URL must be http(s) and include a host: " + url_);
        }
    }

    CURLcode perform(bool head, const std::string& range, std::vector<uint8_t>& body,
                     std::vector<std::string>& response_headers, long& status,
                     size_t max_body_size = std::numeric_limits<size_t>::max()) {
        CURL* curl = curl_easy_init();
        if (!curl) {
            throw std::runtime_error("failed to initialize curl");
        }

        curl_slist* header_list = nullptr;
        header_list = build_headers(headers_, header_list);
        curl_easy_setopt(curl, CURLOPT_URL, url_.c_str());
        curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
        curl_easy_setopt(curl, CURLOPT_FAILONERROR, 0L);
        curl_easy_setopt(curl, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl, CURLOPT_CONNECTTIMEOUT_MS, 30000L);
        curl_easy_setopt(curl, CURLOPT_TIMEOUT_MS, 300000L);
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_bytes);
        BodySink sink{&body, max_body_size};
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &sink);
        curl_easy_setopt(curl, CURLOPT_HEADERFUNCTION, write_header);
        curl_easy_setopt(curl, CURLOPT_HEADERDATA, &response_headers);
        curl_easy_setopt(curl, CURLOPT_HTTPHEADER, header_list);
        if (head) {
            curl_easy_setopt(curl, CURLOPT_NOBODY, 1L);
        }
        if (!range.empty()) {
            curl_easy_setopt(curl, CURLOPT_RANGE, range.c_str());
        }

        CURLcode code = curl_easy_perform(curl);
        curl_easy_getinfo(curl, CURLINFO_RESPONSE_CODE, &status);
        curl_slist_free_all(header_list);
        curl_easy_cleanup(curl);
        return code;
    }

    void probe() {
        std::vector<uint8_t> body;
        std::vector<std::string> headers;
        long status = 0;
        CURLcode code = perform(true, "", body, headers, status, 0);
        if (code == CURLE_OK && status >= 200 && status < 400) {
            const std::string accept_ranges = lower(header_value(headers, "Accept-Ranges"));
            const std::string length = header_value(headers, "Content-Length");
            if (accept_ranges == "bytes" && !length.empty()) {
                size_ = std::stoull(length);
                return;
            }
        }

        body.clear();
        headers.clear();
        code = perform(false, "0-0", body, headers, status, 1);
        if (code != CURLE_OK || status != 206) {
            throw std::runtime_error("remote does not support byte ranges: " + url_ + " HTTP " + std::to_string(status));
        }
        const std::string content_range = header_value(headers, "Content-Range");
        const size_t slash = content_range.find('/');
        if (slash == std::string::npos || slash + 1 >= content_range.size()) {
            throw std::runtime_error("remote range response has no total length: " + url_);
        }
        const std::string total = content_range.substr(slash + 1);
        if (total == "*") {
            throw std::runtime_error("remote range response has unknown total length: " + url_);
        }
        size_ = std::stoull(total);
    }

    std::string url_;
    std::map<std::string, std::string> headers_;
    int max_retries_ = 10;
    uint64_t size_ = 0;
};

} // namespace
#endif

#if !defined(PDC_WITH_HTTP) && defined(_WIN32)
namespace {

std::wstring widen(const std::string& s) {
    if (s.empty()) {
        return {};
    }

    const auto convert = [](UINT code_page, const std::string& input) -> std::wstring {
        const int needed = MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, input.data(),
                                               static_cast<int>(input.size()), nullptr, 0);
        if (needed <= 0) {
            return {};
        }
        std::wstring out(static_cast<size_t>(needed), L'\0');
        if (MultiByteToWideChar(code_page, MB_ERR_INVALID_CHARS, input.data(),
                                static_cast<int>(input.size()), out.data(), needed) <= 0) {
            return {};
        }
        return out;
    };

    std::wstring out = convert(CP_ACP, s);
    if (out.empty()) {
        out = convert(CP_UTF8, s);
    }
    if (out.empty()) {
        throw std::runtime_error("failed to convert string to wide characters");
    }
    return out;
}

std::string narrow(const std::wstring& s) {
    if (s.empty()) {
        return {};
    }
    int needed = WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), nullptr, 0, nullptr, nullptr);
    if (needed <= 0) {
        return {};
    }
    std::string out(static_cast<size_t>(needed), '\0');
    WideCharToMultiByte(CP_UTF8, 0, s.data(), static_cast<int>(s.size()), out.data(), needed, nullptr, nullptr);
    return out;
}

std::string lower_ascii(std::string s) {
    std::transform(s.begin(), s.end(), s.begin(), [](unsigned char c) {
        return static_cast<char>(std::tolower(c));
    });
    return s;
}

std::string trim_ascii(std::string s) {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.erase(s.begin());
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.pop_back();
    }
    return s;
}

struct WinHttpHandle {
    HINTERNET handle = nullptr;
    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET h) : handle(h) {}
    ~WinHttpHandle() {
        if (handle) {
            WinHttpCloseHandle(handle);
        }
    }
    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;
    WinHttpHandle(WinHttpHandle&& other) noexcept : handle(other.handle) {
        other.handle = nullptr;
    }
    WinHttpHandle& operator=(WinHttpHandle&& other) noexcept {
        if (this != &other) {
            if (handle) {
                WinHttpCloseHandle(handle);
            }
            handle = other.handle;
            other.handle = nullptr;
        }
        return *this;
    }
    operator HINTERNET() const { return handle; }
};

struct ParsedUrl {
    std::wstring host;
    std::wstring path;
    INTERNET_PORT port = 0;
    bool secure = false;
};

ParsedUrl parse_url(const std::string& url) {
    std::wstring wide_url = widen(url);
    URL_COMPONENTS parts{};
    parts.dwStructSize = sizeof(parts);
    parts.dwSchemeLength = static_cast<DWORD>(-1);
    parts.dwHostNameLength = static_cast<DWORD>(-1);
    parts.dwUrlPathLength = static_cast<DWORD>(-1);
    parts.dwExtraInfoLength = static_cast<DWORD>(-1);
    if (!WinHttpCrackUrl(wide_url.c_str(), static_cast<DWORD>(wide_url.size()), 0, &parts)) {
        throw std::invalid_argument("invalid URL: " + url);
    }
    ParsedUrl parsed;
    parsed.host.assign(parts.lpszHostName, parts.dwHostNameLength);
    size_t path_begin = 0;
    const std::wstring scheme_host = std::wstring(parts.lpszScheme, parts.dwSchemeLength) + L"://";
    const size_t after_scheme = scheme_host.size();
    const size_t slash = wide_url.find(L'/', after_scheme);
    const size_t question = wide_url.find(L'?', after_scheme);
    if (slash == std::wstring::npos && question == std::wstring::npos) {
        parsed.path = L"/";
    } else {
        const size_t slash_pos = slash == std::wstring::npos ? wide_url.size() : slash;
        const size_t question_pos = question == std::wstring::npos ? wide_url.size() : question;
        path_begin = slash_pos < question_pos ? slash_pos : question_pos;
        parsed.path = wide_url.substr(path_begin);
        if (!parsed.path.empty() && parsed.path.front() == L'?') {
            parsed.path.insert(parsed.path.begin(), L'/');
        }
    }
    parsed.port = parts.nPort;
    parsed.secure = parts.nScheme == INTERNET_SCHEME_HTTPS;
    if (!(parts.nScheme == INTERNET_SCHEME_HTTP || parts.nScheme == INTERNET_SCHEME_HTTPS) || parsed.host.empty()) {
        throw std::invalid_argument("URL must be http(s) and include a host: " + url);
    }
    return parsed;
}

std::map<std::string, std::string> browser_like_headers(std::map<std::string, std::string> headers) {
    auto has_header = [&](const std::string& wanted) {
        const std::string key = lower_ascii(wanted);
        for (const auto& [name, ignored] : headers) {
            (void)ignored;
            if (lower_ascii(name) == key) {
                return true;
            }
        }
        return false;
    };
    if (!has_header("User-Agent")) {
        headers["User-Agent"] = "paydump";
    }
    if (!has_header("Accept")) {
        headers["Accept"] = "*/*";
    }
    if (!has_header("Accept-Encoding")) {
        headers["Accept-Encoding"] = "identity";
    }
    if (!has_header("Connection")) {
        headers["Connection"] = "close";
    }
    return headers;
}

std::wstring build_header_block(const std::map<std::string, std::string>& headers, const std::string& range) {
    std::wostringstream out;
    for (const auto& [key, value] : browser_like_headers(headers)) {
        out << widen(key) << L": " << widen(value) << L"\r\n";
    }
    if (!range.empty()) {
        out << L"Range: bytes=" << widen(range) << L"\r\n";
    }
    return out.str();
}

std::string query_header(HINTERNET request, DWORD header) {
    DWORD size = 0;
    WinHttpQueryHeaders(request, header, WINHTTP_HEADER_NAME_BY_INDEX, nullptr, &size, WINHTTP_NO_HEADER_INDEX);
    if (GetLastError() != ERROR_INSUFFICIENT_BUFFER || size == 0) {
        return {};
    }
    std::wstring value(size / sizeof(wchar_t), L'\0');
    if (!WinHttpQueryHeaders(request, header, WINHTTP_HEADER_NAME_BY_INDEX, value.data(), &size, WINHTTP_NO_HEADER_INDEX)) {
        return {};
    }
    if (!value.empty() && value.back() == L'\0') {
        value.pop_back();
    }
    return trim_ascii(narrow(value));
}

class WinHttpRangeReader final : public RandomAccessReader {
public:
    WinHttpRangeReader(std::string url, std::map<std::string, std::string> headers, int max_retries)
        : url_(std::move(url)), parsed_(parse_url(url_)), headers_(std::move(headers)), max_retries_(max_retries) {
        session_ = WinHttpHandle(WinHttpOpen(L"paydump", WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
                                            WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0));
        if (!session_) {
            throw std::runtime_error("WinHttpOpen failed");
        }
        if (!WinHttpSetTimeouts(session_, 30000, 30000, 30000, 300000)) {
            throw std::runtime_error("WinHttpSetTimeouts failed");
        }
        DWORD redirects = WINHTTP_OPTION_REDIRECT_POLICY_ALWAYS;
        WinHttpSetOption(session_, WINHTTP_OPTION_REDIRECT_POLICY, &redirects, sizeof(redirects));
        probe();
    }

    uint64_t size() const override {
        return size_;
    }

    std::vector<uint8_t> read(uint64_t offset, size_t length) override {
        if (length == 0 || offset >= size_) {
            return {};
        }
        const uint64_t requested = std::min<uint64_t>(size_ - offset, length);
        const uint64_t end = offset + requested - 1;
        const std::string range = std::to_string(offset) + "-" + std::to_string(end);
        if (requested > std::numeric_limits<size_t>::max()) {
            throw std::runtime_error("HTTP range is too large");
        }
        const size_t expected = static_cast<size_t>(requested);
        long status = 0;
        for (int attempt = 0; attempt < max_retries_; ++attempt) {
            std::string content_range;
            std::vector<uint8_t> body = perform(L"GET", range, status, nullptr, nullptr, &content_range, expected);
            if (status == 206 && body.size() == expected &&
                content_range_matches(content_range, offset, end, size_)) {
                return body;
            }
        }
        throw std::runtime_error("remote did not return partial content for range " + range + ": HTTP " + std::to_string(status));
    }

private:
    std::vector<uint8_t> perform(const wchar_t* method, const std::string& range, long& status,
                                 std::string* accept_ranges = nullptr, std::string* content_length = nullptr,
                                 std::string* content_range = nullptr,
                                 size_t max_body_size = std::numeric_limits<size_t>::max()) {
        WinHttpHandle connect(WinHttpConnect(session_, parsed_.host.c_str(), parsed_.port, 0));
        if (!connect) {
            throw std::runtime_error("WinHttpConnect failed for " + narrow(parsed_.host));
        }
        DWORD flags = (parsed_.secure ? WINHTTP_FLAG_SECURE : 0) | WINHTTP_FLAG_ESCAPE_DISABLE | WINHTTP_FLAG_ESCAPE_DISABLE_QUERY;
        WinHttpHandle request(WinHttpOpenRequest(connect, method, parsed_.path.c_str(), nullptr,
                                                 WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, flags));
        if (!request) {
            throw std::runtime_error("WinHttpOpenRequest failed");
        }
        std::wstring header_block = build_header_block(headers_, range);
        if (!WinHttpSendRequest(request, header_block.empty() ? WINHTTP_NO_ADDITIONAL_HEADERS : header_block.c_str(),
                                header_block.empty() ? 0 : static_cast<DWORD>(header_block.size()),
                                WINHTTP_NO_REQUEST_DATA, 0, 0, 0)) {
            throw std::runtime_error("WinHttpSendRequest failed");
        }
        if (!WinHttpReceiveResponse(request, nullptr)) {
            throw std::runtime_error("WinHttpReceiveResponse failed");
        }

        DWORD status_code = 0;
        DWORD status_size = sizeof(status_code);
        if (!WinHttpQueryHeaders(request, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                 WINHTTP_HEADER_NAME_BY_INDEX, &status_code, &status_size, WINHTTP_NO_HEADER_INDEX)) {
            throw std::runtime_error("failed to query HTTP status");
        }
        status = static_cast<long>(status_code);
        if (accept_ranges) {
            *accept_ranges = lower_ascii(query_header(request, WINHTTP_QUERY_ACCEPT_RANGES));
        }
        if (content_length) {
            *content_length = query_header(request, WINHTTP_QUERY_CONTENT_LENGTH);
        }
        if (content_range) {
            *content_range = query_header(request, WINHTTP_QUERY_CONTENT_RANGE);
        }

        std::vector<uint8_t> body;
        while (true) {
            DWORD available = 0;
            if (!WinHttpQueryDataAvailable(request, &available)) {
                throw std::runtime_error("WinHttpQueryDataAvailable failed");
            }
            if (available == 0) {
                break;
            }
            if (available > max_body_size || body.size() > max_body_size - available) {
                throw std::runtime_error("HTTP response body exceeds the allowed range size");
            }
            size_t old_size = body.size();
            body.resize(old_size + available);
            DWORD read = 0;
            if (!WinHttpReadData(request, body.data() + old_size, available, &read)) {
                throw std::runtime_error("WinHttpReadData failed");
            }
            body.resize(old_size + read);
        }
        return body;
    }

    void probe() {
        long status = 0;
        std::string content_range;
        std::vector<uint8_t> body = perform(L"GET", "0-0", status, nullptr, nullptr, &content_range, 1);
        if (status == 206) {
            const size_t slash = content_range.find('/');
            if (slash == std::string::npos || slash + 1 >= content_range.size() || content_range.substr(slash + 1) == "*") {
                throw std::runtime_error("remote range response has no total length: " + url_);
            }
            size_ = std::stoull(content_range.substr(slash + 1));
            return;
        }

        std::string accept_ranges;
        std::string content_length;
        perform(L"HEAD", "", status, &accept_ranges, &content_length, nullptr, 0);
        if (status >= 200 && status < 400 && accept_ranges == "bytes" && !content_length.empty()) {
            size_ = std::stoull(content_length);
            return;
        }

        std::string preview;
        if (!body.empty()) {
            const size_t n = std::min<size_t>(body.size(), 160);
            preview.assign(reinterpret_cast<const char*>(body.data()), n);
        }
        throw std::runtime_error("remote rejected byte range probe: " + url_ + " HTTP " + std::to_string(status) +
                                 (preview.empty() ? "" : " response: " + preview));
    }

    std::string url_;
    ParsedUrl parsed_;
    std::map<std::string, std::string> headers_;
    int max_retries_ = 10;
    uint64_t size_ = 0;
    WinHttpHandle session_;
};

} // namespace
#endif

std::unique_ptr<RandomAccessReader> open_http_range_reader(
    const std::string& url,
    const std::map<std::string, std::string>& headers,
    int max_retries) {
#ifdef PDC_WITH_HTTP
    return std::make_unique<HttpRangeReader>(url, headers, max_retries);
#elif defined(_WIN32)
    return std::make_unique<WinHttpRangeReader>(url, headers, max_retries);
#else
    (void)url;
    (void)headers;
    (void)max_retries;
    throw std::runtime_error("HTTP support was not compiled in; rebuild with PDC_WITH_HTTP=ON and libcurl");
#endif
}

} // namespace pdc






