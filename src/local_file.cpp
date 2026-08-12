#include "payload_dumper_cpp/random_access.hpp"

#include <algorithm>
#include <climits>
#include <filesystem>
#include <mutex>
#include <stdexcept>
#include <string>

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <fstream>
#endif

namespace pdc {
namespace {

#ifdef _WIN32

std::wstring to_wide(const std::string& s) {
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

class LocalFileReader final : public RandomAccessReader {
public:
    explicit LocalFileReader(const std::string& path)
        : path_(path) {
        const std::wstring wpath = to_wide(path);
        handle_ = CreateFileW(wpath.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                              OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            throw std::runtime_error("failed to open input file: " + path);
        }
        LARGE_INTEGER size;
        if (!GetFileSizeEx(handle_, &size)) {
            CloseHandle(handle_);
            throw std::runtime_error("failed to get file size: " + path);
        }
        size_ = static_cast<uint64_t>(size.QuadPart);
    }

    ~LocalFileReader() override {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    uint64_t size() const override {
        return size_;
    }

    std::vector<uint8_t> read(uint64_t offset, size_t length) override {
        if (offset > size_) {
            throw std::out_of_range("read offset is beyond end of file: " + path_);
        }
        const uint64_t available = size_ - offset;
        const size_t real_length = static_cast<size_t>(std::min<uint64_t>(available, length));
        std::vector<uint8_t> out(real_length);
        if (real_length == 0) {
            return out;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset > static_cast<uint64_t>(LLONG_MAX)) {
            throw std::out_of_range("read offset is too large: " + path_);
        }
        LARGE_INTEGER li_offset;
        li_offset.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(handle_, li_offset, nullptr, FILE_BEGIN)) {
            throw std::runtime_error("failed to seek in input file: " + path_);
        }
        size_t done = 0;
        while (done < real_length) {
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(real_length - done, MAXDWORD));
            DWORD bytes_read = 0;
            if (!ReadFile(handle_, out.data() + done, chunk, &bytes_read, nullptr)) {
                throw std::runtime_error("failed to read input file: " + path_);
            }
            done += bytes_read;
            if (bytes_read != chunk) {
                break;
            }
        }
        out.resize(done);
        return out;
    }

    void close() override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    std::string path_;
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    uint64_t size_ = 0;
    std::mutex mutex_;
};

class LocalFileWriter final : public RandomAccessWriter {
public:
    explicit LocalFileWriter(const std::string& path) : path_(path) {
        const std::filesystem::path parent = std::filesystem::path(path).parent_path();
        if (!parent.empty()) {
            std::filesystem::create_directories(parent);
        }
        const std::wstring wpath = to_wide(path);
        handle_ = CreateFileW(wpath.c_str(), GENERIC_WRITE, 0, nullptr,
                              CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle_ == INVALID_HANDLE_VALUE) {
            throw std::runtime_error("failed to open output file: " + path);
        }
    }

    ~LocalFileWriter() override {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    void write(uint64_t offset, const std::vector<uint8_t>& bytes) override {
        write(offset, bytes.data(), bytes.size());
    }

    void write(uint64_t offset, const uint8_t* data, size_t size) override {
        if (size == 0) {
            return;
        }
        std::lock_guard<std::mutex> lock(mutex_);
        if (offset > static_cast<uint64_t>(LLONG_MAX)) {
            throw std::out_of_range("write offset is too large: " + path_);
        }
        LARGE_INTEGER li_offset;
        li_offset.QuadPart = static_cast<LONGLONG>(offset);
        if (!SetFilePointerEx(handle_, li_offset, nullptr, FILE_BEGIN)) {
            throw std::runtime_error("failed to seek in output file: " + path_);
        }
        size_t done = 0;
        while (done < size) {
            const DWORD chunk = static_cast<DWORD>(std::min<size_t>(size - done, MAXDWORD));
            DWORD bytes_written = 0;
            if (!WriteFile(handle_, data + done, chunk, &bytes_written, nullptr)) {
                throw std::runtime_error("failed to write output file: " + path_);
            }
            done += bytes_written;
            if (bytes_written != chunk) {
                throw std::runtime_error("incomplete write to output file: " + path_);
            }
        }
    }

    void set_size(uint64_t size) override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (size > static_cast<uint64_t>(LLONG_MAX)) {
            throw std::out_of_range("output file size is too large: " + path_);
        }
        LARGE_INTEGER li_size;
        li_size.QuadPart = static_cast<LONGLONG>(size);
        if (!SetFilePointerEx(handle_, li_size, nullptr, FILE_BEGIN)) {
            throw std::runtime_error("failed to seek for resize: " + path_);
        }
        if (!SetEndOfFile(handle_)) {
            throw std::runtime_error("failed to set output file size: " + path_);
        }
    }

    void close() override {
        std::lock_guard<std::mutex> lock(mutex_);
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
            handle_ = INVALID_HANDLE_VALUE;
        }
    }

private:
    std::string path_;
    HANDLE handle_ = INVALID_HANDLE_VALUE;
    std::mutex mutex_;
};

#else

class LocalFileReader final : public RandomAccessReader {
public:
    explicit LocalFileReader(const std::string& path)
        : path_(path), file_(path, std::ios::binary) {
        if (!file_) {
            throw std::runtime_error("failed to open input file: " + path);
        }
        file_.seekg(0, std::ios::end);
        size_ = static_cast<uint64_t>(file_.tellg());
    }

    uint64_t size() const override {
        return size_;
    }

    std::vector<uint8_t> read(uint64_t offset, size_t length) override {
        if (offset > size_) {
            throw std::out_of_range("read offset is beyond end of file: " + path_);
        }
        const uint64_t available = size_ - offset;
        const size_t real_length = static_cast<size_t>(std::min<uint64_t>(available, length));
        std::vector<uint8_t> out(real_length);
        std::lock_guard<std::mutex> lock(mutex_);
        file_.clear();
        file_.seekg(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!file_) {
            throw std::runtime_error("failed to seek in input file: " + path_);
        }
        file_.read(reinterpret_cast<char*>(out.data()), static_cast<std::streamsize>(out.size()));
        out.resize(static_cast<size_t>(file_.gcount()));
        return out;
    }

    void close() override {
        std::lock_guard<std::mutex> lock(mutex_);
        file_.close();
    }

private:
    std::string path_;
    std::ifstream file_;
    uint64_t size_ = 0;
    std::mutex mutex_;
};

class LocalFileWriter final : public RandomAccessWriter {
public:
    explicit LocalFileWriter(const std::string& path) : path_(path) {
        const std::filesystem::path parent = std::filesystem::path(path).parent_path();
        if (!parent.empty()) {
            std::filesystem::create_directories(parent);
        }
        file_.open(path, std::ios::binary | std::ios::in | std::ios::out | std::ios::trunc);
        if (!file_) {
            throw std::runtime_error("failed to open output file: " + path);
        }
    }

    void write(uint64_t offset, const std::vector<uint8_t>& bytes) override {
        write(offset, bytes.data(), bytes.size());
    }

    void write(uint64_t offset, const uint8_t* data, size_t size) override {
        std::lock_guard<std::mutex> lock(mutex_);
        file_.clear();
        file_.seekp(static_cast<std::streamoff>(offset), std::ios::beg);
        if (!file_) {
            throw std::runtime_error("failed to seek in output file: " + path_);
        }
        file_.write(reinterpret_cast<const char*>(data), static_cast<std::streamsize>(size));
        if (!file_) {
            throw std::runtime_error("failed to write output file: " + path_);
        }
    }

    void set_size(uint64_t size) override {
        std::lock_guard<std::mutex> lock(mutex_);
        file_.flush();
        std::filesystem::resize_file(path_, size);
    }

    void close() override {
        std::lock_guard<std::mutex> lock(mutex_);
        file_.close();
    }

private:
    std::string path_;
    std::fstream file_;
    std::mutex mutex_;
};

#endif

} // namespace

std::unique_ptr<RandomAccessReader> open_local_reader(const std::string& path) {
    return std::make_unique<LocalFileReader>(path);
}

std::unique_ptr<RandomAccessWriter> open_local_writer(const std::string& path) {
    return std::make_unique<LocalFileWriter>(path);
}

} // namespace pdc
