#include "payload_dumper_cpp/zip.hpp"

#include <algorithm>
#include <cstring>
#include <limits>
#include <stdexcept>
#include <vector>

namespace pdc {
namespace {

constexpr uint32_t EOCD_MAGIC = 0x06054b50;
constexpr uint32_t ZIP64_LOCATOR_MAGIC = 0x07064b50;
constexpr uint32_t ZIP64_EOCD_MAGIC = 0x06064b50;
constexpr uint32_t CDFH_MAGIC = 0x02014b50;
constexpr uint32_t LFH_MAGIC = 0x04034b50;
constexpr size_t EOCD_SIZE = 22;
constexpr size_t ZIP64_LOCATOR_SIZE = 20;
constexpr size_t ZIP64_EOCD_MIN_SIZE = 56;
constexpr size_t CDFH_SIZE = 46;
constexpr size_t LFH_SIZE = 30;
constexpr uint16_t ZIP_STORED = 0;
constexpr size_t ZIP_MAX_COMMENT = 65535;

uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t le64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 7; i >= 0; --i) {
        v = (v << 8) | p[i];
    }
    return v;
}

uint64_t checked_add(uint64_t a, uint64_t b, const char* what) {
    if (b > std::numeric_limits<uint64_t>::max() - a) {
        throw std::runtime_error(std::string(what) + " overflows");
    }
    return a + b;
}

size_t checked_size(uint64_t value, const char* what) {
    if (value > std::numeric_limits<size_t>::max()) {
        throw std::runtime_error(std::string(what) + " is too large");
    }
    return static_cast<size_t>(value);
}

struct CentralDirectory {
    uint64_t count = 0;
    uint64_t size = 0;
    uint64_t offset = 0;
    uint64_t eocd_offset = 0;
};

CentralDirectory read_central_directory(RandomAccessReader& file) {
    const uint64_t file_size = file.size();
    if (file_size < EOCD_SIZE) {
        throw std::runtime_error("not enough length to contain ZIP EOCD");
    }

    const uint64_t search_size = std::min<uint64_t>(file_size, ZIP_MAX_COMMENT + EOCD_SIZE);
    const uint64_t search_start = file_size - search_size;
    const std::vector<uint8_t> data = file.read(search_start, static_cast<size_t>(search_size));
    if (data.size() != search_size) {
        throw std::runtime_error("failed to read ZIP EOCD search window");
    }

    size_t eocd_pos = std::string::npos;
    for (size_t p = data.size() - EOCD_SIZE + 1; p-- > 0;) {
        if (le32(data.data() + p) == EOCD_MAGIC) {
            const uint16_t comment_len = le16(data.data() + p + 20);
            if (p + EOCD_SIZE + comment_len == data.size()) {
                eocd_pos = p;
                break;
            }
        }
        if (p == 0) {
            break;
        }
    }
    if (eocd_pos == std::string::npos) {
        throw std::runtime_error("not a ZIP archive");
    }

    const uint8_t* eocd = data.data() + eocd_pos;
    CentralDirectory cd;
    cd.eocd_offset = search_start + eocd_pos;
    cd.count = le16(eocd + 10);
    cd.size = le32(eocd + 12);
    cd.offset = le32(eocd + 16);

    if (cd.count != 0xffff && cd.size != 0xffffffffULL && cd.offset != 0xffffffffULL) {
        return cd;
    }

    if (cd.eocd_offset < ZIP64_LOCATOR_SIZE) {
        throw std::runtime_error("invalid ZIP64 EOCD locator offset");
    }
    const uint64_t locator_offset = cd.eocd_offset - ZIP64_LOCATOR_SIZE;
    const std::vector<uint8_t> locator = file.read(locator_offset, ZIP64_LOCATOR_SIZE);
    if (locator.size() != ZIP64_LOCATOR_SIZE || le32(locator.data()) != ZIP64_LOCATOR_MAGIC) {
        throw std::runtime_error("missing ZIP64 EOCD locator");
    }
    const uint64_t zip64_eocd_offset = le64(locator.data() + 8);
    const std::vector<uint8_t> zip64 = file.read(zip64_eocd_offset, ZIP64_EOCD_MIN_SIZE);
    if (zip64.size() != ZIP64_EOCD_MIN_SIZE || le32(zip64.data()) != ZIP64_EOCD_MAGIC) {
        throw std::runtime_error("missing ZIP64 EOCD");
    }

    cd.count = le64(zip64.data() + 32);
    cd.size = le64(zip64.data() + 40);
    cd.offset = le64(zip64.data() + 48);
    return cd;
}

void parse_zip64_extra(const std::vector<uint8_t>& data, size_t begin, size_t length,
                       uint64_t& uncompressed_size, uint64_t& compressed_size,
                       uint64_t& lfh_offset, uint32_t& disk_number) {
    size_t p = begin;
    const size_t end = begin + length;
    while (end >= p + 4) {
        const uint16_t header_id = le16(data.data() + p);
        const uint16_t field_size = le16(data.data() + p + 2);
        p += 4;
        if (p + field_size > end) {
            throw std::runtime_error("invalid ZIP extra field size");
        }
        if (header_id == 1) {
            size_t q = p;
            if (uncompressed_size == 0xffffffffULL && q + 8 <= p + field_size) {
                uncompressed_size = le64(data.data() + q);
                q += 8;
            }
            if (compressed_size == 0xffffffffULL && q + 8 <= p + field_size) {
                compressed_size = le64(data.data() + q);
                q += 8;
            }
            if (lfh_offset == 0xffffffffULL && q + 8 <= p + field_size) {
                lfh_offset = le64(data.data() + q);
                q += 8;
            }
            if (disk_number == 0xffff && q + 4 <= p + field_size) {
                disk_number = le32(data.data() + q);
            }
        }
        p += field_size;
    }
}

} // namespace

ZipEntryRange find_stored_zip_entry(RandomAccessReader& file, const std::string& name) {
    const CentralDirectory cd = read_central_directory(file);
    if (cd.offset > file.size() || cd.size > file.size() - cd.offset) {
        throw std::runtime_error("ZIP central directory is outside archive");
    }
    const std::vector<uint8_t> data = file.read(cd.offset, checked_size(cd.size, "ZIP central directory"));
    if (data.size() != cd.size) {
        throw std::runtime_error("failed to read ZIP central directory");
    }

    size_t p = 0;
    for (uint64_t i = 0; i < cd.count && p < data.size(); ++i) {
        if (p + CDFH_SIZE > data.size() || le32(data.data() + p) != CDFH_MAGIC) {
            throw std::runtime_error("invalid ZIP central directory header");
        }

        const uint16_t compression_method = le16(data.data() + p + 10);
        uint64_t compressed_size = le32(data.data() + p + 20);
        uint64_t uncompressed_size = le32(data.data() + p + 24);
        const uint16_t name_len = le16(data.data() + p + 28);
        const uint16_t extra_len = le16(data.data() + p + 30);
        const uint16_t comment_len = le16(data.data() + p + 32);
        uint32_t disk_number = le16(data.data() + p + 34);
        uint64_t lfh_offset = le32(data.data() + p + 42);
        const size_t entry_size = CDFH_SIZE + name_len + extra_len + comment_len;
        if (p + entry_size > data.size()) {
            throw std::runtime_error("truncated ZIP central directory entry");
        }

        const std::string entry_name(reinterpret_cast<const char*>(data.data() + p + CDFH_SIZE), name_len);
        if (entry_name == name) {
            parse_zip64_extra(data, p + CDFH_SIZE + name_len, extra_len,
                              uncompressed_size, compressed_size, lfh_offset, disk_number);
            (void)compressed_size;
            (void)disk_number;
            if (compression_method != ZIP_STORED) {
                throw std::runtime_error("ZIP entry is compressed, expected stored: " + name);
            }
            const std::vector<uint8_t> lfh = file.read(lfh_offset, LFH_SIZE);
            if (lfh.size() != LFH_SIZE || le32(lfh.data()) != LFH_MAGIC) {
                throw std::runtime_error("invalid ZIP local file header for " + name);
            }
            const uint16_t local_name_len = le16(lfh.data() + 26);
            const uint16_t local_extra_len = le16(lfh.data() + 28);
            uint64_t data_offset = checked_add(lfh_offset, LFH_SIZE, "ZIP entry offset");
            data_offset = checked_add(data_offset, local_name_len, "ZIP entry offset");
            data_offset = checked_add(data_offset, local_extra_len, "ZIP entry offset");
            if (data_offset > file.size() || uncompressed_size > file.size() - data_offset) {
                throw std::runtime_error("ZIP entry data is outside archive: " + name);
            }
            return {data_offset, uncompressed_size};
        }
        p += entry_size;
    }

    throw std::runtime_error("ZIP entry not found: " + name);
}

} // namespace pdc
