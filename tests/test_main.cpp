#include <algorithm>
#include <cassert>
#include <cstdint>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

#include "payload_dumper_cpp/input.hpp"
#include "payload_dumper_cpp/decompress.hpp"
#include "payload_dumper_cpp/payload.hpp"
#include "payload_dumper_cpp/random_access.hpp"
#include "payload_dumper_cpp/sha256.hpp"
#include "payload_dumper_cpp/zip.hpp"

namespace {

class MemoryReader final : public pdc::RandomAccessReader {
public:
    explicit MemoryReader(std::vector<uint8_t> data) : data_(std::move(data)) {}

    uint64_t size() const override {
        return data_.size();
    }

    std::vector<uint8_t> read(uint64_t offset, size_t length) override {
        if (offset > data_.size()) {
            return {};
        }
        const size_t end = std::min<size_t>(data_.size(), static_cast<size_t>(offset) + length);
        return {data_.begin() + static_cast<std::ptrdiff_t>(offset), data_.begin() + static_cast<std::ptrdiff_t>(end)};
    }

private:
    std::vector<uint8_t> data_;
};

void le16(std::vector<uint8_t>& out, uint16_t value) {
    out.push_back(static_cast<uint8_t>(value));
    out.push_back(static_cast<uint8_t>(value >> 8));
}

void le32(std::vector<uint8_t>& out, uint32_t value) {
    for (int i = 0; i < 4; ++i) {
        out.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }
}

void be32(std::vector<uint8_t>& out, uint32_t value) {
    for (int i = 3; i >= 0; --i) {
        out.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }
}

void be64(std::vector<uint8_t>& out, uint64_t value) {
    for (int i = 7; i >= 0; --i) {
        out.push_back(static_cast<uint8_t>(value >> (i * 8)));
    }
}

void varint(std::vector<uint8_t>& out, uint64_t value) {
    while (value >= 0x80) {
        out.push_back(static_cast<uint8_t>(value | 0x80));
        value >>= 7;
    }
    out.push_back(static_cast<uint8_t>(value));
}

void field_varint(std::vector<uint8_t>& out, uint32_t field, uint64_t value) {
    varint(out, (field << 3) | 0);
    varint(out, value);
}

void field_bytes(std::vector<uint8_t>& out, uint32_t field, const std::vector<uint8_t>& bytes) {
    varint(out, (field << 3) | 2);
    varint(out, bytes.size());
    out.insert(out.end(), bytes.begin(), bytes.end());
}

std::vector<uint8_t> bytes_from_string(const std::string& s) {
    return {s.begin(), s.end()};
}

std::vector<uint8_t> make_simple_manifest() {
    std::vector<uint8_t> extent;
    field_varint(extent, 1, 0);
    field_varint(extent, 2, 1);

    std::vector<uint8_t> op;
    field_varint(op, 1, 0);
    field_varint(op, 2, 0);
    field_varint(op, 3, 4);
    field_bytes(op, 6, extent);
    field_bytes(op, 9, std::vector<uint8_t>(32, 0x42));

    std::vector<uint8_t> part;
    field_bytes(part, 1, bytes_from_string("boot"));
    field_bytes(part, 8, op);

    std::vector<uint8_t> manifest;
    field_varint(manifest, 3, 4);
    field_bytes(manifest, 13, part);
    return manifest;
}

std::vector<uint8_t> make_bsdf2_patch() {
    std::vector<uint8_t> patch = {'B', 'S', 'D', 'F', '2', 0, 0, 0};
    be64(patch, 24);
    be64(patch, 3);
    be64(patch, 3);
    be64(patch, 3);
    be64(patch, 0);
    be64(patch, 0);
    patch.insert(patch.end(), {0, 0, 1});
    return patch;
}

std::vector<uint8_t> make_bzip2_bsdf2_patch() {
    const std::vector<uint8_t> control = {
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x3c, 0x26, 0xd0, 0x22,
        0x00, 0x00, 0x00, 0x40, 0x00, 0x48, 0x04, 0x20, 0x00, 0x30, 0xcc, 0x09, 0x32, 0x54,
        0x65, 0x38, 0xbb, 0x92, 0x29, 0xc2, 0x84, 0x81, 0xe1, 0x36, 0x81, 0x10,
    };
    const std::vector<uint8_t> diff = {
        0x42, 0x5a, 0x68, 0x39, 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, 0x4c, 0x5a, 0x9f, 0x48,
        0x00, 0x00, 0x00, 0x40, 0x00, 0x60, 0x00, 0x20, 0x00, 0x21, 0x00, 0x82, 0x8c, 0x5d,
        0xc9, 0x14, 0xe1, 0x42, 0x41, 0x31, 0x6a, 0x7d, 0x20,
    };
    const std::vector<uint8_t> extra = {
        0x42, 0x5a, 0x68, 0x39, 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, 0x00, 0x00, 0x00, 0x00,
    };
    std::vector<uint8_t> patch = {'B', 'S', 'D', 'F', '2', 1, 1, 1};
    be64(patch, control.size());
    be64(patch, diff.size());
    be64(patch, 3);
    patch.insert(patch.end(), control.begin(), control.end());
    patch.insert(patch.end(), diff.begin(), diff.end());
    patch.insert(patch.end(), extra.begin(), extra.end());
    return patch;
}

std::vector<uint8_t> make_payload() {
    std::vector<uint8_t> manifest = make_simple_manifest();
    std::vector<uint8_t> payload = {'C', 'r', 'A', 'U'};
    be64(payload, 2);
    be64(payload, manifest.size());
    be32(payload, 0);
    payload.insert(payload.end(), manifest.begin(), manifest.end());
    payload.insert(payload.end(), {'t', 'e', 's', 't'});
    return payload;
}

std::vector<uint8_t> make_zip_with_payload() {
    const std::string name = "payload.bin";
    std::vector<uint8_t> content = make_payload();
    std::vector<uint8_t> zip;

    const uint32_t lfh_offset = static_cast<uint32_t>(zip.size());
    le32(zip, 0x04034b50);
    le16(zip, 20);
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 0);
    le32(zip, 0);
    le32(zip, static_cast<uint32_t>(content.size()));
    le32(zip, static_cast<uint32_t>(content.size()));
    le16(zip, static_cast<uint16_t>(name.size()));
    le16(zip, 0);
    zip.insert(zip.end(), name.begin(), name.end());
    zip.insert(zip.end(), content.begin(), content.end());

    const uint32_t cd_offset = static_cast<uint32_t>(zip.size());
    le32(zip, 0x02014b50);
    le16(zip, 20);
    le16(zip, 20);
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 0);
    le32(zip, 0);
    le32(zip, static_cast<uint32_t>(content.size()));
    le32(zip, static_cast<uint32_t>(content.size()));
    le16(zip, static_cast<uint16_t>(name.size()));
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 0);
    le32(zip, 0);
    le32(zip, lfh_offset);
    zip.insert(zip.end(), name.begin(), name.end());

    const uint32_t cd_size = static_cast<uint32_t>(zip.size()) - cd_offset;
    le32(zip, 0x06054b50);
    le16(zip, 0);
    le16(zip, 0);
    le16(zip, 1);
    le16(zip, 1);
    le32(zip, cd_size);
    le32(zip, cd_offset);
    le16(zip, 0);
    return zip;
}

void test_input_classification() {
    assert(pdc::classify_input("payload.bin").kind == pdc::InputKind::LocalPath);
    assert(pdc::classify_input("C:\\ota\\payload.bin").kind == pdc::InputKind::LocalPath);
    assert(pdc::classify_input("https://example.com/ota.zip?token=a%2Fb&x=1").kind == pdc::InputKind::HttpUrl);

    bool rejected = false;
    try {
        (void)pdc::classify_input("ftp://example.com/a.zip");
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    assert(rejected);
}

void test_zip_and_payload() {
    MemoryReader reader(make_zip_with_payload());
    const pdc::ZipEntryRange range = pdc::find_stored_zip_entry(reader, "payload.bin");
    assert(range.size > 0);
    assert(pdc::detect_payload_base_offset(reader) == range.offset);

    pdc::Payload payload = pdc::parse_payload(reader, range.offset);
    assert(payload.manifest.block_size == 4);
    assert(payload.manifest.partitions.size() == 1);
    assert(payload.manifest.partitions[0].name == "boot");
    assert(payload.manifest.partitions[0].operations.size() == 1);
    assert(payload.manifest.partitions[0].operations[0].src_sha256_hash.size() == 32);
}

void test_sha256() {
    std::vector<uint8_t> abc = {'a', 'b', 'c'};
    auto digest = pdc::sha256(abc);
    const std::vector<uint8_t> expected = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    assert(std::equal(digest.begin(), digest.end(), expected.begin()));
}

void test_sha256_reader() {
    MemoryReader reader(bytes_from_string("abc"));
    auto digest = pdc::sha256_reader(reader, 3, 1);
    const std::vector<uint8_t> expected = {
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea,
        0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22, 0x23,
        0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c,
        0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00, 0x15, 0xad,
    };
    assert(std::equal(digest.begin(), digest.end(), expected.begin()));
}

void test_bsdf2() {
    const std::vector<uint8_t> old_data = {'a', 'b', 'c'};
    const std::vector<uint8_t> result = pdc::apply_bsdiff(
        pdc::OperationType::SourceBsdiff, old_data, make_bsdf2_patch());
    assert((result == std::vector<uint8_t>{'a', 'b', 'd'}));

    try {
        const std::vector<uint8_t> compressed = pdc::apply_bsdiff(
            pdc::OperationType::SourceBsdiff, old_data, make_bzip2_bsdf2_patch());
        assert((compressed == std::vector<uint8_t>{'a', 'b', 'd'}));
    } catch (const std::runtime_error& error) {
        assert(std::string(error.what()).find("not compiled in") != std::string::npos);
    }
}

void test_truncated_brotli_is_rejected() {
    bool rejected = false;
    try {
        (void)pdc::decompress_payload(pdc::OperationType::BrotliBsdiff, {});
    } catch (const std::runtime_error&) {
        rejected = true;
    }
    assert(rejected);
}

} // namespace

int main() {
    test_input_classification();
    test_zip_and_payload();
    test_sha256();
    test_sha256_reader();
    test_bsdf2();
    test_truncated_brotli_is_rejected();
    std::cout << "payload_dumper_cpp tests passed\n";
    return 0;
}
