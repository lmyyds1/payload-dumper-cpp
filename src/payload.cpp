#include "payload_dumper_cpp/payload.hpp"

#include <stdexcept>
#include <limits>

#include "payload_dumper_cpp/manifest.hpp"
#include "payload_dumper_cpp/zip.hpp"

namespace pdc {
namespace {

uint32_t be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

uint64_t be64(const uint8_t* p) {
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

} // namespace

uint64_t detect_payload_base_offset(RandomAccessReader& reader) {
    try {
        return find_stored_zip_entry(reader, "payload.bin").offset;
    } catch (const std::exception&) {
        return 0;
    }
}

Payload parse_payload(RandomAccessReader& reader, uint64_t base_offset) {
    constexpr size_t header_size = 4 + 8 + 8 + 4;
    if (base_offset > reader.size() || header_size > reader.size() - base_offset) {
        throw std::runtime_error("payload header is outside input");
    }
    std::vector<uint8_t> header = reader.read(base_offset, header_size);
    if (header.size() != header_size) {
        throw std::runtime_error("payload header is truncated");
    }
    if (header[0] != 'C' || header[1] != 'r' || header[2] != 'A' || header[3] != 'U') {
        throw std::runtime_error("invalid payload magic, expected CrAU");
    }

    const uint64_t version = be64(header.data() + 4);
    if (version != 2) {
        throw std::runtime_error("unsupported payload format version: " + std::to_string(version));
    }

    const uint64_t manifest_size = be64(header.data() + 12);
    const uint32_t metadata_signature_size = be32(header.data() + 20);
    if (manifest_size > std::numeric_limits<size_t>::max()) {
        throw std::runtime_error("payload manifest is too large");
    }
    uint64_t pos = base_offset + header_size;
    if (pos > reader.size() || manifest_size > reader.size() - pos) {
        throw std::runtime_error("payload manifest is outside input");
    }

    Payload payload;
    payload.base_offset = base_offset;

    std::vector<uint8_t> manifest_bytes = reader.read(pos, static_cast<size_t>(manifest_size));
    if (manifest_bytes.size() != manifest_size) {
        throw std::runtime_error("payload manifest is truncated");
    }
    pos += manifest_size;
    if (metadata_signature_size > reader.size() - pos) {
        throw std::runtime_error("payload metadata signature is outside input");
    }
    payload.metadata_signature = reader.read(pos, metadata_signature_size);
    if (payload.metadata_signature.size() != metadata_signature_size) {
        throw std::runtime_error("payload metadata signature is truncated");
    }
    pos += metadata_signature_size;

    payload.data_offset = pos - base_offset;
    payload.manifest = parse_manifest(manifest_bytes);
    return payload;
}

} // namespace pdc
