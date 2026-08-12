#include "payload_dumper_cpp/manifest.hpp"

#include <stdexcept>
#include <string>
#include <limits>

namespace pdc {
namespace {

class ProtoReader {
public:
    ProtoReader(const uint8_t* data, size_t size) : data_(data), size_(size) {}

    bool eof() const {
        return pos_ >= size_;
    }

    uint64_t read_varint() {
        uint64_t value = 0;
        int shift = 0;
        while (pos_ < size_ && shift < 64) {
            const uint8_t byte = data_[pos_++];
            value |= static_cast<uint64_t>(byte & 0x7f) << shift;
            if ((byte & 0x80) == 0) {
                return value;
            }
            shift += 7;
        }
        throw std::runtime_error("invalid protobuf varint");
    }

    std::vector<uint8_t> read_bytes() {
        const uint64_t len = read_varint();
        if (len > size_ - pos_) {
            throw std::runtime_error("truncated protobuf length-delimited field");
        }
        std::vector<uint8_t> out(data_ + pos_, data_ + pos_ + len);
        pos_ += static_cast<size_t>(len);
        return out;
    }

    std::string read_string() {
        std::vector<uint8_t> bytes = read_bytes();
        return std::string(reinterpret_cast<const char*>(bytes.data()), bytes.size());
    }

    uint32_t read_tag(int& wire_type) {
        const uint64_t tag = read_varint();
        wire_type = static_cast<int>(tag & 0x7);
        return static_cast<uint32_t>(tag >> 3);
    }

    void skip(int wire_type) {
        switch (wire_type) {
        case 0:
            (void)read_varint();
            break;
        case 1:
            skip_fixed(8);
            break;
        case 2:
            (void)read_bytes();
            break;
        case 5:
            skip_fixed(4);
            break;
        default:
            throw std::runtime_error("unsupported protobuf wire type: " + std::to_string(wire_type));
        }
    }

private:
    void skip_fixed(size_t n) {
        if (n > size_ - pos_) {
            throw std::runtime_error("truncated protobuf fixed field");
        }
        pos_ += n;
    }

    const uint8_t* data_ = nullptr;
    size_t size_ = 0;
    size_t pos_ = 0;
};

Extent parse_extent(const std::vector<uint8_t>& bytes) {
    ProtoReader reader(bytes.data(), bytes.size());
    Extent extent;
    while (!reader.eof()) {
        int wire = 0;
        const uint32_t field = reader.read_tag(wire);
        if (wire == 0 && field == 1) {
            extent.start_block = reader.read_varint();
        } else if (wire == 0 && field == 2) {
            extent.num_blocks = reader.read_varint();
        } else {
            reader.skip(wire);
        }
    }
    return extent;
}

PartitionInfo parse_partition_info(const std::vector<uint8_t>& bytes) {
    ProtoReader reader(bytes.data(), bytes.size());
    PartitionInfo info;
    while (!reader.eof()) {
        int wire = 0;
        const uint32_t field = reader.read_tag(wire);
        if (wire == 0 && field == 1) {
            info.size = reader.read_varint();
        } else if (wire == 2 && field == 2) {
            info.hash = reader.read_bytes();
        } else {
            reader.skip(wire);
        }
    }
    return info;
}

Operation parse_operation(const std::vector<uint8_t>& bytes) {
    ProtoReader reader(bytes.data(), bytes.size());
    Operation op;
    while (!reader.eof()) {
        int wire = 0;
        const uint32_t field = reader.read_tag(wire);
        if (wire == 0 && field == 1) {
            op.type = static_cast<OperationType>(reader.read_varint());
        } else if (wire == 0 && field == 2) {
            op.data_offset = reader.read_varint();
        } else if (wire == 0 && field == 3) {
            op.data_length = reader.read_varint();
        } else if (wire == 2 && field == 4) {
            op.src_extents.push_back(parse_extent(reader.read_bytes()));
        } else if (wire == 0 && field == 5) {
            op.src_length = reader.read_varint();
        } else if (wire == 2 && field == 6) {
            op.dst_extents.push_back(parse_extent(reader.read_bytes()));
        } else if (wire == 0 && field == 7) {
            op.dst_length = reader.read_varint();
        } else if (wire == 2 && field == 8) {
            op.data_sha256_hash = reader.read_bytes();
        } else if (wire == 2 && field == 9) {
            op.src_sha256_hash = reader.read_bytes();
        } else {
            reader.skip(wire);
        }
    }
    return op;
}

Partition parse_partition(const std::vector<uint8_t>& bytes) {
    ProtoReader reader(bytes.data(), bytes.size());
    Partition partition;
    while (!reader.eof()) {
        int wire = 0;
        const uint32_t field = reader.read_tag(wire);
        if (wire == 2 && field == 1) {
            partition.name = reader.read_string();
        } else if (wire == 2 && field == 7) {
            partition.new_info = parse_partition_info(reader.read_bytes());
        } else if (wire == 2 && field == 8) {
            partition.operations.push_back(parse_operation(reader.read_bytes()));
        } else {
            reader.skip(wire);
        }
    }
    return partition;
}

} // namespace

Manifest parse_manifest(const std::vector<uint8_t>& bytes) {
    ProtoReader reader(bytes.data(), bytes.size());
    Manifest manifest;
    while (!reader.eof()) {
        int wire = 0;
        const uint32_t field = reader.read_tag(wire);
        if (wire == 0 && field == 3) {
            const uint64_t block_size = reader.read_varint();
            if (block_size == 0 || block_size > std::numeric_limits<uint32_t>::max()) {
                throw std::runtime_error("invalid protobuf block size");
            }
            manifest.block_size = static_cast<uint32_t>(block_size);
        } else if (wire == 0 && field == 12) {
            const uint64_t minor_version = reader.read_varint();
            if (minor_version > std::numeric_limits<uint32_t>::max()) {
                throw std::runtime_error("invalid protobuf minor version");
            }
            manifest.minor_version = static_cast<uint32_t>(minor_version);
        } else if (wire == 2 && field == 13) {
            manifest.partitions.push_back(parse_partition(reader.read_bytes()));
        } else {
            reader.skip(wire);
        }
    }
    return manifest;
}

} // namespace pdc
