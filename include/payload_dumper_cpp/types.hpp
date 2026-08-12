#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace pdc {

struct Extent {
    uint64_t start_block = 0;
    uint64_t num_blocks = 0;
};

enum class OperationType : int {
    Replace = 0,
    ReplaceBz = 1,
    SourceCopy = 4,
    SourceBsdiff = 5,
    Zero = 6,
    Discard = 7,
    ReplaceXz = 8,
    Puffdiff = 9,
    BrotliBsdiff = 10,
    Zstd = 14,
};

struct Operation {
    OperationType type = OperationType::Replace;
    uint64_t data_offset = 0;
    uint64_t data_length = 0;
    uint64_t src_length = 0;
    uint64_t dst_length = 0;
    std::vector<Extent> src_extents;
    std::vector<Extent> dst_extents;
    std::vector<uint8_t> data_sha256_hash;
    std::vector<uint8_t> src_sha256_hash;
};

struct PartitionInfo {
    uint64_t size = 0;
    std::vector<uint8_t> hash;
};

struct Partition {
    std::string name;
    PartitionInfo new_info;
    std::vector<Operation> operations;
};

struct Manifest {
    uint32_t block_size = 4096;
    uint32_t minor_version = 0;
    std::vector<Partition> partitions;
};

struct Payload {
    uint64_t base_offset = 0;
    uint64_t data_offset = 0;
    std::vector<uint8_t> metadata_signature;
    Manifest manifest;
};

} // namespace pdc
