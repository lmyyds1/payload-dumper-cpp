#include "payload_dumper_cpp/dumper.hpp"

#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <chrono>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <future>
#include <iomanip>
#include <iostream>
#include <limits>
#include <mutex>
#include <set>
#include <sstream>
#include <stdexcept>
#include <thread>

#ifndef _WIN32
#include <pthread.h>
#include <sched.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#endif

#include "payload_dumper_cpp/decompress.hpp"
#include "payload_dumper_cpp/input.hpp"
#include "payload_dumper_cpp/payload.hpp"
#include "payload_dumper_cpp/sha256.hpp"
#include "payload_dumper_cpp/zip.hpp"

namespace pdc {
namespace {

constexpr int kMaxWorkers = 32;

uint64_t checked_add(uint64_t a, uint64_t b, const char* what) {
    if (b > std::numeric_limits<uint64_t>::max() - a) {
        throw std::runtime_error(std::string(what) + " overflows");
    }
    return a + b;
}

uint64_t checked_mul(uint64_t a, uint64_t b, const char* what) {
    if (a != 0 && b > std::numeric_limits<uint64_t>::max() / a) {
        throw std::runtime_error(std::string(what) + " overflows");
    }
    return a * b;
}

size_t checked_size(uint64_t value, const char* what) {
    if (value > std::numeric_limits<size_t>::max()) {
        throw std::runtime_error(std::string(what) + " is too large");
    }
    return static_cast<size_t>(value);
}

bool valid_partition_name(const std::string& name) {
    if (name.empty() || name == "." || name == "..") {
        return false;
    }
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.')) {
            return false;
        }
    }
    return true;
}

std::string json_escape(const std::string& value) {
    std::ostringstream out;
    for (unsigned char c : value) {
        switch (c) {
        case '"': out << "\\\""; break;
        case '\\': out << "\\\\"; break;
        case '\b': out << "\\b"; break;
        case '\f': out << "\\f"; break;
        case '\n': out << "\\n"; break;
        case '\r': out << "\\r"; break;
        case '\t': out << "\\t"; break;
        default:
            if (c < 0x20) {
                out << "\\u00" << std::hex << std::setw(2) << std::setfill('0')
                    << static_cast<int>(c) << std::dec;
            } else {
                out << static_cast<char>(c);
            }
        }
    }
    return out.str();
}

int get_default_workers() {
    const unsigned int hw = std::thread::hardware_concurrency();
    return static_cast<int>(hw > 1 ? hw - 1 : 1);
}

void set_thread_low_priority() {
#ifdef _WIN32
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_BELOW_NORMAL);
#else
    sched_param param{};
    param.sched_priority = 0;
    pthread_setschedparam(pthread_self(), SCHED_BATCH, &param);
#endif
}

std::string format_duration(std::chrono::steady_clock::duration duration) {
    using namespace std::chrono;
    const auto ms = duration_cast<milliseconds>(duration);
    const auto hours = duration_cast<std::chrono::hours>(ms);
    const auto minutes = duration_cast<std::chrono::minutes>(ms - hours);
    const auto seconds = duration_cast<std::chrono::seconds>(ms - hours - minutes);
    const auto millis = ms - hours - minutes - seconds;

    std::ostringstream out;
    if (hours.count() > 0) {
        out << hours.count() << "h ";
    }
    if (hours.count() > 0 || minutes.count() > 0) {
        out << minutes.count() << "m ";
    }
    out << seconds.count() << "." << std::setw(3) << std::setfill('0') << millis.count() << "s";
    return out.str();
}

std::string hex(const std::vector<uint8_t>& bytes) {
    std::ostringstream out;
    out << std::hex << std::setfill('0');
    for (uint8_t b : bytes) {
        out << std::setw(2) << static_cast<int>(b);
    }
    return out.str();
}

std::string readable_size(uint64_t size) {
    std::ostringstream out;
    out << std::fixed << std::setprecision(1);
    if (size >= 1024ULL * 1024ULL * 1024ULL) {
        out << (static_cast<double>(size) / (1024.0 * 1024.0 * 1024.0)) << "GB";
    } else if (size >= 1024ULL * 1024ULL) {
        out << (static_cast<double>(size) / (1024.0 * 1024.0)) << "MB";
    } else {
        out << (static_cast<double>(size) / 1024.0) << "KB";
    }
    return out.str();
}

std::vector<std::string> split_partitions(const std::string& text) {
    std::vector<std::string> out;
    std::string current;
    for (char c : text) {
        if (c == ',') {
            if (!current.empty()) {
                out.push_back(current);
            }
            current.clear();
        } else if (!std::isspace(static_cast<unsigned char>(c))) {
            current.push_back(c);
        }
    }
    if (!current.empty()) {
        out.push_back(current);
    }
    return out;
}

uint64_t blocks_size(const std::vector<Extent>& extents, uint32_t block_size) {
    uint64_t blocks = 0;
    for (const Extent& extent : extents) {
        blocks = checked_add(blocks, extent.num_blocks, "extent block count");
    }
    return checked_mul(blocks, block_size, "extent byte count");
}

void write_extents(RandomAccessWriter& writer, const std::vector<Extent>& extents,
                   uint32_t block_size, const uint8_t* data, size_t data_size) {
    size_t pos = 0;
    for (const Extent& extent : extents) {
        const uint64_t bytes = checked_mul(extent.num_blocks, block_size, "destination extent size");
        const size_t byte_count = checked_size(bytes, "destination extent size");
        if (pos > data_size || byte_count > data_size - pos) {
            throw std::runtime_error("operation output is smaller than destination extents");
        }
        const uint64_t offset = checked_mul(extent.start_block, block_size, "destination extent offset");
        writer.write(offset, data + pos, byte_count);
        pos += byte_count;
    }
}

void write_extents(RandomAccessWriter& writer, const std::vector<Extent>& extents,
                   uint32_t block_size, const std::vector<uint8_t>& data) {
    write_extents(writer, extents, block_size, data.data(), data.size());
}

std::vector<uint8_t> read_extents(RandomAccessReader& reader, const std::vector<Extent>& extents, uint32_t block_size) {
    uint64_t total = 0;
    for (const Extent& extent : extents) {
        total = checked_add(total, checked_mul(extent.num_blocks, block_size, "source extent size"),
                            "source extent total size");
    }
    std::vector<uint8_t> out(checked_size(total, "source extent total size"));
    size_t pos = 0;
    for (const Extent& extent : extents) {
        const uint64_t bytes = checked_mul(extent.num_blocks, block_size, "source extent size");
        const size_t byte_count = checked_size(bytes, "source extent size");
        const uint64_t offset = checked_mul(extent.start_block, block_size, "source extent offset");
        std::vector<uint8_t> chunk = reader.read(offset, byte_count);
        if (chunk.size() != byte_count) {
            throw std::runtime_error("source extent is truncated");
        }
        if (byte_count != 0) {
            std::memcpy(out.data() + pos, chunk.data(), byte_count);
            pos += byte_count;
        }
    }
    return out;
}

void write_zero_extents(RandomAccessWriter& writer, const std::vector<Extent>& extents, uint32_t block_size) {
    constexpr size_t chunk_size = 4 * 1024 * 1024;
    static const std::vector<uint8_t> zeros(chunk_size, 0);
    for (const Extent& extent : extents) {
        uint64_t offset = checked_mul(extent.start_block, block_size, "zero extent offset");
        uint64_t remaining = checked_mul(extent.num_blocks, block_size, "zero extent size");
        while (remaining > 0) {
            const size_t n = static_cast<size_t>(std::min<uint64_t>(remaining, zeros.size()));
            writer.write(offset, zeros.data(), n);
            offset += n;
            remaining -= n;
        }
    }
}

void verify_operation_hash(const Operation& op, const std::vector<uint8_t>& data) {
    if (op.data_sha256_hash.empty()) {
        return;
    }
    const std::array<uint8_t, 32> digest = sha256(data);
    if (op.data_sha256_hash.size() != digest.size() ||
        !std::equal(op.data_sha256_hash.begin(), op.data_sha256_hash.end(), digest.begin())) {
        throw std::runtime_error("operation data hash mismatch");
    }
}

void verify_hash(const std::vector<uint8_t>& expected, const std::vector<uint8_t>& data,
                 const char* what) {
    if (expected.empty()) {
        return;
    }
    const std::array<uint8_t, 32> digest = sha256(data);
    if (expected.size() != digest.size() ||
        !std::equal(expected.begin(), expected.end(), digest.begin())) {
        throw std::runtime_error(std::string(what) + " hash mismatch");
    }
}

std::vector<uint8_t> read_operation_data(RandomAccessReader& reader, const Payload& payload,
                                         const Operation& op) {
    const size_t length = checked_size(op.data_length, "operation data length");
    const uint64_t payload_data = checked_add(payload.base_offset, payload.data_offset,
                                              "payload data offset");
    const uint64_t offset = checked_add(payload_data, op.data_offset, "operation data offset");
    std::vector<uint8_t> data = reader.read(offset, length);
    if (data.size() != length) {
        throw std::runtime_error("operation data is truncated");
    }
    return data;
}

uint64_t partition_extent_end(const Partition& partition, uint32_t block_size) {
    uint64_t end = 0;
    for (const Operation& op : partition.operations) {
        for (const Extent& extent : op.dst_extents) {
            const uint64_t end_block = checked_add(extent.start_block, extent.num_blocks,
                                                   "destination extent end");
            end = std::max(end, checked_mul(end_block, block_size, "destination extent end"));
        }
    }
    return end;
}

void execute_operation(RandomAccessReader& payload_reader, const Payload& payload,
                       const Operation& op, RandomAccessWriter& output,
                       RandomAccessReader* old_reader, bool no_verify) {
    const uint64_t destination_size = blocks_size(op.dst_extents, payload.manifest.block_size);
    if (op.dst_length != 0 && op.dst_length != destination_size) {
        throw std::runtime_error("operation destination length does not match destination extents");
    }
    switch (op.type) {
    case OperationType::Replace: {
        std::vector<uint8_t> data = read_operation_data(payload_reader, payload, op);
        if (!no_verify) {
            verify_operation_hash(op, data);
        }
        const size_t expected = checked_size(blocks_size(op.dst_extents, payload.manifest.block_size),
                                             "destination size");
        if (data.size() != expected) {
            throw std::runtime_error("replace operation size does not match destination extents");
        }
        write_extents(output, op.dst_extents, payload.manifest.block_size, data);
        break;
    }
    case OperationType::ReplaceBz:
    case OperationType::ReplaceXz:
    case OperationType::Zstd: {
        std::vector<uint8_t> data;
        if (op.data_length > 0) {
            data = read_operation_data(payload_reader, payload, op);
            if (!no_verify) {
                verify_operation_hash(op, data);
            }
        }
        std::vector<uint8_t> out = decompress_payload(op.type, data);
        const size_t expected = checked_size(blocks_size(op.dst_extents, payload.manifest.block_size),
                                             "destination size");
        if (out.size() != expected) {
            throw std::runtime_error("decompressed operation size does not match destination extents");
        }
        write_extents(output, op.dst_extents, payload.manifest.block_size, out);
        break;
    }
    case OperationType::SourceCopy: {
        if (!old_reader) {
            throw std::runtime_error("SOURCE_COPY requires --diff and old partition images");
        }
        std::vector<uint8_t> out = read_extents(*old_reader, op.src_extents, payload.manifest.block_size);
        if (op.src_length != 0 && op.src_length != out.size()) {
            throw std::runtime_error("source length does not match source extents");
        }
        if (!no_verify) {
            verify_hash(op.src_sha256_hash, out, "source data");
        }
        const size_t expected = checked_size(blocks_size(op.dst_extents, payload.manifest.block_size),
                                             "destination size");
        if (out.size() != expected) {
            throw std::runtime_error("source copy size does not match destination extents");
        }
        write_extents(output, op.dst_extents, payload.manifest.block_size, out);
        break;
    }
    case OperationType::SourceBsdiff:
    case OperationType::BrotliBsdiff: {
        if (!old_reader) {
            throw std::runtime_error("SOURCE_BSDIFF requires --diff and old partition images");
        }
        std::vector<uint8_t> data;
        if (op.data_length > 0) {
            data = read_operation_data(payload_reader, payload, op);
            if (!no_verify) {
                verify_operation_hash(op, data);
            }
        }
        std::vector<uint8_t> old_data = read_extents(*old_reader, op.src_extents, payload.manifest.block_size);
        if (op.src_length != 0 && op.src_length != old_data.size()) {
            throw std::runtime_error("source length does not match source extents");
        }
        if (!no_verify) {
            verify_hash(op.src_sha256_hash, old_data, "source data");
        }
        std::vector<uint8_t> out = apply_bsdiff(op.type, old_data, data);
        const size_t expected = checked_size(blocks_size(op.dst_extents, payload.manifest.block_size),
                                             "destination size");
        if (out.size() != expected) {
            throw std::runtime_error("bsdiff output size does not match destination extents");
        }
        write_extents(output, op.dst_extents, payload.manifest.block_size, out);
        break;
    }
    case OperationType::Zero:
        write_zero_extents(output, op.dst_extents, payload.manifest.block_size);
        break;
    case OperationType::Discard:
        break;
    default:
        throw std::runtime_error("unsupported operation type: " + std::to_string(static_cast<int>(op.type)));
    }
}

void list_partitions(const Payload& payload, const std::filesystem::path& out_dir) {
    std::filesystem::create_directories(out_dir);
    const std::filesystem::path json_path = out_dir / "partitions_info.json";
    std::ofstream json(json_path, std::ios::binary);
    json << "[\n";

    std::vector<std::string> compact;
    for (size_t i = 0; i < payload.manifest.partitions.size(); ++i) {
        const Partition& partition = payload.manifest.partitions[i];
        uint64_t blocks = 0;
        for (const Operation& op : partition.operations) {
            for (const Extent& extent : op.dst_extents) {
                blocks = checked_add(blocks, extent.num_blocks, "partition block count");
            }
        }
        const uint64_t bytes = checked_mul(blocks, payload.manifest.block_size, "partition byte count");
        const std::string size_text = readable_size(bytes);
        compact.push_back(partition.name + "(" + size_text + ")");
        json << "  {\n"
             << "    \"partition_name\": \"" << json_escape(partition.name) << "\",\n"
             << "    \"size_in_blocks\": " << blocks << ",\n"
             << "    \"size_in_bytes\": " << bytes << ",\n"
             << "    \"size_readable\": \"" << size_text << "\",\n"
             << "    \"hash\": \"" << hex(partition.new_info.hash) << "\"\n"
             << "  }" << (i + 1 == payload.manifest.partitions.size() ? "\n" : ",\n");
    }
    if (!json) {
        throw std::runtime_error("failed to open partition information output: " + json_path.string());
    }
    json << "]\n";

    std::cout << "Total " << payload.manifest.partitions.size() << " partitions\n";
    for (const std::string& line : compact) {
        std::cout << line << "\n";
    }
    std::cout << "\nPartition information saved to " << json_path.string() << "\n";
}

void extract_metadata(RandomAccessReader& reader, const std::filesystem::path& out_dir) {
    std::filesystem::create_directories(out_dir);
    const ZipEntryRange entry = find_stored_zip_entry(reader, "META-INF/com/android/metadata");
    std::vector<uint8_t> data = reader.read(entry.offset, checked_size(entry.size, "metadata entry size"));
    if (data.size() != entry.size) {
        throw std::runtime_error("metadata entry is truncated");
    }
    const std::filesystem::path out_path = out_dir / "metadata";
    std::ofstream out(out_path, std::ios::binary);
    if (!out) {
        throw std::runtime_error("failed to open metadata output: " + out_path.string());
    }
    out.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!out) {
        throw std::runtime_error("failed to write metadata output: " + out_path.string());
    }
    std::cout << std::string(reinterpret_cast<const char*>(data.data()), data.size()) << "\n";
    std::cout << "\nMetadata saved to " << out_path.string() << "\n";
}

std::vector<const Partition*> select_partitions(const Manifest& manifest, const std::string& requested) {
    std::vector<const Partition*> selected;
    std::set<std::string> seen;
    if (requested.empty()) {
        for (const Partition& partition : manifest.partitions) {
            selected.push_back(&partition);
        }
        return selected;
    }

    for (const std::string& name : split_partitions(requested)) {
        if (!seen.insert(name).second) {
            continue;
        }
        auto it = std::find_if(manifest.partitions.begin(), manifest.partitions.end(), [&](const Partition& p) {
            return p.name == name;
        });
        if (it == manifest.partitions.end()) {
            std::cout << "Partition " << name << " not found in image\n";
        } else {
            selected.push_back(&*it);
        }
    }
    return selected;
}

void dump_partition(RandomAccessReader& payload_reader, const Payload& payload,
                    const Partition& partition, const DumperOptions& options) {
    const auto started = std::chrono::steady_clock::now();
    const std::filesystem::path out_path = std::filesystem::path(options.out_dir) / (partition.name + ".img");
    std::unique_ptr<RandomAccessWriter> writer = open_local_writer(out_path.string());
    std::unique_ptr<RandomAccessReader> old_reader;
    if (options.diff) {
        old_reader = open_local_reader((std::filesystem::path(options.old_dir) / (partition.name + ".img")).string());
    }

    const uint64_t extent_end = partition_extent_end(partition, payload.manifest.block_size);
    uint64_t expected_size = partition.new_info.size;
    if (expected_size == 0) {
        expected_size = extent_end;
    } else if (extent_end > expected_size) {
        throw std::runtime_error("destination extents exceed declared partition size");
    }
    if (expected_size != 0) {
        writer->set_size(expected_size);
    }

    const size_t total_ops = partition.operations.size();
    const int op_workers = std::clamp(
        options.workers > 0 ? options.workers : get_default_workers(),
        1,
        kMaxWorkers);

    if (op_workers == 1 || total_ops <= 1) {
        for (const Operation& op : partition.operations) {
            execute_operation(payload_reader, payload, op, *writer, old_reader.get(), options.no_verify);
        }
    } else {
        std::atomic<size_t> next_op{0};
        const auto& ops = partition.operations;

        std::mutex error_mutex;
        std::exception_ptr first_error;
        std::atomic<bool> stop{false};
        auto worker = [&]() {
            set_thread_low_priority();
            while (true) {
                if (stop.load(std::memory_order_relaxed)) {
                    break;
                }
                const size_t idx = next_op.fetch_add(1);
                if (idx >= total_ops) {
                    break;
                }
                try {
                    execute_operation(payload_reader, payload, ops[idx], *writer, old_reader.get(), options.no_verify);
                } catch (...) {
                    std::lock_guard<std::mutex> lock(error_mutex);
                    if (!first_error) {
                        first_error = std::current_exception();
                    }
                    stop.store(true, std::memory_order_relaxed);
                    break;
                }
            }
        };

        std::vector<std::thread> threads;
        threads.reserve(static_cast<size_t>(op_workers - 1));
        for (int i = 0; i < op_workers - 1; ++i) {
            threads.emplace_back(worker);
        }
        worker();
        for (auto& t : threads) {
            t.join();
        }
        if (first_error) {
            std::rethrow_exception(first_error);
        }
    }

    writer->close();
    if (!options.no_verify && !partition.new_info.hash.empty()) {
        if (partition.new_info.hash.size() != 32) {
            throw std::runtime_error("invalid partition SHA-256 hash length");
        }
        std::unique_ptr<RandomAccessReader> output_reader = open_local_reader(out_path.string());
        if (output_reader->size() != expected_size) {
            throw std::runtime_error("output partition size does not match manifest");
        }
        const auto digest = sha256_reader(*output_reader, expected_size);
        if (!std::equal(partition.new_info.hash.begin(), partition.new_info.hash.end(), digest.begin())) {
            throw std::runtime_error("output partition hash mismatch");
        }
    }
    const auto elapsed = std::chrono::steady_clock::now() - started;
    std::cout << partition.name << ": " << total_ops << " ops"
              << " (" << format_duration(elapsed) << ")\n";
}

} // namespace

int run_dumper(const DumperOptions& options) {
    const auto started = std::chrono::steady_clock::now();
    std::unique_ptr<RandomAccessReader> reader = open_input_reader(options.input, options.headers);
    if (options.extract_metadata) {
        extract_metadata(*reader, options.out_dir);
        std::cout << "Elapsed: " << format_duration(std::chrono::steady_clock::now() - started) << "\n";
        return 0;
    }

    const uint64_t base_offset = detect_payload_base_offset(*reader);
    Payload payload = parse_payload(*reader, base_offset);
    std::set<std::string> partition_names;
    for (const Partition& partition : payload.manifest.partitions) {
        if (!valid_partition_name(partition.name)) {
            throw std::runtime_error("unsafe partition name: " + partition.name);
        }
        if (!partition_names.insert(partition.name).second) {
            throw std::runtime_error("duplicate partition name: " + partition.name);
        }
    }
    if (options.list_partitions) {
        list_partitions(payload, options.out_dir);
        std::cout << "Elapsed: " << format_duration(std::chrono::steady_clock::now() - started) << "\n";
        return 0;
    }

    std::filesystem::create_directories(options.out_dir);
    std::vector<const Partition*> partitions = select_partitions(payload.manifest, options.partitions);
    if (partitions.empty()) {
        std::cout << "Not operating on any partitions\n";
        return 0;
    }

    const int workers = std::clamp(
        options.workers > 0 ? options.workers : get_default_workers(),
        1,
        kMaxWorkers);

    std::vector<std::future<void>> running;
    for (const Partition* partition : partitions) {
        if (static_cast<int>(running.size()) >= workers) {
            running.front().get();
            running.erase(running.begin());
        }
        running.push_back(std::async(std::launch::async, [&reader, &payload, &options, partition]() {
            dump_partition(*reader, payload, *partition, options);
        }));
    }
    for (auto& task : running) {
        task.get();
    }
    reader->close();
    std::cout << "Elapsed: " << format_duration(std::chrono::steady_clock::now() - started) << "\n";
    return 0;
}

} // namespace pdc
