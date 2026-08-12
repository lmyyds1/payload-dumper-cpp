#include "payload_dumper_cpp/decompress.hpp"

#include <stdexcept>
#include <algorithm>
#include <string>
#include <vector>
#include <cstring>
#include <thread>
#include <limits>
#include <cstdint>
#include <iterator>

#ifdef PDC_WITH_PYTHON_XZ_FALLBACK
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <chrono>
#include <sstream>
#endif

#ifdef PDC_WITH_BZIP2
#include <bzlib.h>
#endif

#ifdef PDC_WITH_LZMA
#include <lzma.h>
#endif

#ifdef PDC_WITH_ZSTD
#include <zstd.h>
#endif

#ifdef PDC_WITH_BROTLI
#include <brotli/decode.h>
#endif

namespace pdc {
namespace {

std::runtime_error missing_backend(const std::string& name) {
    return std::runtime_error(name + " support was not compiled in");
}

size_t checked_size(uint64_t value, const char* what) {
    if (value > std::numeric_limits<size_t>::max()) {
        throw std::runtime_error(std::string(what) + " is too large");
    }
    return static_cast<size_t>(value);
}

size_t checked_add_size(size_t a, size_t b, const char* what) {
    if (b > std::numeric_limits<size_t>::max() - a) {
        throw std::runtime_error(std::string(what) + " overflows");
    }
    return a + b;
}

std::vector<uint8_t> decompress_bzip2(const std::vector<uint8_t>& data);
std::vector<uint8_t> decompress_brotli(const std::vector<uint8_t>& data);

std::vector<uint8_t> decompress_bsdf2_block(int algorithm, const std::vector<uint8_t>& data) {
    switch (algorithm) {
    case 0:
        return data;
    case 1:
        return decompress_bzip2(data);
    case 2:
        return decompress_brotli(data);
    default:
        throw std::runtime_error("unknown BSDF2 compression algorithm: " + std::to_string(algorithm));
    }
}

uint64_t decode_int64_be(const uint8_t* p) {
    uint64_t y = 0;
    for (int i = 0; i < 8; ++i) {
        y = (y << 8) | p[i];
    }
    return y;
}

void encode_int64_be(uint8_t* p, int64_t x) {
    uint64_t y = static_cast<uint64_t>(x);
    for (int i = 7; i >= 0; --i) {
        p[i] = static_cast<uint8_t>(y & 0xff);
        y >>= 8;
    }
}

struct ControlTuple {
    int64_t x = 0;
    int64_t y = 0;
    int64_t z = 0;
};

struct Bsdf2Patch {
    std::vector<ControlTuple> control;
    std::vector<uint8_t> diff;
    std::vector<uint8_t> extra;
    int64_t dst_size = 0;
};

Bsdf2Patch read_bsdf2_patch(const std::vector<uint8_t>& patch) {
    if (patch.size() < 32) {
        throw std::runtime_error("invalid bsdiff patch");
    }
    Bsdf2Patch out;
    const uint8_t* p = patch.data();
    const bool legacy = std::memcmp(p, "BSDIFF40", 8) == 0;
    if (!legacy && std::memcmp(p, "BSDF2", 5) != 0) {
        throw std::runtime_error("incorrect bsdiff/BSDF2 header");
    }
    const int alg_control = legacy ? 1 : p[5];
    const int alg_diff = legacy ? 1 : p[6];
    const int alg_extra = legacy ? 1 : p[7];
    const uint64_t raw_control = decode_int64_be(p + 8);
    const uint64_t raw_diff = decode_int64_be(p + 16);
    const uint64_t raw_dst = decode_int64_be(p + 24);
    if (raw_control > static_cast<uint64_t>(INT64_MAX) ||
        raw_diff > static_cast<uint64_t>(INT64_MAX) ||
        raw_dst > static_cast<uint64_t>(INT64_MAX)) {
        throw std::runtime_error("invalid BSDF2 lengths");
    }
    out.dst_size = static_cast<int64_t>(raw_dst);
    const size_t control_off = 32;
    const size_t diff_off = checked_add_size(control_off, checked_size(raw_control, "BSDF2 control length"),
                                             "BSDF2 diff offset");
    const size_t extra_off = checked_add_size(diff_off, checked_size(raw_diff, "BSDF2 diff length"),
                                              "BSDF2 extra offset");
    if (extra_off > patch.size()) {
        throw std::runtime_error("truncated BSDF2 patch");
    }
    const std::vector<uint8_t> compressed_control(patch.begin() + static_cast<std::ptrdiff_t>(control_off),
                                                   patch.begin() + static_cast<std::ptrdiff_t>(diff_off));
    const std::vector<uint8_t> compressed_diff(patch.begin() + static_cast<std::ptrdiff_t>(diff_off),
                                               patch.begin() + static_cast<std::ptrdiff_t>(extra_off));
    const std::vector<uint8_t> compressed_extra(patch.begin() + static_cast<std::ptrdiff_t>(extra_off), patch.end());
    const std::vector<uint8_t> control_bytes = decompress_bsdf2_block(alg_control, compressed_control);
    out.diff = decompress_bsdf2_block(alg_diff, compressed_diff);
    out.extra = decompress_bsdf2_block(alg_extra, compressed_extra);
    if (control_bytes.size() % 24 != 0) {
        throw std::runtime_error("BSDF2 control block is not a multiple of 24 bytes");
    }
    for (size_t i = 0; i + 24 <= control_bytes.size(); i += 24) {
        out.control.push_back(ControlTuple{
            static_cast<int64_t>(decode_int64_be(control_bytes.data() + i)),
            static_cast<int64_t>(decode_int64_be(control_bytes.data() + i + 8)),
            static_cast<int64_t>(decode_int64_be(control_bytes.data() + i + 16)),
        });
    }
    return out;
}

std::vector<uint8_t> apply_bsdf2_patch(const std::vector<uint8_t>& old_data, const std::vector<uint8_t>& patch) {
    const Bsdf2Patch p = read_bsdf2_patch(patch);
    const size_t dst_size = checked_size(static_cast<uint64_t>(p.dst_size), "BSDF2 destination size");
    std::vector<uint8_t> out(dst_size, 0);
    int64_t old_pos = 0;
    size_t new_pos = 0;
    size_t diff_pos = 0;
    size_t extra_pos = 0;
    const uint8_t* old_ptr = old_data.data();
    const uint8_t* diff_ptr = p.diff.data();
    const uint8_t* extra_ptr = p.extra.data();
    uint8_t* out_ptr = out.data();
    const size_t old_size = old_data.size();
    for (const ControlTuple& control : p.control) {
        const int64_t x = control.x;
        const int64_t y = control.y;
        const int64_t z = control.z;
        if (x < 0 || y < 0) {
            throw std::runtime_error("negative control tuple in patch");
        }
        const size_t x_sz = checked_size(static_cast<uint64_t>(x), "BSDF2 control length");
        const size_t y_sz = checked_size(static_cast<uint64_t>(y), "BSDF2 extra length");
        if (new_pos > out.size() || x_sz > out.size() - new_pos ||
            diff_pos > p.diff.size() || x_sz > p.diff.size() - diff_pos) {
            throw std::runtime_error("patch control tuple exceeds buffer");
        }
        for (size_t i = 0; i < x_sz; ++i) {
            const bool old_in_range = old_pos >= 0 &&
                                      static_cast<uint64_t>(old_pos) <= old_size &&
                                      i <= old_size - static_cast<size_t>(old_pos);
            const uint8_t old_byte = old_in_range ? old_ptr[static_cast<size_t>(old_pos) + i] : 0;
            out_ptr[new_pos + i] = static_cast<uint8_t>(old_byte + diff_ptr[diff_pos + i]);
        }
        if (x > INT64_MAX - old_pos) {
            throw std::runtime_error("BSDF2 source offset overflows");
        }
        old_pos += x;
        new_pos += x_sz;
        diff_pos += x_sz;
        if (new_pos > out.size() || y_sz > out.size() - new_pos ||
            extra_pos > p.extra.size() || y_sz > p.extra.size() - extra_pos) {
            throw std::runtime_error("patch extra tuple exceeds buffer");
        }
        if (y_sz > 0) {
            std::memcpy(out_ptr + new_pos, extra_ptr + extra_pos, y_sz);
        }
        new_pos += y_sz;
        extra_pos += y_sz;
        if (z > 0 && old_pos > INT64_MAX - z) {
            throw std::runtime_error("BSDF2 source offset overflows");
        }
        if (z < 0 && old_pos < INT64_MIN - z) {
            throw std::runtime_error("BSDF2 source offset underflows");
        }
        old_pos += z;
    }
    if (new_pos != out.size() || diff_pos != p.diff.size() || extra_pos != p.extra.size()) {
        throw std::runtime_error("BSDF2 patch does not consume its declared data");
    }
    return out;
}

#ifdef PDC_WITH_BZIP2
std::vector<uint8_t> decompress_bzip2(const std::vector<uint8_t>& data) {
    if (data.size() > std::numeric_limits<unsigned int>::max()) {
        throw std::runtime_error("bzip2 input is too large");
    }
    const size_t initial_size = std::max<size_t>(data.size() > std::numeric_limits<size_t>::max() / 6
                                                     ? 1024
                                                     : data.size() * 6,
                                                 1024);
    unsigned int out_size = static_cast<unsigned int>(std::min<size_t>(initial_size, std::numeric_limits<unsigned int>::max()));
    for (int attempt = 0; attempt < 16; ++attempt) {
        std::vector<uint8_t> out(out_size);
        unsigned int real_size = out_size;
        const int rc = BZ2_bzBuffToBuffDecompress(
            reinterpret_cast<char*>(out.data()), &real_size,
            const_cast<char*>(reinterpret_cast<const char*>(data.data())),
            static_cast<unsigned int>(data.size()), 0, 0);
        if (rc == BZ_OK) {
            out.resize(real_size);
            return out;
        }
        if (rc != BZ_OUTBUFF_FULL) {
            throw std::runtime_error("bzip2 decompression failed: " + std::to_string(rc));
        }
        if (out_size > std::numeric_limits<unsigned int>::max() / 2) {
            throw std::runtime_error("bzip2 output is too large");
        }
        out_size *= 2;
    }
    throw std::runtime_error("bzip2 output is unexpectedly large");
}
#else
std::vector<uint8_t> decompress_bzip2(const std::vector<uint8_t>&) {
    throw missing_backend("bzip2");
}
#endif

#ifdef PDC_WITH_LZMA
std::vector<uint8_t> decompress_xz(const std::vector<uint8_t>& data) {
    lzma_stream stream = LZMA_STREAM_INIT;
    const uint32_t threads = std::min(4u, std::max(1u, std::thread::hardware_concurrency()));
    lzma_mt options{};
    options.threads = threads;
    options.memlimit_threading = UINT64_MAX;
    options.memlimit_stop = UINT64_MAX;
    lzma_ret ret = lzma_stream_decoder_mt(&stream, &options);
    if (ret != LZMA_OK) {
        ret = lzma_stream_decoder(&stream, UINT64_MAX, 0);
        if (ret != LZMA_OK) {
            throw std::runtime_error("failed to initialize xz decoder");
        }
    }

    std::vector<uint8_t> out;
    if (data.size() <= std::numeric_limits<size_t>::max() / 4) {
        out.reserve(data.size() * 4);
    }
    std::vector<uint8_t> chunk(4 << 20);
    stream.next_in = data.data();
    stream.avail_in = data.size();
    size_t out_pos = 0;
    do {
        stream.next_out = chunk.data();
        stream.avail_out = chunk.size();
        ret = lzma_code(&stream, LZMA_FINISH);
        const size_t produced = chunk.size() - stream.avail_out;
        if (produced > std::numeric_limits<size_t>::max() - out_pos) {
            lzma_end(&stream);
            throw std::runtime_error("xz output is too large");
        }
        if (out_pos + produced > out.size()) {
            out.resize(out_pos + produced);
        }
        if (produced > 0) {
            std::memcpy(out.data() + out_pos, chunk.data(), produced);
            out_pos += produced;
        }
    } while (ret == LZMA_OK);
    out.resize(out_pos);
    lzma_end(&stream);
    if (ret != LZMA_STREAM_END) {
        throw std::runtime_error("xz decompression failed");
    }
    return out;
}
#elif defined(PDC_WITH_PYTHON_XZ_FALLBACK)
std::string quote_arg(const std::filesystem::path& path) {
    std::string s = path.string();
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') {
            out += "\\\"";
        } else {
            out += c;
        }
    }
    out += "\"";
    return out;
}

std::vector<uint8_t> decompress_xz_with_python(const std::vector<uint8_t>& data) {
    namespace fs = std::filesystem;
    const auto stamp = std::chrono::high_resolution_clock::now().time_since_epoch().count();
    const fs::path base = fs::temp_directory_path() / ("payload_dumper_xz_" + std::to_string(stamp));
    const fs::path in_path = base.string() + ".xz";
    const fs::path out_path = base.string() + ".bin";

    {
        std::ofstream in(in_path, std::ios::binary);
        if (!in) {
            throw std::runtime_error("failed to create temporary xz input file");
        }
        in.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    }

    std::ostringstream command;
    command << "python -c \"import lzma,sys;open(sys.argv[2],'wb').write(lzma.decompress(open(sys.argv[1],'rb').read()))\" "
            << quote_arg(in_path) << " " << quote_arg(out_path);
    const int rc = std::system(command.str().c_str());
    if (rc != 0) {
        fs::remove(in_path);
        fs::remove(out_path);
        throw std::runtime_error("xz decompression failed through Python lzma fallback");
    }

    std::ifstream out(out_path, std::ios::binary);
    if (!out) {
        fs::remove(in_path);
        fs::remove(out_path);
        throw std::runtime_error("failed to read temporary xz output file");
    }
    std::vector<uint8_t> result((std::istreambuf_iterator<char>(out)), std::istreambuf_iterator<char>());
    out.close();
    fs::remove(in_path);
    fs::remove(out_path);
    return result;
}
#endif

#ifdef PDC_WITH_ZSTD
std::vector<uint8_t> decompress_zstd(const std::vector<uint8_t>& data) {
    unsigned long long size = ZSTD_getFrameContentSize(data.data(), data.size());
    if (size == ZSTD_CONTENTSIZE_ERROR || size == ZSTD_CONTENTSIZE_UNKNOWN) {
        throw std::runtime_error("zstd frame has unknown decompressed size");
    }
    if (size > std::numeric_limits<size_t>::max()) {
        throw std::runtime_error("zstd output is too large");
    }
    std::vector<uint8_t> out(static_cast<size_t>(size));
    const size_t rc = ZSTD_decompress(out.data(), out.size(), data.data(), data.size());
    if (ZSTD_isError(rc)) {
        throw std::runtime_error(std::string("zstd decompression failed: ") + ZSTD_getErrorName(rc));
    }
    out.resize(rc);
    return out;
}
#endif

#ifdef PDC_WITH_BROTLI
std::vector<uint8_t> decompress_brotli(const std::vector<uint8_t>& data) {
    BrotliDecoderState* state = BrotliDecoderCreateInstance(nullptr, nullptr, nullptr);
    if (!state) {
        throw std::runtime_error("failed to initialize brotli decoder");
    }
    std::vector<uint8_t> out;
    const size_t initial_size = data.size() > std::numeric_limits<size_t>::max() / 8
                                    ? 1024
                                    : data.size() * 8;
    out.resize(std::max<size_t>(initial_size, 1024));
    const uint8_t* next_in = data.data();
    size_t avail_in = data.size();
    uint8_t* next_out = out.data();
    size_t avail_out = out.size();

    while (true) {
        const size_t previous_in = avail_in;
        const size_t previous_out = avail_out;
        BrotliDecoderResult result = BrotliDecoderDecompressStream(
            state, &avail_in, &next_in, &avail_out, &next_out, nullptr);
        if (result == BROTLI_DECODER_RESULT_SUCCESS) {
            out.resize(out.size() - avail_out);
            BrotliDecoderDestroyInstance(state);
            return out;
        }
        if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT) {
            const size_t produced = out.size() - avail_out;
            if (out.size() > std::numeric_limits<size_t>::max() / 2) {
                BrotliDecoderDestroyInstance(state);
                throw std::runtime_error("brotli output is too large");
            }
            out.resize(out.size() * 2);
            next_out = out.data() + produced;
            avail_out = out.size() - produced;
            continue;
        }
        if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT && avail_in == 0) {
            BrotliDecoderDestroyInstance(state);
            throw std::runtime_error("truncated brotli stream");
        }
        if (result == BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT &&
            avail_in == previous_in && avail_out == previous_out) {
            BrotliDecoderDestroyInstance(state);
            throw std::runtime_error("brotli decoder made no progress");
        }
        if (result != BROTLI_DECODER_RESULT_NEEDS_MORE_INPUT) {
            BrotliDecoderDestroyInstance(state);
            throw std::runtime_error("brotli decompression failed");
        }
    }
}
#else
std::vector<uint8_t> decompress_brotli(const std::vector<uint8_t>&) {
    throw missing_backend("brotli");
}
#endif

} // namespace

std::vector<uint8_t> decompress_payload(OperationType type, const std::vector<uint8_t>& data) {
    switch (type) {
    case OperationType::Replace:
        return data;
    case OperationType::ReplaceBz:
#ifdef PDC_WITH_BZIP2
        return decompress_bzip2(data);
#else
        throw missing_backend("bzip2");
#endif
    case OperationType::ReplaceXz:
#ifdef PDC_WITH_LZMA
        return decompress_xz(data);
#elif defined(PDC_WITH_PYTHON_XZ_FALLBACK)
        return decompress_xz_with_python(data);
#else
        throw missing_backend("xz/liblzma");
#endif
    case OperationType::Zstd:
#ifdef PDC_WITH_ZSTD
        return decompress_zstd(data);
#else
        throw missing_backend("zstd");
#endif
    case OperationType::BrotliBsdiff:
#ifdef PDC_WITH_BROTLI
        return decompress_brotli(data);
#else
        throw missing_backend("brotli");
#endif
    default:
        return data;
    }
}

std::vector<uint8_t> apply_bsdiff(OperationType type, const std::vector<uint8_t>& old_data, const std::vector<uint8_t>& patch) {
    (void)type;
    return apply_bsdf2_patch(old_data, patch);
}

} // namespace pdc


