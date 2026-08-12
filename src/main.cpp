#include "payload_dumper_cpp/dumper.hpp"

#include <algorithm>
#include <cstdlib>
#include <exception>
#include <iostream>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

namespace {

constexpr int kMaxWorkers = 32;

void usage() {
    std::cerr
        << "Usage: payload_dumper_cpp [options] <payloadfile-or-url>\n"
        << "Options:\n"
        << "  --out DIR              output directory (default: output)\n"
        << "  --diff                 extract differential OTA\n"
        << "  --old DIR              original images directory (default: old)\n"
        << "  --partitions LIST      comma-separated partitions to extract\n"
        << "  --workers N            number of worker threads (1-" << kMaxWorkers << ")\n"
        << "  --list                 list partitions\n"
        << "  --metadata             extract META-INF/com/android/metadata from ZIP\n"
        << "  --header KEY VALUE     add HTTP request header\n"
        << "  --no-verify            skip SHA256 hash verification\n";
}

} // namespace

int main(int argc, char** argv) {
    try {
        pdc::DumperOptions options;
        options.workers = 0;

        std::vector<std::string> args(argv + 1, argv + argc);
        for (size_t i = 0; i < args.size(); ++i) {
            const std::string& arg = args[i];
            std::string option = arg;
            while (!option.empty() && option.front() == '-') {
                option.erase(option.begin());
            }

            auto need_value = [&](const std::string& name) -> std::string {
                if (i + 1 >= args.size()) {
                    throw std::invalid_argument(name + " requires a value");
                }
                return args[++i];
            };

            if (option == "out") {
                options.out_dir = need_value(arg);
            } else if (option == "diff") {
                options.diff = true;
            } else if (option == "old") {
                options.old_dir = need_value(arg);
            } else if (option == "partitions") {
                options.partitions = need_value(arg);
            } else if (option == "workers") {
                options.workers = std::clamp(std::stoi(need_value(arg)), 1, kMaxWorkers);
            } else if (option == "list") {
                options.list_partitions = true;
            } else if (option == "metadata") {
                options.extract_metadata = true;
            } else if (option == "no-verify") {
                options.no_verify = true;
            } else if (option == "header") {
                std::string key = need_value(arg);
                std::string value = need_value(arg);
                options.headers[key] = value;
            } else if (!arg.empty() && arg[0] == '-') {
                throw std::invalid_argument("unknown option: " + arg);
            } else if (options.input.empty()) {
                options.input = arg;
            } else {
                throw std::invalid_argument("multiple input files provided");
            }
        }

        if (options.input.empty()) {
            usage();
            return 2;
        }
        return pdc::run_dumper(options);
    } catch (const std::exception& e) {
        std::cerr << "error: " << e.what() << "\n";
        return 1;
    }
}
