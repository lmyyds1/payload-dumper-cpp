#pragma once

#include <map>
#include <string>
#include <vector>

namespace pdc {

struct DumperOptions {
    std::string input;
    std::string out_dir = "output";
    bool diff = false;
    std::string old_dir = "old";
    std::string partitions;
    int workers = 0;
    bool list_partitions = false;
    bool extract_metadata = false;
    bool no_verify = false;
    std::map<std::string, std::string> headers;
};

int run_dumper(const DumperOptions& options);

} // namespace pdc
