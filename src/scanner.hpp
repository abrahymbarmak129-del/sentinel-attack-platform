#pragma once

#include <string>
#include <vector>

#include "payloads.hpp"

namespace ap {

struct Result {
    Probe probe;
    int status = 0;
    std::string reason;
    bool blocked = false;
    long elapsed_ms = 0;
    std::string error;
    std::string evidence;
};

std::vector<Result> run_probes(const std::vector<Probe>& probes, int concurrency, int timeout_ms,
                               double max_rps, bool verbose);

// Heuristic: a status code or body marker that means a filter answered instead
// of the application.
bool looks_blocked(int status, const std::string& body, const std::string& error);

}  // namespace ap
