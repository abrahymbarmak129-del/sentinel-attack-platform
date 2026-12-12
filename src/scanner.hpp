#pragma once

#include <atomic>
#include <functional>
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

// Called once per finished probe, with the probe's index and its result.
using ResultSink = std::function<void(std::size_t, const Result&)>;

// Runs every probe. When sink is set it is called as results land, so a caller
// can stream them; cancel stops the pool at the next probe boundary.
std::vector<Result> run_probes(const std::vector<Probe>& probes, int concurrency, int timeout_ms,
                               double max_rps, bool verbose, const ResultSink& sink = nullptr,
                               const std::atomic<bool>* cancel = nullptr);

// Heuristic: a status code or body marker that means a filter answered instead
// of the application.
bool looks_blocked(int status, const std::string& body, const std::string& error);

}  // namespace ap
