#pragma once

#include <string>
#include <vector>

#include "scanner.hpp"

namespace ap {

void print_table(const std::vector<Result>& results);
std::string results_json(const std::vector<Result>& results);
bool write_file(const std::string& path, const std::string& content);

// Posts results to the platform ingest endpoint in small batches.
// Returns the number of events accepted.
int ingest_results(const std::vector<Result>& results, const std::string& ingest_url,
                   const std::string& token, int timeout_ms, bool verbose);

}  // namespace ap
