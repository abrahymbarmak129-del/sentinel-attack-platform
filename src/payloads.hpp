#pragma once

#include <string>
#include <utility>
#include <vector>

namespace ap {

// One request the tool intends to send. Everything is data: no shell, no
// callbacks, nothing that can run on the target beyond the HTTP exchange.
struct Probe {
    std::string category;
    std::string name;
    std::string method = "GET";
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
    std::string note;
    double delay_ms = 0.0;  // pacing hint, used by the brute force category
};

struct BuildOptions {
    std::string base;              // target without a trailing slash
    std::string param = "id";      // query parameter to inject into
    std::string test_path = "/";   // path the parameter probes hit
    std::string login_path = "/login";
    std::string redirect_path = "/";
    int brute_max = 30;
    double brute_rate = 2.0;       // attempts per second
};

std::vector<std::string> all_categories();
std::vector<Probe> build_probes(const std::vector<std::string>& categories, const BuildOptions& opts);

}  // namespace ap
