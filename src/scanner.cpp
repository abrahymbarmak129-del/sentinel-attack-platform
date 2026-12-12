#include "scanner.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <iostream>
#include <mutex>
#include <thread>

#include "http.hpp"
#include "util.hpp"

namespace ap {

namespace {

std::string snippet(const std::string& body, std::size_t max_len = 80) {
    std::string out;
    out.reserve(max_len);
    for (char c : body) {
        if (out.size() >= max_len) break;
        out.push_back((c == '\n' || c == '\r' || c == '\t') ? ' ' : c);
    }
    return str_trim(out);
}

const char* blocked_markers[] = {
    "request blocked", "access denied", "not acceptable", "web application firewall",
    "cloudflare", "mod_security", "modsecurity", "akamai", "incapsula", "sucuri",
    "blocked by", "security policy", "captcha", "rate limit",
};

}  // namespace

bool looks_blocked(int status, const std::string& body, const std::string& error) {
    if (!error.empty()) {
        std::string e = str_lower(error);
        if (e.find("reset") != std::string::npos || e.find("timed out") != std::string::npos ||
            e.find("refused") != std::string::npos) {
            return true;
        }
        return false;
    }
    if (status == 401 || status == 403 || status == 406 || status == 429 || status == 503) return true;
    std::string b = str_lower(body.substr(0, 4096));
    for (const char* m : blocked_markers) {
        if (b.find(m) != std::string::npos) return true;
    }
    return false;
}

std::vector<Result> run_probes(const std::vector<Probe>& probes, int concurrency, int timeout_ms,
                               double max_rps, bool verbose, const ResultSink& sink,
                               const std::atomic<bool>* cancel) {
    std::vector<Result> results(probes.size());
    if (probes.empty()) return results;

    std::atomic<std::size_t> next{0};
    std::atomic<long> sent{0};
    std::mutex print_mutex;
    std::mutex pace_mutex;
    std::chrono::steady_clock::time_point next_slot = std::chrono::steady_clock::now();
    const auto min_gap = std::chrono::microseconds(static_cast<long long>(1000000.0 / std::max(0.1, max_rps)));

    auto worker = [&]() {
        for (;;) {
            if (cancel != nullptr && cancel->load()) return;
            std::size_t i = next.fetch_add(1);
            if (i >= probes.size()) return;
            const Probe& p = probes[i];

            // Global pacing: never exceed max_rps across all threads.
            {
                std::lock_guard<std::mutex> lock(pace_mutex);
                auto now = std::chrono::steady_clock::now();
                if (next_slot < now) next_slot = now;
                auto target = next_slot;
                next_slot += min_gap;
                if (target > now) {
                    std::this_thread::sleep_until(target);
                }
            }
            if (p.delay_ms > 0.0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(static_cast<long long>(p.delay_ms)));
            }

            Request req;
            req.method = p.method;
            req.url = p.url;
            req.headers = p.headers;
            req.body = p.body;
            Response resp = perform(req, timeout_ms);

            Result r;
            r.probe = p;
            r.status = resp.status;
            r.reason = resp.reason;
            r.elapsed_ms = resp.elapsed_ms;
            r.error = resp.error;
            r.blocked = looks_blocked(resp.status, resp.body, resp.error);
            r.evidence = resp.error.empty() ? snippet(resp.body) : resp.error;
            results[i] = r;
            sent.fetch_add(1);
            if (sink) sink(i, r);

            if (verbose) {
                std::lock_guard<std::mutex> lock(print_mutex);
                std::cout << "[" << sent.load() << "/" << probes.size() << "] " << p.category << " "
                          << p.name << " -> " << (resp.error.empty() ? std::to_string(resp.status) : resp.error)
                          << (r.blocked ? " (blocked)" : "") << "\n";
                std::cout.flush();
            }
        }
    };

    int threads = std::max(1, std::min(concurrency, static_cast<int>(probes.size())));
    std::vector<std::thread> pool;
    pool.reserve(static_cast<std::size_t>(threads));
    for (int i = 0; i < threads; ++i) pool.emplace_back(worker);
    for (auto& t : pool) t.join();
    return results;
}

}  // namespace ap
