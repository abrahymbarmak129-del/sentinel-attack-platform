#include "report.hpp"

#include <chrono>
#include <ctime>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>

#include "http.hpp"
#include "util.hpp"

namespace ap {

namespace {

std::string pad(const std::string& s, std::size_t width) {
    if (s.size() >= width) return s;
    return s + std::string(width - s.size(), ' ');
}

std::string now_iso8601() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[32];
    std::strftime(buf, sizeof(buf), "%Y-%m-%dT%H:%M:%SZ", &tm);
    return std::string(buf);
}

std::string status_text(const Result& r) {
    if (!r.error.empty()) return "ERR";
    return std::to_string(r.status);
}

}  // namespace

void print_table(const std::vector<Result>& results) {
    const std::size_t w_cat = 10, w_name = 30, w_meth = 7, w_status = 7, w_block = 8, w_ms = 7;
    std::cout << "\n";
    std::cout << pad("CATEGORY", w_cat) << " " << pad("PROBE", w_name) << " " << pad("METHOD", w_meth)
              << " " << pad("STATUS", w_status) << " " << pad("BLOCKED", w_block) << " "
              << pad("MS", w_ms) << " URL\n";
    std::cout << std::string(w_cat + w_name + w_meth + w_status + w_block + w_ms + 6, '-') << " ---\n";
    int blocked_count = 0;
    for (const auto& r : results) {
        if (r.blocked) ++blocked_count;
        std::string url = r.probe.url;
        if (url.size() > 90) url = url.substr(0, 87) + "...";
        std::cout << pad(r.probe.category, w_cat) << " " << pad(r.probe.name, w_name) << " "
                  << pad(r.probe.method, w_meth) << " " << pad(status_text(r), w_status) << " "
                  << pad(r.blocked ? "yes" : "no", w_block) << " "
                  << pad(std::to_string(r.elapsed_ms), w_ms) << " " << url << "\n";
    }
    std::cout << std::string(w_cat + w_name + w_meth + w_status + w_block + w_ms + 6, '-') << " ---\n";
    std::cout << results.size() << " probes sent, " << blocked_count << " looked blocked, "
              << (results.size() - static_cast<std::size_t>(blocked_count)) << " passed through\n";
}

std::string results_json(const std::vector<Result>& results) {
    std::ostringstream out;
    out << "{\"tool\":\"attack-platform\",\"generated_at\":\"" << now_iso8601() << "\",\"count\":"
        << results.size() << ",\"results\":[";
    bool first = true;
    for (const auto& r : results) {
        if (!first) out << ",";
        first = false;
        out << "{\"category\":\"" << json_escape(r.probe.category) << "\""
            << ",\"probe\":\"" << json_escape(r.probe.name) << "\""
            << ",\"method\":\"" << json_escape(r.probe.method) << "\""
            << ",\"url\":\"" << json_escape(r.probe.url) << "\""
            << ",\"payload\":\"" << json_escape(r.probe.body) << "\""
            << ",\"status\":" << r.status
            << ",\"blocked\":" << (r.blocked ? "true" : "false")
            << ",\"elapsed_ms\":" << r.elapsed_ms
            << ",\"error\":\"" << json_escape(r.error) << "\""
            << ",\"evidence\":\"" << json_escape(r.evidence) << "\"}";
    }
    out << "]}";
    return out.str();
}

bool write_file(const std::string& path, const std::string& content) {
    std::ofstream f(path, std::ios::binary);
    if (!f) return false;
    f << content;
    return static_cast<bool>(f);
}

int ingest_results(const std::vector<Result>& results, const std::string& ingest_url,
                   const std::string& token, int timeout_ms, bool verbose) {
    if (results.empty()) return 0;
    const std::size_t batch_size = 20;
    int accepted = 0;
    std::string ts = now_iso8601();

    for (std::size_t start = 0; start < results.size(); start += batch_size) {
        std::size_t end = std::min(start + batch_size, results.size());
        std::ostringstream body;
        body << "{\"source\":\"attack-platform\",\"sent_at\":\"" << ts << "\",\"events\":[";
        bool first = true;
        for (std::size_t i = start; i < end; ++i) {
            const Result& r = results[i];
            if (!first) body << ",";
            first = false;
            body << "{\"type\":\"probe_result\""
                 << ",\"ts\":\"" << ts << "\""
                 << ",\"category\":\"" << json_escape(r.probe.category) << "\""
                 << ",\"probe\":\"" << json_escape(r.probe.name) << "\""
                 << ",\"method\":\"" << json_escape(r.probe.method) << "\""
                 << ",\"url\":\"" << json_escape(r.probe.url) << "\""
                 << ",\"payload\":\"" << json_escape(r.probe.body) << "\""
                 << ",\"status\":" << r.status
                 << ",\"blocked\":" << (r.blocked ? "true" : "false")
                 << ",\"elapsed_ms\":" << r.elapsed_ms
                 << ",\"evidence\":\"" << json_escape(r.evidence) << "\"}";
        }
        body << "]}";

        Request req;
        req.method = "POST";
        req.url = ingest_url;
        req.body = body.str();
        req.headers.emplace_back("Content-Type", "application/json");
        req.headers.emplace_back("Authorization", "Bearer " + token);
        Response resp = perform(req, timeout_ms);
        if (!resp.error.empty()) {
            std::cerr << "ingest failed (" << (start + 1) << "-" << end << "): " << resp.error << "\n";
            continue;
        }
        if (resp.status >= 200 && resp.status < 300) {
            accepted += static_cast<int>(end - start);
            if (verbose) std::cout << "ingested " << (end - start) << " events -> " << resp.status << "\n";
        } else {
            std::cerr << "ingest rejected (" << (start + 1) << "-" << end << "): HTTP " << resp.status << "\n";
        }
    }
    return accepted;
}

}  // namespace ap
