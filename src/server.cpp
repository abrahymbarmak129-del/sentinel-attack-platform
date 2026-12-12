#include "server.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include "http.hpp"
#include "payloads.hpp"
#include "report.hpp"
#include "scanner.hpp"
#include "target.hpp"
#include "util.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define AP_CLOSE closesocket
using ap_sock_t = SOCKET;
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define AP_CLOSE ::close
using ap_sock_t = int;
#endif

namespace ap {
namespace {

const char* kName = "attack-platform";
const char* kVersion = "1.1";

std::string iso_now() {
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

// ---------------------------------------------------------------- http types

struct HttpRequest {
    std::string method;
    std::string path;
    std::string query;
    std::string body;
    std::map<std::string, std::string> headers;

    std::string header(const std::string& key, const std::string& fallback = "") const {
        auto it = headers.find(str_lower(key));
        return it == headers.end() ? fallback : it->second;
    }
    std::string param(const std::string& key, const std::string& fallback = "") const {
        std::string q = "&" + query + "&";
        std::string needle = "&" + key + "=";
        std::size_t at = q.find(needle);
        if (at == std::string::npos) return fallback;
        std::size_t start = at + needle.size();
        std::size_t end = q.find('&', start);
        return url_decode(q.substr(start, end - start));
    }
};

struct HttpResponse {
    int status = 200;
    std::string content_type = "application/json";
    std::string body;
    std::vector<std::pair<std::string, std::string>> headers;
};

const char* status_text(int code) {
    switch (code) {
        case 200: return "OK";
        case 201: return "Created";
        case 204: return "No Content";
        case 400: return "Bad Request";
        case 403: return "Forbidden";
        case 404: return "Not Found";
        case 405: return "Method Not Allowed";
        case 409: return "Conflict";
        case 500: return "Internal Server Error";
        default: return "OK";
    }
}

HttpResponse json_response(int code, const std::string& body) {
    HttpResponse r;
    r.status = code;
    r.content_type = "application/json; charset=utf-8";
    r.body = body;
    return r;
}

HttpResponse text_response(int code, const std::string& type, const std::string& body) {
    HttpResponse r;
    r.status = code;
    r.content_type = type;
    r.body = body;
    return r;
}

HttpResponse error_response(int code, const std::string& message) {
    return json_response(code, "{\"error\":\"" + json_escape(message) + "\"}");
}

// ---------------------------------------------------------------- job store

struct ScanOptions {
    std::string target;
    std::vector<std::string> categories;
    std::string param = "id";
    std::string test_path = "/";
    std::string login_path = "/login";
    std::string redirect_path = "/";
    int concurrency = 4;
    int timeout_ms = 5000;
    double max_rps = 8.0;
    int brute_max = 30;
    double brute_rate = 2.0;
    bool allow_local = false;
};

struct Job {
    std::string id;
    ScanOptions opts;
    std::string status = "queued";  // queued | running | done | cancelled | error
    std::string error;
    std::string created_at;
    std::string started_at;
    std::string finished_at;
    std::size_t total = 0;
    std::size_t sent = 0;
    std::size_t blocked = 0;
    std::size_t passed = 0;
    // Completed probes in arrival order, paired with their probe index.
    std::vector<std::pair<std::size_t, Result>> stream;
    std::atomic<bool> cancel{false};
};

std::mutex g_jobs_mu;
std::vector<std::shared_ptr<Job>> g_jobs;
std::atomic<long> g_scan_seq{0};
std::chrono::steady_clock::time_point g_started = std::chrono::steady_clock::now();

std::shared_ptr<Job> find_job(const std::string& id) {
    std::lock_guard<std::mutex> lock(g_jobs_mu);
    for (auto& job : g_jobs) {
        if (job->id == id) return job;
    }
    return nullptr;
}

std::string job_json(const Job& job) {
    std::ostringstream out;
    out << "{\"id\":\"" << job.id << "\""
        << ",\"target\":\"" << json_escape(job.opts.target) << "\""
        << ",\"status\":\"" << job.status << "\""
        << ",\"total\":" << job.total << ",\"sent\":" << job.sent << ",\"blocked\":" << job.blocked
        << ",\"passed\":" << job.passed << ",\"created_at\":\"" << job.created_at << "\""
        << ",\"started_at\":\"" << job.started_at << "\""
        << ",\"finished_at\":\"" << job.finished_at << "\""
        << ",\"error\":\"" << json_escape(job.error) << "\""
        << ",\"categories\":[";
    for (std::size_t i = 0; i < job.opts.categories.size(); ++i) {
        if (i) out << ",";
        out << "\"" << json_escape(job.opts.categories[i]) << "\"";
    }
    out << "]}";
    return out.str();
}

std::string result_json(std::size_t index, const Result& r) {
    std::ostringstream out;
    out << "{\"i\":" << index << ",\"category\":\"" << json_escape(r.probe.category) << "\""
        << ",\"probe\":\"" << json_escape(r.probe.name) << "\""
        << ",\"method\":\"" << json_escape(r.probe.method) << "\""
        << ",\"url\":\"" << json_escape(r.probe.url) << "\""
        << ",\"payload\":\"" << json_escape(r.probe.body) << "\""
        << ",\"status\":" << r.status
        << ",\"reason\":\"" << json_escape(r.reason) << "\""
        << ",\"blocked\":" << (r.blocked ? "true" : "false")
        << ",\"elapsed_ms\":" << r.elapsed_ms
        << ",\"error\":\"" << json_escape(r.error) << "\""
        << ",\"evidence\":\"" << json_escape(r.evidence) << "\"}";
    return out.str();
}

std::string csv_escape(const std::string& s) {
    if (s.find_first_of(",\"\n\r") == std::string::npos) return s;
    std::string out = "\"";
    for (char c : s) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += "\"";
    return out;
}


// ---------------------------------------------------------------- tiny json

struct JValue {
    enum Type { NUL, BOOL, NUM, STR, ARR, OBJ } type = NUL;
    bool boolean = false;
    double num = 0.0;
    std::string str;
    std::vector<JValue> arr;
    std::map<std::string, JValue> obj;

    const JValue* get(const std::string& key) const {
        auto it = obj.find(key);
        return it == obj.end() ? nullptr : &it->second;
    }
    std::string as_string(const std::string& fallback = "") const { return type == STR ? str : fallback; }
    double as_number(double fallback = 0.0) const { return type == NUM ? num : fallback; }
    bool as_bool(bool fallback = false) const { return type == BOOL ? boolean : fallback; }
};

class JsonParser {
public:
    explicit JsonParser(const std::string& text) : s_(text) {}

    bool parse(JValue& out) {
        skip();
        if (!value(out)) return false;
        skip();
        return pos_ >= s_.size();
    }

private:
    const std::string& s_;
    std::size_t pos_ = 0;

    void skip() {
        while (pos_ < s_.size() && (s_[pos_] == ' ' || s_[pos_] == '\n' || s_[pos_] == '\r' || s_[pos_] == '\t')) {
            ++pos_;
        }
    }

    bool literal(const char* word) {
        std::size_t n = std::strlen(word);
        if (s_.compare(pos_, n, word) != 0) return false;
        pos_ += n;
        return true;
    }

    bool value(JValue& out) {
        if (pos_ >= s_.size()) return false;
        char c = s_[pos_];
        if (c == '{') return object(out);
        if (c == '[') return array(out);
        if (c == '"') {
            out.type = JValue::STR;
            return string(out.str);
        }
        if (literal("true")) { out.type = JValue::BOOL; out.boolean = true; return true; }
        if (literal("false")) { out.type = JValue::BOOL; out.boolean = false; return true; }
        if (literal("null")) { out.type = JValue::NUL; return true; }
        return number(out);
    }

    bool object(JValue& out) {
        out.type = JValue::OBJ;
        ++pos_;  // {
        skip();
        if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
        for (;;) {
            skip();
            std::string key;
            if (pos_ >= s_.size() || s_[pos_] != '"' || !string(key)) return false;
            skip();
            if (pos_ >= s_.size() || s_[pos_] != ':') return false;
            ++pos_;
            skip();
            JValue child;
            if (!value(child)) return false;
            out.obj[key] = child;
            skip();
            if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
            if (pos_ < s_.size() && s_[pos_] == '}') { ++pos_; return true; }
            return false;
        }
    }

    bool array(JValue& out) {
        out.type = JValue::ARR;
        ++pos_;  // [
        skip();
        if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
        for (;;) {
            skip();
            JValue child;
            if (!value(child)) return false;
            out.arr.push_back(child);
            skip();
            if (pos_ < s_.size() && s_[pos_] == ',') { ++pos_; continue; }
            if (pos_ < s_.size() && s_[pos_] == ']') { ++pos_; return true; }
            return false;
        }
    }

    bool string(std::string& out) {
        if (pos_ >= s_.size() || s_[pos_] != '"') return false;
        ++pos_;
        while (pos_ < s_.size()) {
            char c = s_[pos_++];
            if (c == '"') return true;
            if (c != '\\') { out.push_back(c); continue; }
            if (pos_ >= s_.size()) return false;
            char e = s_[pos_++];
            switch (e) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    if (pos_ + 4 > s_.size()) return false;
                    unsigned code = static_cast<unsigned>(std::strtoul(s_.substr(pos_, 4).c_str(), nullptr, 16));
                    pos_ += 4;
                    if (code < 0x80) {
                        out.push_back(static_cast<char>(code));
                    } else if (code < 0x800) {
                        out.push_back(static_cast<char>(0xC0 | (code >> 6)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    } else {
                        out.push_back(static_cast<char>(0xE0 | (code >> 12)));
                        out.push_back(static_cast<char>(0x80 | ((code >> 6) & 0x3F)));
                        out.push_back(static_cast<char>(0x80 | (code & 0x3F)));
                    }
                    break;
                }
                default: return false;
            }
        }
        return false;
    }

    bool number(JValue& out) {
        std::size_t start = pos_;
        if (pos_ < s_.size() && (s_[pos_] == '-' || s_[pos_] == '+')) ++pos_;
        while (pos_ < s_.size() && (std::isdigit(static_cast<unsigned char>(s_[pos_])) || s_[pos_] == '.' ||
                                    s_[pos_] == 'e' || s_[pos_] == 'E' || s_[pos_] == '-' || s_[pos_] == '+')) {
            ++pos_;
        }
        if (pos_ == start) return false;
        out.type = JValue::NUM;
        out.num = std::atof(s_.substr(start, pos_ - start).c_str());
        return true;
    }
};

bool parse_json(const std::string& text, JValue& out) {
    JsonParser parser(text);
    return parser.parse(out);
}

// ---------------------------------------------------------------- scan jobs

std::string strip_slash(std::string s) {
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

void run_job(std::shared_ptr<Job> job) {
    job->status = "running";
    job->started_at = iso_now();

    BuildOptions build;
    build.base = strip_slash(job->opts.target);
    build.param = job->opts.param;
    build.test_path = job->opts.test_path;
    build.login_path = job->opts.login_path;
    build.redirect_path = job->opts.redirect_path;
    build.brute_max = job->opts.brute_max;
    build.brute_rate = job->opts.brute_rate;

    std::vector<Probe> probes = build_probes(job->opts.categories, build);
    job->total = probes.size();

    std::mutex mu;
    auto sink = [&](std::size_t index, const Result& r) {
        std::lock_guard<std::mutex> lock(mu);
        job->stream.emplace_back(index, r);
        job->sent = job->stream.size();
        if (r.blocked) ++job->blocked;
        else ++job->passed;
    };

    run_probes(probes, job->opts.concurrency, job->opts.timeout_ms, job->opts.max_rps, false, sink,
               &job->cancel);

    job->finished_at = iso_now();
    job->status = job->cancel.load() ? "cancelled" : "done";
}

std::shared_ptr<Job> start_job(const ScanOptions& opts) {
    auto job = std::make_shared<Job>();
    job->id = "scan-" + std::to_string(++g_scan_seq);
    job->opts = opts;
    job->created_at = iso_now();
    {
        std::lock_guard<std::mutex> lock(g_jobs_mu);
        g_jobs.push_back(job);
        if (g_jobs.size() > 40) g_jobs.erase(g_jobs.begin());
    }
    std::thread(run_job, job).detach();
    return job;
}

// ---------------------------------------------------------------- static files

std::string exe_dir() {
#ifdef _WIN32
    char buf[MAX_PATH];
    DWORD n = GetModuleFileNameA(nullptr, buf, MAX_PATH);
    if (n == 0) return "";
    std::string path(buf, n);
#else
    char buf[4096];
    ssize_t n = ::readlink("/proc/self/exe", buf, sizeof(buf) - 1);
    if (n <= 0) return "";
    std::string path(buf, static_cast<std::size_t>(n));
#endif
    std::size_t slash = path.find_last_of("/\\");
    return slash == std::string::npos ? std::string() : path.substr(0, slash);
}

bool file_exists(const std::string& path) {
    std::ifstream f(path, std::ios::binary);
    return static_cast<bool>(f);
}

std::string find_web_dir(const std::string& override_dir) {
    if (!override_dir.empty()) return override_dir;
    std::vector<std::string> candidates;
    std::string dir = exe_dir();
    if (!dir.empty()) candidates.push_back(dir + "/web");
    candidates.push_back("web");
    candidates.push_back("../web");
    for (const auto& c : candidates) {
        if (file_exists(c + "/index.html")) return c;
    }
    return "web";
}

std::string content_type_for(const std::string& path) {
    auto ends = [&](const char* suffix) {
        std::size_t n = std::strlen(suffix);
        return path.size() >= n && path.compare(path.size() - n, n, suffix) == 0;
    };
    if (ends(".html")) return "text/html; charset=utf-8";
    if (ends(".js")) return "application/javascript; charset=utf-8";
    if (ends(".css")) return "text/css; charset=utf-8";
    if (ends(".json")) return "application/json; charset=utf-8";
    if (ends(".svg")) return "image/svg+xml";
    if (ends(".ico")) return "image/x-icon";
    if (ends(".png")) return "image/png";
    if (ends(".txt") || ends(".md")) return "text/plain; charset=utf-8";
    return "application/octet-stream";
}

bool read_file(const std::string& path, std::string& out) {
    std::ifstream f(path, std::ios::binary);
    if (!f) return false;
    std::ostringstream ss;
    ss << f.rdbuf();
    out = ss.str();
    return true;
}

HttpResponse serve_static(const std::string& web_dir, const std::string& path) {
    std::string rel = path == "/" ? "/index.html" : path;
    if (rel.find("..") != std::string::npos) return error_response(403, "path not allowed");
    std::string full = web_dir + rel;
    std::string body;
    if (!read_file(full, body)) {
        if (rel != "/index.html") return error_response(404, "not found");
        return text_response(
            500, "text/plain; charset=utf-8",
            "console assets not found.\n\nBuild with cmake and run the binary from the repository root, "
            "or point it at the assets with --web-dir PATH.\n");
    }
    return text_response(200, content_type_for(full), body);
}

// ---------------------------------------------------------------- sockets


void set_timeout(ap_sock_t fd, int ms) {
#ifdef _WIN32
    DWORD tv = static_cast<DWORD>(ms);
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv), sizeof(tv));
#else
    timeval tv;
    tv.tv_sec = ms / 1000;
    tv.tv_usec = (ms % 1000) * 1000;
    ::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    ::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
#endif
}

bool read_request(ap_sock_t fd, HttpRequest& req) {
    std::string raw;
    char buf[4096];
    std::size_t header_end = std::string::npos;
    while ((header_end = raw.find("\r\n\r\n")) == std::string::npos) {
        if (raw.size() > 64 * 1024) return false;
        int got = 0;
#ifdef _WIN32
        got = ::recv(fd, buf, sizeof(buf), 0);
#else
        got = static_cast<int>(::recv(fd, buf, sizeof(buf), 0));
#endif
        if (got <= 0) return false;
        raw.append(buf, static_cast<std::size_t>(got));
    }

    std::istringstream head(raw.substr(0, header_end));
    std::string line;
    if (!std::getline(head, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();

    std::istringstream first(line);
    std::string version;
    first >> req.method >> req.path >> version;
    if (req.method.empty() || req.path.empty()) return false;

    std::size_t qmark = req.path.find('?');
    if (qmark != std::string::npos) {
        req.query = req.path.substr(qmark + 1);
        req.path = req.path.substr(0, qmark);
    }

    while (std::getline(head, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        if (line.empty()) continue;
        std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        req.headers[str_lower(str_trim(line.substr(0, colon)))] = str_trim(line.substr(colon + 1));
    }

    std::size_t want = 0;
    std::string length_header = req.header("content-length", "0");
    if (!length_header.empty()) want = static_cast<std::size_t>(std::strtoul(length_header.c_str(), nullptr, 10));
    if (want > 1024 * 1024) return false;

    std::string body = raw.substr(header_end + 4);
    while (body.size() < want) {
        int got = 0;
#ifdef _WIN32
        got = ::recv(fd, buf, sizeof(buf), 0);
#else
        got = static_cast<int>(::recv(fd, buf, sizeof(buf), 0));
#endif
        if (got <= 0) break;
        body.append(buf, static_cast<std::size_t>(got));
    }
    req.body = body.substr(0, want);
    return true;
}

void write_all(ap_sock_t fd, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
#ifdef _WIN32
        int n = ::send(fd, data.data() + sent, static_cast<int>(data.size() - sent), 0);
#else
        ssize_t n = ::send(fd, data.data() + sent, data.size() - sent, MSG_NOSIGNAL);
#endif
        if (n <= 0) return;
        sent += static_cast<std::size_t>(n);
    }
}

void send_response(ap_sock_t fd, const HttpResponse& res) {
    std::ostringstream out;
    out << "HTTP/1.1 " << res.status << " " << status_text(res.status) << "\r\n"
        << "Content-Type: " << res.content_type << "\r\n"
        << "Content-Length: " << res.body.size() << "\r\n"
        << "Cache-Control: no-store\r\n"
        << "X-Content-Type-Options: nosniff\r\n"
        << "Access-Control-Allow-Origin: *\r\n"
        << "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
        << "Access-Control-Allow-Headers: Content-Type\r\n"
        << "Access-Control-Allow-Private-Network: true\r\n"
        << "Connection: close\r\n";
    for (const auto& h : res.headers) out << h.first << ": " << h.second << "\r\n";
    out << "\r\n" << res.body;
    write_all(fd, out.str());
}

// ---------------------------------------------------------------- api

std::string categories_json() {
    std::ostringstream out;
    out << "[";
    std::vector<std::string> cats = all_categories();
    for (std::size_t i = 0; i < cats.size(); ++i) {
        if (i) out << ",";
        BuildOptions none;
        none.base = "http://example.com";
        std::vector<Probe> probes = build_probes({cats[i]}, none);
        out << "{\"id\":\"" << json_escape(cats[i]) << "\",\"probes\":" << probes.size() << ",\"names\":[";
        for (std::size_t j = 0; j < probes.size(); ++j) {
            if (j) out << ",";
            out << "{\"name\":\"" << json_escape(probes[j].name) << "\",\"method\":\""
                << json_escape(probes[j].method) << "\"}";
        }
        out << "]}";
    }
    out << "]";
    return out.str();
}

bool read_options(const JValue& body, ScanOptions& opts, std::string& err) {
    const JValue* target = body.get("target");
    if (target == nullptr || target->as_string().empty()) {
        err = "target is required";
        return false;
    }
    opts.target = str_trim(target->as_string());

    Url url;
    std::string parse_err;
    if (!parse_url(opts.target, url, parse_err)) {
        err = "invalid target: " + parse_err;
        return false;
    }

    if (const JValue* cats = body.get("categories")) {
        if (cats->type == JValue::ARR) {
            std::vector<std::string> known = all_categories();
            for (const auto& item : cats->arr) {
                std::string name = str_lower(item.as_string());
                if (name.empty()) continue;
                if (std::find(known.begin(), known.end(), name) == known.end()) {
                    err = "unknown category: " + name;
                    return false;
                }
                if (std::find(opts.categories.begin(), opts.categories.end(), name) == opts.categories.end()) {
                    opts.categories.push_back(name);
                }
            }
        }
    }
    if (opts.categories.empty()) opts.categories = all_categories();

    if (const JValue* v = body.get("param")) opts.param = v->as_string("id");
    if (const JValue* v = body.get("test_path")) opts.test_path = v->as_string("/");
    if (const JValue* v = body.get("login_path")) opts.login_path = v->as_string("/login");
    if (const JValue* v = body.get("redirect_path")) opts.redirect_path = v->as_string("/");
    if (const JValue* v = body.get("concurrency")) opts.concurrency = std::max(1, std::min(32, static_cast<int>(v->as_number(4))));
    if (const JValue* v = body.get("timeout_ms")) opts.timeout_ms = std::max(200, std::min(60000, static_cast<int>(v->as_number(5000))));
    if (const JValue* v = body.get("max_rps")) opts.max_rps = std::max(0.2, std::min(200.0, v->as_number(8)));
    if (const JValue* v = body.get("brute_max")) opts.brute_max = std::max(1, std::min(200, static_cast<int>(v->as_number(30))));
    if (const JValue* v = body.get("brute_rate")) opts.brute_rate = std::max(0.1, std::min(50.0, v->as_number(2)));
    if (const JValue* v = body.get("allow_local")) opts.allow_local = v->as_bool(false);

    if (opts.param.empty()) opts.param = "id";
    if (opts.test_path.empty() || opts.test_path[0] != '/') opts.test_path = "/" + opts.test_path;
    if (opts.login_path.empty() || opts.login_path[0] != '/') opts.login_path = "/" + opts.login_path;
    if (opts.redirect_path.empty() || opts.redirect_path[0] != '/') opts.redirect_path = "/" + opts.redirect_path;

    std::string refusal = check_target(url, opts.allow_local);
    if (!refusal.empty()) {
        err = "refusing target: " + refusal;
        return false;
    }
    return true;
}

HttpResponse api_health() {
    long uptime = static_cast<long>(std::chrono::duration_cast<std::chrono::seconds>(
                                        std::chrono::steady_clock::now() - g_started)
                                        .count());
    std::size_t running = 0;
    {
        std::lock_guard<std::mutex> lock(g_jobs_mu);
        for (const auto& job : g_jobs) {
            if (job->status == "running") ++running;
        }
    }
    std::ostringstream out;
    out << "{\"ok\":true,\"name\":\"" << kName << "\",\"version\":\"" << kVersion << "\""
        << ",\"uptime_s\":" << uptime << ",\"scans_running\":" << running << ",\"categories\":"
        << all_categories().size() << "}";
    return json_response(200, out.str());
}

HttpResponse api_scans_list() {
    std::ostringstream out;
    out << "{\"scans\":[";
    std::lock_guard<std::mutex> lock(g_jobs_mu);
    bool first = true;
    for (auto it = g_jobs.rbegin(); it != g_jobs.rend(); ++it) {
        if (!first) out << ",";
        first = false;
        out << job_json(**it);
    }
    out << "]}";
    return json_response(200, out.str());
}

HttpResponse api_create_scan(const HttpRequest& req) {
    JValue body;
    if (!parse_json(req.body, body) || body.type != JValue::OBJ) {
        return error_response(400, "body must be a JSON object");
    }
    ScanOptions opts;
    std::string err;
    if (!read_options(body, opts, err)) return error_response(400, err);
    auto job = start_job(opts);
    return json_response(201, job_json(*job));
}

HttpResponse api_preview(const HttpRequest& req) {
    JValue body;
    if (!parse_json(req.body, body) || body.type != JValue::OBJ) {
        return error_response(400, "body must be a JSON object");
    }
    ScanOptions opts;
    std::string err;
    if (!read_options(body, opts, err)) return error_response(400, err);

    BuildOptions build;
    build.base = strip_slash(opts.target);
    build.param = opts.param;
    build.test_path = opts.test_path;
    build.login_path = opts.login_path;
    build.redirect_path = opts.redirect_path;
    build.brute_max = opts.brute_max;
    build.brute_rate = opts.brute_rate;
    std::vector<Probe> probes = build_probes(opts.categories, build);

    std::ostringstream out;
    out << "{\"target\":\"" << json_escape(build.base) << "\",\"count\":" << probes.size()
        << ",\"probes\":[";
    for (std::size_t i = 0; i < probes.size(); ++i) {
        if (i) out << ",";
        out << "{\"category\":\"" << json_escape(probes[i].category) << "\",\"name\":\""
            << json_escape(probes[i].name) << "\",\"method\":\"" << json_escape(probes[i].method)
            << "\",\"url\":\"" << json_escape(probes[i].url) << "\",\"body\":\""
            << json_escape(probes[i].body) << "\"}";
    }
    out << "]}";
    return json_response(200, out.str());
}

HttpResponse api_job(const std::string& id) {
    auto job = find_job(id);
    if (!job) return error_response(404, "no such scan");
    return json_response(200, job_json(*job));
}

HttpResponse api_results(const std::string& id, const std::string& since_text) {
    auto job = find_job(id);
    if (!job) return error_response(404, "no such scan");
    std::size_t since = 0;
    if (!since_text.empty()) since = static_cast<std::size_t>(std::strtoul(since_text.c_str(), nullptr, 10));

    std::ostringstream out;
    out << "{\"id\":\"" << job->id << "\",\"status\":\"" << job->status << "\",\"total\":" << job->total
        << ",\"sent\":" << job->sent << ",\"blocked\":" << job->blocked << ",\"passed\":" << job->passed
        << ",\"since\":" << since << ",\"results\":[";
    bool first = true;
    for (std::size_t i = since; i < job->stream.size(); ++i) {
        if (!first) out << ",";
        first = false;
        out << result_json(job->stream[i].first, job->stream[i].second);
    }
    out << "]}";
    return json_response(200, out.str());
}

HttpResponse api_report_json(const std::string& id) {
    auto job = find_job(id);
    if (!job) return error_response(404, "no such scan");
    std::vector<Result> ordered(job->total);
    std::vector<bool> filled(job->total, false);
    for (const auto& entry : job->stream) {
        if (entry.first < ordered.size()) {
            ordered[entry.first] = entry.second;
            filled[entry.first] = true;
        }
    }
    std::vector<Result> only;
    for (std::size_t i = 0; i < ordered.size(); ++i) {
        if (filled[i]) only.push_back(ordered[i]);
    }
    HttpResponse res = text_response(200, "application/json; charset=utf-8", results_json(only));
    res.headers.emplace_back("Content-Disposition", "attachment; filename=\"" + job->id + ".json\"");
    return res;
}

HttpResponse api_report_csv(const std::string& id) {
    auto job = find_job(id);
    if (!job) return error_response(404, "no such scan");
    std::vector<Result> ordered(job->total);
    std::vector<bool> filled(job->total, false);
    for (const auto& entry : job->stream) {
        if (entry.first < ordered.size()) {
            ordered[entry.first] = entry.second;
            filled[entry.first] = true;
        }
    }
    std::ostringstream out;
    out << "category,probe,method,url,status,blocked,elapsed_ms,error,evidence\n";
    for (std::size_t i = 0; i < ordered.size(); ++i) {
        if (!filled[i]) continue;
        const Result& r = ordered[i];
        out << csv_escape(r.probe.category) << "," << csv_escape(r.probe.name) << ","
            << csv_escape(r.probe.method) << "," << csv_escape(r.probe.url) << "," << r.status << ","
            << (r.blocked ? "yes" : "no") << "," << r.elapsed_ms << "," << csv_escape(r.error) << ","
            << csv_escape(r.evidence) << "\n";
    }
    HttpResponse res = text_response(200, "text/csv; charset=utf-8", out.str());
    res.headers.emplace_back("Content-Disposition", "attachment; filename=\"" + job->id + ".csv\"");
    return res;
}

HttpResponse api_cancel(const std::string& id) {
    auto job = find_job(id);
    if (!job) return error_response(404, "no such scan");
    job->cancel.store(true);
    return json_response(200, "{\"id\":\"" + job->id + "\",\"cancelling\":true}");
}

HttpResponse route(const HttpRequest& req, const std::string& web_dir) {
    if (req.method == "OPTIONS") {
        HttpResponse res;
        res.status = 204;
        res.body.clear();
        return res;
    }

    const std::string& path = req.path;
    if (path.rfind("/api/", 0) != 0) {
        if (req.method != "GET") return error_response(405, "method not allowed");
        return serve_static(web_dir, path);
    }

    if (path == "/api/health" && req.method == "GET") return api_health();
    if (path == "/api/categories" && req.method == "GET")
        return json_response(200, "{\"categories\":" + categories_json() + "}");
    if (path == "/api/options" && req.method == "GET") {
        return json_response(200,
                             "{\"concurrency\":4,\"timeout_ms\":5000,\"max_rps\":8,\"param\":\"id\","
                             "\"test_path\":\"/\",\"login_path\":\"/login\",\"redirect_path\":\"/\","
                             "\"brute_max\":30,\"brute_rate\":2,\"allow_local\":false}");
    }
    if (path == "/api/scans") {
        if (req.method == "GET") return api_scans_list();
        if (req.method == "POST") return api_create_scan(req);
        return error_response(405, "method not allowed");
    }
    if (path == "/api/preview" && req.method == "POST") return api_preview(req);

    if (path.rfind("/api/scans/", 0) == 0) {
        std::string rest = path.substr(std::strlen("/api/scans/"));
        std::size_t slash = rest.find('/');
        std::string id = slash == std::string::npos ? rest : rest.substr(0, slash);
        std::string tail = slash == std::string::npos ? std::string() : rest.substr(slash);
        if (tail.empty() && req.method == "GET") return api_job(id);
        if (tail == "/results" && req.method == "GET") return api_results(id, req.param("since"));
        if (tail == "/report.json" && req.method == "GET") return api_report_json(id);
        if (tail == "/report.csv" && req.method == "GET") return api_report_csv(id);
        if (tail == "/cancel" && req.method == "POST") return api_cancel(id);
        return error_response(404, "no such endpoint");
    }

    return error_response(404, "no such endpoint");
}

void handle_connection(ap_sock_t fd, std::string web_dir) {
    set_timeout(fd, 15000);
    HttpRequest req;
    if (read_request(fd, req)) {
        HttpResponse res;
        try {
            res = route(req, web_dir);
        } catch (const std::exception& e) {
            res = error_response(500, std::string("server error: ") + e.what());
        }
        send_response(fd, res);
    }
    AP_CLOSE(fd);
}

}  // namespace

int run_server(const ServeOptions& opts) {
    std::string web_dir = find_web_dir(opts.web_dir);

#ifdef _WIN32
    WSADATA data;
    if (WSAStartup(MAKEWORD(2, 2), &data) != 0) {
        std::cerr << "could not start winsock\n";
        return 1;
    }
#endif

    ap_sock_t listener = ::socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0) {
        std::cerr << "could not create socket\n";
        return 1;
    }
    int reuse = 1;
    ::setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, reinterpret_cast<const char*>(&reuse), sizeof(reuse));

    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(static_cast<unsigned short>(opts.port));
    if (opts.host.empty() || opts.host == "0.0.0.0") {
        addr.sin_addr.s_addr = INADDR_ANY;
    } else if (::inet_pton(AF_INET, opts.host.c_str(), &addr.sin_addr) != 1) {
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    }

    if (::bind(listener, reinterpret_cast<sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::cerr << "could not bind " << opts.host << ":" << opts.port
                  << " (another process may already be using that port)\n";
        AP_CLOSE(listener);
        return 1;
    }
    if (::listen(listener, 64) != 0) {
        std::cerr << "could not listen on port " << opts.port << "\n";
        AP_CLOSE(listener);
        return 1;
    }

    std::cout << "attack-platform console listening on http://" << (opts.host.empty() ? "127.0.0.1" : opts.host)
              << ":" << opts.port << "\n";
    std::cout << "assets: " << web_dir << "\n";
    std::cout << "open that address in a browser. ctrl+c stops the console.\n";
    std::cout.flush();

    for (;;) {
        ap_sock_t fd = ::accept(listener, nullptr, nullptr);
        if (fd < 0) continue;
        std::thread(handle_connection, fd, web_dir).detach();
    }
}

}  // namespace ap
