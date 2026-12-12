#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <set>
#include <string>
#include <vector>

#include "http.hpp"
#include "payloads.hpp"
#include "report.hpp"
#include "server.hpp"
#include "scanner.hpp"
#include "target.hpp"
#include "util.hpp"

namespace {

struct Options {
    std::string target;
    std::vector<std::string> categories;
    int concurrency = 4;
    int timeout_ms = 5000;
    double max_rps = 8.0;
    bool dry_run = false;
    bool allow_local = false;
    bool ingest = false;
    bool verbose = true;
    std::string ingest_url;
    std::string token_env = "ATTACK_PLATFORM_TOKEN";
    std::string param = "id";
    std::string test_path = "/";
    std::string login_path = "/login";
    std::string redirect_path = "/";
    std::string out_json;
    int brute_max = 30;
    double brute_rate = 2.0;
};

void usage() {
    std::cout <<
R"(attack-platform - authorised HTTP attack surface probe

  --target URL            base URL of the system under test (http or https)
  --categories LIST       comma separated, or --all (default: all)
  --all                   every category
  --concurrency N         parallel requests (default 4)
  --timeout MS            per request timeout in milliseconds (default 5000)
  --max-rps N             global requests per second cap (default 8)
  --param NAME            query parameter to inject into (default id)
  --test-path PATH        path the parameter probes hit (default /)
  --login-path PATH       login endpoint for the brute category (default /login)
  --redirect-path PATH    path for open redirect probes (default /)
  --brute-max N           login attempts to send (default 30, capped at 10 built in)
  --brute-rate N          login attempts per second (default 2)
  --dry-run               list what would be sent, send nothing
  --allow-local           permit loopback and private range targets
  --ingest                post every result to the platform ingest endpoint
  --ingest-url URL        override the ingest endpoint (default TARGET/api/ingest)
  --token-env NAME        environment variable holding the bearer token
                          (default ATTACK_PLATFORM_TOKEN)
  --json FILE             also write results as JSON to FILE
  --quiet                 only print the summary table
  --help                  this text

Subcommands:
  serve                   start the web console (see attack-platform serve --help)

Categories: sqli, xss, traversal, cmdi, files, methods, redirect, ssrf, idor, brute

Only run this against systems you own or have written permission to test.
)";
}

bool take_value(int argc, char** argv, int& i, const std::string& flag, std::string& out) {
    std::string arg = argv[i];
    std::string prefix = flag + "=";
    if (arg.rfind(prefix, 0) == 0) {
        out = arg.substr(prefix.size());
        return true;
    }
    if (arg == flag) {
        if (i + 1 >= argc) {
            std::cerr << "missing value for " << flag << "\n";
            std::exit(2);
        }
        out = argv[++i];
        return true;
    }
    return false;
}

std::vector<std::string> split_list(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    for (char c : s) {
        if (c == ',' || c == ' ') {
            if (!cur.empty()) {
                out.push_back(ap::str_lower(cur));
                cur.clear();
            }
        } else {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) out.push_back(ap::str_lower(cur));
    return out;
}

std::string strip_trailing_slash(std::string s) {
    while (s.size() > 1 && s.back() == '/') s.pop_back();
    return s;
}

}  // namespace

int run_serve_command(int argc, char** argv) {
    ap::ServeOptions serve;
    for (int i = 2; i < argc; ++i) {
        std::string arg = argv[i];
        std::string value;
        if (arg == "--help" || arg == "-h") {
            std::cout <<
R"(attack-platform serve - start the web console

  --host ADDR        interface to bind (default 127.0.0.1; use 0.0.0.0 to share
                     it on your network)
  --port N           port to listen on (default 8080)
  --web-dir PATH     directory holding the console assets (default: web next to
                     the binary, then ./web)

The console runs scans in the background and streams every probe result to the
browser as it lands. Open the printed address to use it.
)";
            return 0;
        }
        if (take_value(argc, argv, i, "--host", value)) serve.host = value;
        else if (take_value(argc, argv, i, "--port", value)) serve.port = std::atoi(value.c_str());
        else if (take_value(argc, argv, i, "--web-dir", value)) serve.web_dir = value;
        else {
            std::cerr << "unknown argument for serve: " << arg << "\n";
            return 2;
        }
    }
    if (serve.port <= 0 || serve.port > 65535) {
        std::cerr << "invalid port\n";
        return 2;
    }
    return ap::run_server(serve);
}

int main(int argc, char** argv) {
    if (argc > 1 && std::string(argv[1]) == "serve") return run_serve_command(argc, argv);

    Options opt;
    bool want_all = false;

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        std::string value;
        if (arg == "--help" || arg == "-h") {
            usage();
            return 0;
        } else if (arg == "--all") {
            want_all = true;
        } else if (arg == "--dry-run") {
            opt.dry_run = true;
        } else if (arg == "--allow-local") {
            opt.allow_local = true;
        } else if (arg == "--ingest") {
            opt.ingest = true;
        } else if (arg == "--quiet") {
            opt.verbose = false;
        } else if (take_value(argc, argv, i, "--target", value)) {
            opt.target = value;
        } else if (take_value(argc, argv, i, "--categories", value)) {
            for (const auto& c : split_list(value)) opt.categories.push_back(c);
        } else if (take_value(argc, argv, i, "--concurrency", value)) {
            opt.concurrency = std::max(1, std::atoi(value.c_str()));
        } else if (take_value(argc, argv, i, "--timeout", value)) {
            opt.timeout_ms = std::max(200, std::atoi(value.c_str()));
        } else if (take_value(argc, argv, i, "--max-rps", value)) {
            opt.max_rps = std::max(0.2, std::atof(value.c_str()));
        } else if (take_value(argc, argv, i, "--param", value)) {
            opt.param = value;
        } else if (take_value(argc, argv, i, "--test-path", value)) {
            opt.test_path = value;
        } else if (take_value(argc, argv, i, "--login-path", value)) {
            opt.login_path = value;
        } else if (take_value(argc, argv, i, "--redirect-path", value)) {
            opt.redirect_path = value;
        } else if (take_value(argc, argv, i, "--brute-max", value)) {
            opt.brute_max = std::max(1, std::atoi(value.c_str()));
        } else if (take_value(argc, argv, i, "--brute-rate", value)) {
            opt.brute_rate = std::max(0.1, std::atof(value.c_str()));
        } else if (take_value(argc, argv, i, "--ingest-url", value)) {
            opt.ingest_url = value;
        } else if (take_value(argc, argv, i, "--token-env", value)) {
            opt.token_env = value;
        } else if (take_value(argc, argv, i, "--json", value)) {
            opt.out_json = value;
        } else {
            std::cerr << "unknown argument: " << arg << "\n\n";
            usage();
            return 2;
        }
    }

    if (opt.target.empty()) {
        std::cerr << "--target is required\n\n";
        usage();
        return 2;
    }

    std::cout << "attack-platform 1.0 - authorised testing only.\n"
                 "Use it only on systems you own or have written permission to test.\n\n";

    ap::Url url;
    std::string err;
    if (!ap::parse_url(opt.target, url, err)) {
        std::cerr << "invalid target: " << err << "\n";
        return 2;
    }
    std::string refusal = ap::check_target(url, opt.allow_local);
    if (!refusal.empty()) {
        std::cerr << "refusing target: " << refusal << "\n";
        return 3;
    }

    std::vector<std::string> known = ap::all_categories();
    std::vector<std::string> categories;
    if (want_all || opt.categories.empty()) {
        categories = known;
    } else {
        std::set<std::string> seen;
        for (const auto& c : opt.categories) {
            if (std::find(known.begin(), known.end(), c) == known.end()) {
                std::cerr << "unknown category: " << c << "\n";
                return 2;
            }
            if (seen.insert(c).second) categories.push_back(c);
        }
    }

    ap::BuildOptions build;
    build.base = strip_trailing_slash(opt.target);
    build.param = opt.param;
    build.test_path = opt.test_path;
    build.login_path = opt.login_path;
    build.redirect_path = opt.redirect_path;
    build.brute_max = opt.brute_max;
    build.brute_rate = opt.brute_rate;

    std::vector<ap::Probe> probes = ap::build_probes(categories, build);

    if (opt.dry_run) {
        std::cout << "dry run: " << probes.size() << " probes across " << categories.size()
                  << " categories, nothing sent\n\n";
        for (const auto& p : probes) {
            std::cout << "[" << p.category << "] " << p.method << " " << p.url << "\n";
            if (!p.body.empty()) std::cout << "    body: " << p.body << "\n";
            for (const auto& h : p.headers) std::cout << "    header: " << h.first << ": " << h.second << "\n";
            if (!p.note.empty()) std::cout << "    note: " << p.note << "\n";
        }
        return 0;
    }

    std::cout << "target: " << build.base << "\n";
    std::cout << "categories: ";
    for (std::size_t i = 0; i < categories.size(); ++i) {
        if (i) std::cout << ", ";
        std::cout << categories[i];
    }
    std::cout << "\nprobes: " << probes.size() << ", concurrency " << opt.concurrency << ", timeout "
              << opt.timeout_ms << "ms, cap " << opt.max_rps << " req/s\n\n";

    std::vector<ap::Result> results =
        ap::run_probes(probes, opt.concurrency, opt.timeout_ms, opt.max_rps, opt.verbose);

    ap::print_table(results);

    if (!opt.out_json.empty()) {
        if (ap::write_file(opt.out_json, ap::results_json(results))) {
            std::cout << "results written to " << opt.out_json << "\n";
        } else {
            std::cerr << "could not write " << opt.out_json << "\n";
        }
    }

    if (opt.ingest) {
        const char* token = std::getenv(opt.token_env.c_str());
        if (token == nullptr || *token == '\0') {
            std::cerr << "ingest requested but " << opt.token_env
                      << " is not set; export it with your platform bearer token\n";
            return 4;
        }
        std::string ingest_url = opt.ingest_url;
        if (ingest_url.empty()) ingest_url = build.base + "/api/ingest";
        int accepted = ap::ingest_results(results, ingest_url, token, opt.timeout_ms, opt.verbose);
        std::cout << "ingest: " << accepted << "/" << results.size() << " events accepted by "
                  << ingest_url << "\n";
        if (accepted == 0) return 5;
    }

    return 0;
}
