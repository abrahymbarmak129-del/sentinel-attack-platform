#pragma once

#include <string>

namespace ap {

// Where the built in console listens and which directory holds its assets.
struct ServeOptions {
    std::string host = "127.0.0.1";
    int port = 8080;
    std::string web_dir;  // resolved from the executable when empty
};

// Runs the console in the foreground until the process is stopped.
// Returns a process exit code.
int run_server(const ServeOptions& opts);

// Looks for web/index.html next to the executable, then in ./web and ../web.
std::string resolve_web_dir(const std::string& override_dir);

}  // namespace ap
