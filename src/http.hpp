#pragma once

#include <map>
#include <string>
#include <utility>
#include <vector>

namespace ap {

// Parsed absolute URL. Only http and https are supported.
struct Url {
    std::string scheme;
    std::string host;
    std::string path;   // always starts with '/'
    std::string query;  // without the leading '?'
    int port = 80;

    std::string host_header() const;
};

bool parse_url(const std::string& url, Url& out, std::string& err);

struct Response {
    int status = 0;
    std::string reason;
    std::map<std::string, std::string> headers;  // keys lowercased
    std::string body;
    long elapsed_ms = 0;
    std::string error;  // set on transport failure
};

struct Request {
    std::string method = "GET";
    std::string url;
    std::vector<std::pair<std::string, std::string>> headers;
    std::string body;
};

// Performs one request. Never retries. Returns a Response whose error field is
// set when the connection could not be made or the exchange failed.
Response perform(const Request& req, int timeout_ms);

}  // namespace ap
