#include "http.hpp"

#include <chrono>
#include <cstdlib>
#include <cstring>
#include <sstream>

#include "util.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#define AP_CLOSE_SOCKET closesocket
using ap_socklen_t = int;
#else
#include <arpa/inet.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#define AP_CLOSE_SOCKET ::close
using ap_socklen_t = socklen_t;
#endif

#ifdef AP_TLS
#include <openssl/ssl.h>
#endif

namespace ap {

std::string Url::host_header() const {
    bool default_port = (scheme == "http" && port == 80) || (scheme == "https" && port == 443);
    if (default_port) return host;
    return host + ":" + std::to_string(port);
}

bool parse_url(const std::string& url, Url& out, std::string& err) {
    std::string s = str_trim(url);
    std::size_t sep = s.find("://");
    if (sep == std::string::npos) {
        err = "url is missing a scheme (expected http:// or https://)";
        return false;
    }
    out = Url{};
    out.scheme = str_lower(s.substr(0, sep));
    if (out.scheme != "http" && out.scheme != "https") {
        err = "unsupported scheme '" + out.scheme + "' (only http and https are allowed)";
        return false;
    }
    std::string rest = s.substr(sep + 3);
    if (rest.empty()) {
        err = "url has no host";
        return false;
    }

    std::size_t path_start = rest.find_first_of("/?#");
    std::string authority = (path_start == std::string::npos) ? rest : rest.substr(0, path_start);
    std::string tail = (path_start == std::string::npos) ? std::string() : rest.substr(path_start);

    // Strip userinfo if present.
    std::size_t at = authority.rfind('@');
    if (at != std::string::npos) authority = authority.substr(at + 1);

    out.port = (out.scheme == "https") ? 443 : 80;
    if (!authority.empty() && authority[0] == '[') {
        std::size_t close = authority.find(']');
        if (close == std::string::npos) {
            err = "malformed IPv6 host";
            return false;
        }
        out.host = authority.substr(1, close - 1);
        if (close + 1 < authority.size() && authority[close + 1] == ':') {
            out.port = std::atoi(authority.c_str() + close + 2);
        }
    } else {
        std::size_t colon = authority.rfind(':');
        if (colon != std::string::npos && authority.find(':') == colon) {
            out.host = authority.substr(0, colon);
            out.port = std::atoi(authority.c_str() + colon + 1);
        } else {
            out.host = authority;
        }
    }
    if (out.host.empty()) {
        err = "url has no host";
        return false;
    }
    if (out.port <= 0 || out.port > 65535) {
        err = "invalid port in url";
        return false;
    }

    std::size_t q = tail.find('?');
    if (q == std::string::npos) {
        out.path = tail.empty() ? "/" : tail;
        out.query.clear();
    } else {
        out.path = tail.substr(0, q);
        out.query = tail.substr(q + 1);
        if (out.path.empty()) out.path = "/";
    }
    if (!out.path.empty() && out.path[0] != '/') out.path = "/" + out.path;
    std::size_t frag = out.path.find('#');
    if (frag != std::string::npos) out.path = out.path.substr(0, frag);
    return true;
}

namespace {

#ifdef _WIN32
struct WsaInit {
    WsaInit() {
        WSADATA d;
        WSAStartup(MAKEWORD(2, 2), &d);
    }
    ~WsaInit() { WSACleanup(); }
};
void net_init() {
    static WsaInit init;
    (void)init;
}
#else
void net_init() {}
#endif

bool set_blocking(int fd, bool blocking) {
#ifdef _WIN32
    u_long mode = blocking ? 0 : 1;
    return ioctlsocket(fd, FIONBIO, &mode) == 0;
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags < 0) return false;
    if (blocking) flags &= ~O_NONBLOCK;
    else flags |= O_NONBLOCK;
    return fcntl(fd, F_SETFL, flags) == 0;
#endif
}

int connect_tcp(const std::string& host, int port, int timeout_ms, std::string& err) {
    net_init();
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(port);
    int rc = getaddrinfo(host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        err = "dns lookup failed for " + host + ": " + gai_strerror(rc);
        return -1;
    }

    int fd = -1;
    std::string last_err = "could not connect to " + host + ":" + port_str;
    for (addrinfo* ai = res; ai != nullptr; ai = ai->ai_next) {
        fd = static_cast<int>(::socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol));
        if (fd < 0) continue;

        set_blocking(fd, false);
        int c = ::connect(fd, ai->ai_addr, static_cast<ap_socklen_t>(ai->ai_addrlen));
        bool connected = (c == 0);
        if (!connected) {
            fd_set wf;
            FD_ZERO(&wf);
            FD_SET(fd, &wf);
            timeval tv;
            tv.tv_sec = timeout_ms / 1000;
            tv.tv_usec = (timeout_ms % 1000) * 1000;
            int sel = select(fd + 1, nullptr, &wf, nullptr, &tv);
            if (sel > 0) {
                int so_err = 0;
                ap_socklen_t len = sizeof(so_err);
                getsockopt(fd, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&so_err), &len);
                connected = (so_err == 0);
                if (!connected) last_err = std::string("connect failed: ") + std::strerror(so_err);
            } else if (sel == 0) {
                last_err = "connect timed out after " + std::to_string(timeout_ms) + "ms";
            } else {
                last_err = "connect select failed";
            }
        }
        if (!connected) {
            AP_CLOSE_SOCKET(fd);
            fd = -1;
            continue;
        }

        set_blocking(fd, true);
#ifdef _WIN32
        DWORD tv_ms = static_cast<DWORD>(timeout_ms);
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, reinterpret_cast<const char*>(&tv_ms), sizeof(tv_ms));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, reinterpret_cast<const char*>(&tv_ms), sizeof(tv_ms));
#else
        timeval tv2;
        tv2.tv_sec = timeout_ms / 1000;
        tv2.tv_usec = (timeout_ms % 1000) * 1000;
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv2, sizeof(tv2));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv2, sizeof(tv2));
#endif
        int one = 1;
        setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, reinterpret_cast<const char*>(&one), sizeof(one));
        break;
    }
    freeaddrinfo(res);
    if (fd < 0) err = last_err;
    return fd;
}

struct Conn {
    int fd = -1;
#ifdef AP_TLS
    SSL* ssl = nullptr;
#endif
};

bool send_all(Conn& c, const std::string& data) {
    std::size_t sent = 0;
    while (sent < data.size()) {
#ifdef AP_TLS
        if (c.ssl != nullptr) {
            int n = SSL_write(c.ssl, data.data() + sent, static_cast<int>(data.size() - sent));
            if (n <= 0) return false;
            sent += static_cast<std::size_t>(n);
            continue;
        }
#endif
        int n = static_cast<int>(::send(c.fd, data.data() + sent, data.size() - sent, 0));
        if (n <= 0) return false;
        sent += static_cast<std::size_t>(n);
    }
    return true;
}

std::string read_all(Conn& c, int timeout_ms) {
    std::string out;
    char buf[8192];
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);
    const std::size_t hard_cap = 4u * 1024u * 1024u;
    while (std::chrono::steady_clock::now() < deadline && out.size() < hard_cap) {
        int n;
#ifdef AP_TLS
        if (c.ssl != nullptr) {
            n = SSL_read(c.ssl, buf, static_cast<int>(sizeof(buf)));
        } else
#endif
        {
            n = static_cast<int>(::recv(c.fd, buf, sizeof(buf), 0));
        }
        if (n <= 0) break;
        out.append(buf, static_cast<std::size_t>(n));
    }
    return out;
}

void close_conn(Conn& c) {
#ifdef AP_TLS
    if (c.ssl != nullptr) {
        SSL_shutdown(c.ssl);
        SSL_free(c.ssl);
        c.ssl = nullptr;
    }
#endif
    if (c.fd >= 0) {
        AP_CLOSE_SOCKET(c.fd);
        c.fd = -1;
    }
}

std::string dechunk(const std::string& body) {
    std::string out;
    std::size_t pos = 0;
    while (pos < body.size()) {
        std::size_t eol = body.find("\r\n", pos);
        if (eol == std::string::npos) break;
        std::string size_line = body.substr(pos, eol - pos);
        std::size_t semi = size_line.find(';');
        if (semi != std::string::npos) size_line = size_line.substr(0, semi);
        unsigned long n = std::strtoul(size_line.c_str(), nullptr, 16);
        pos = eol + 2;
        if (n == 0) break;
        if (pos + n > body.size()) n = body.size() - pos;
        out.append(body, pos, n);
        pos += n + 2;
    }
    return out;
}

bool parse_response(const std::string& raw, Response& r) {
    if (raw.empty()) return false;
    std::size_t head_end = raw.find("\r\n\r\n");
    std::string head;
    std::string body;
    if (head_end == std::string::npos) {
        head = raw;
    } else {
        head = raw.substr(0, head_end);
        body = raw.substr(head_end + 4);
    }

    std::istringstream stream(head);
    std::string line;
    if (!std::getline(stream, line)) return false;
    if (!line.empty() && line.back() == '\r') line.pop_back();
    if (line.rfind("HTTP/", 0) != 0) return false;
    {
        std::istringstream ls(line);
        std::string version;
        ls >> version >> r.status;
        std::getline(ls, r.reason);
        r.reason = str_trim(r.reason);
    }

    while (std::getline(stream, line)) {
        if (!line.empty() && line.back() == '\r') line.pop_back();
        std::size_t colon = line.find(':');
        if (colon == std::string::npos) continue;
        std::string key = str_lower(str_trim(line.substr(0, colon)));
        std::string value = str_trim(line.substr(colon + 1));
        r.headers[key] = value;
    }

    auto te = r.headers.find("transfer-encoding");
    if (te != r.headers.end() && str_lower(te->second).find("chunked") != std::string::npos) {
        r.body = dechunk(body);
    } else {
        auto cl = r.headers.find("content-length");
        if (cl != r.headers.end()) {
            std::size_t want = static_cast<std::size_t>(std::strtoul(cl->second.c_str(), nullptr, 10));
            r.body = body.substr(0, want < body.size() ? want : body.size());
        } else {
            r.body = body;
        }
    }
    return r.status > 0;
}

}  // namespace

Response perform(const Request& req, int timeout_ms) {
    Response r;
    auto started = std::chrono::steady_clock::now();

    Url url;
    std::string err;
    if (!parse_url(req.url, url, err)) {
        r.error = err;
        return r;
    }
    if (url.scheme == "https") {
#ifndef AP_TLS
        r.error = "https target: this build has no TLS support (rebuild with -DUSE_OPENSSL=ON)";
        return r;
#endif
    }

    Conn conn;
    conn.fd = connect_tcp(url.host, url.port, timeout_ms, err);
    if (conn.fd < 0) {
        r.error = err;
        return r;
    }

#ifdef AP_TLS
    SSL_CTX* ctx = nullptr;
    if (url.scheme == "https") {
        static SSL_CTX* shared_ctx = nullptr;
        if (shared_ctx == nullptr) {
            SSL_library_init();
            SSL_load_error_strings();
            shared_ctx = SSL_CTX_new(TLS_client_method());
        }
        ctx = shared_ctx;
        if (ctx == nullptr) {
            close_conn(conn);
            r.error = "could not create TLS context";
            return r;
        }
        conn.ssl = SSL_new(ctx);
        if (conn.ssl == nullptr) {
            close_conn(conn);
            r.error = "could not create TLS session";
            return r;
        }
        SSL_set_tlsext_host_name(conn.ssl, url.host.c_str());
        SSL_set_fd(conn.ssl, conn.fd);
        if (SSL_connect(conn.ssl) != 1) {
            close_conn(conn);
            r.error = "TLS handshake failed";
            return r;
        }
    }
#endif

    std::string target = url.path;
    if (!url.query.empty()) target += "?" + url.query;

    std::ostringstream out;
    out << req.method << " " << target << " HTTP/1.1\r\n";
    out << "Host: " << url.host_header() << "\r\n";
    out << "User-Agent: attack-platform/1.0 (authorized testing)\r\n";
    out << "Accept: */*\r\n";
    out << "Accept-Encoding: identity\r\n";
    out << "Connection: close\r\n";
    for (const auto& h : req.headers) {
        out << h.first << ": " << h.second << "\r\n";
    }
    if (!req.body.empty()) {
        out << "Content-Length: " << req.body.size() << "\r\n";
    }
    out << "\r\n";
    out << req.body;

    if (!send_all(conn, out.str())) {
        close_conn(conn);
        r.error = "failed to send request";
        return r;
    }

    std::string raw = read_all(conn, timeout_ms);
    close_conn(conn);

    if (raw.empty()) {
        r.error = "empty response (connection closed or timed out)";
        return r;
    }
    if (!parse_response(raw, r)) {
        r.error = "malformed HTTP response";
    }
    r.elapsed_ms = static_cast<long>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - started).count());
    return r;
}

}  // namespace ap
