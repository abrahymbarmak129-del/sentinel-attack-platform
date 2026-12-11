#include "target.hpp"

#include <cstring>

#include "util.hpp"

#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>
#endif

namespace ap {

namespace {

bool ipv4_is_local(unsigned int a) {
    unsigned int b0 = (a >> 24) & 0xFF;
    unsigned int b1 = (a >> 16) & 0xFF;
    if (b0 == 0) return true;                              // 0.0.0.0/8
    if (b0 == 10) return true;                             // 10/8
    if (b0 == 127) return true;                            // loopback
    if (b0 == 169 && b1 == 254) return true;               // link-local
    if (b0 == 172 && b1 >= 16 && b1 <= 31) return true;    // 172.16/12
    if (b0 == 192 && b1 == 168) return true;               // 192.168/16
    if (b0 == 100 && b1 >= 64 && b1 <= 127) return true;   // CGNAT 100.64/10
    if (b0 == 198 && (b1 == 18 || b1 == 19)) return true;  // benchmarking
    if (b0 >= 224) return true;                            // multicast, reserved, broadcast
    return false;
}

bool ipv6_is_local(const unsigned char* b) {
    bool all_zero_prefix = true;
    for (int i = 0; i < 15; ++i) {
        if (b[i] != 0) {
            all_zero_prefix = false;
            break;
        }
    }
    if (all_zero_prefix && (b[15] == 0 || b[15] == 1)) return true;  // :: and ::1
    if ((b[0] & 0xFE) == 0xFC) return true;                          // fc00::/7 unique local
    if (b[0] == 0xFE && (b[1] & 0xC0) == 0x80) return true;          // fe80::/10 link local
    if (b[0] == 0xFF) return true;                                   // multicast
    // IPv4-mapped ::ffff:a.b.c.d
    bool mapped = true;
    for (int i = 0; i < 10; ++i) {
        if (b[i] != 0) {
            mapped = false;
            break;
        }
    }
    if (mapped && b[10] == 0xFF && b[11] == 0xFF) {
        unsigned int v4 = (static_cast<unsigned int>(b[12]) << 24) |
                          (static_cast<unsigned int>(b[13]) << 16) |
                          (static_cast<unsigned int>(b[14]) << 8) |
                          static_cast<unsigned int>(b[15]);
        return ipv4_is_local(v4);
    }
    return false;
}

}  // namespace

bool is_local_address(const std::string& ip) {
    std::string s = str_trim(ip);
    std::size_t zone = s.find('%');
    if (zone != std::string::npos) s = s.substr(0, zone);

    if (s.find(':') == std::string::npos) {
        in_addr a{};
        if (inet_pton(AF_INET, s.c_str(), &a) != 1) return false;
        unsigned int v = ntohl(a.s_addr);
        return ipv4_is_local(v);
    }
    in6_addr a6{};
    if (inet_pton(AF_INET6, s.c_str(), &a6) != 1) return false;
    return ipv6_is_local(a6.s6_addr);
}

std::string check_target(const Url& url, bool allow_local) {
    if (url.scheme != "http" && url.scheme != "https") {
        return "unsupported scheme '" + url.scheme + "': only http and https targets are allowed";
    }
    if (url.host.empty()) return "target has no host";

    std::string host = str_lower(url.host);
    bool literal_local = (host == "localhost" || host == "localhost.localdomain" ||
                          host == "ip6-localhost" || host == "ip6-loopback");
    if (literal_local && !allow_local) {
        return "target '" + url.host + "' is a loopback name; pass --allow-local to test it anyway";
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    std::string port_str = std::to_string(url.port);
    int rc = getaddrinfo(url.host.c_str(), port_str.c_str(), &hints, &res);
    if (rc != 0 || res == nullptr) {
        return "could not resolve host '" + url.host + "': " + gai_strerror(rc);
    }

    std::string local_hit;
    for (addrinfo* ai = res; ai != nullptr && local_hit.empty(); ai = ai->ai_next) {
        char buf[64] = {0};
        if (ai->ai_family == AF_INET) {
            auto* sin = reinterpret_cast<sockaddr_in*>(ai->ai_addr);
            inet_ntop(AF_INET, &sin->sin_addr, buf, sizeof(buf));
        } else if (ai->ai_family == AF_INET6) {
            auto* sin6 = reinterpret_cast<sockaddr_in6*>(ai->ai_addr);
            inet_ntop(AF_INET6, &sin6->sin6_addr, buf, sizeof(buf));
        } else {
            continue;
        }
        if (is_local_address(buf)) local_hit = buf;
    }
    freeaddrinfo(res);

    if (!local_hit.empty() && !allow_local) {
        return "target resolves to a loopback or private address (" + local_hit +
               "); pass --allow-local to test it anyway";
    }
    return std::string();
}

}  // namespace ap
