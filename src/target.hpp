#pragma once

#include <string>

#include "http.hpp"

namespace ap {

// Returns true when the address is loopback, link-local, private, CGNAT or
// otherwise not a public destination.
bool is_local_address(const std::string& ip);

// Empty string means the target may be probed. Otherwise the reason it is refused.
std::string check_target(const Url& url, bool allow_local);

}  // namespace ap
