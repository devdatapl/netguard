#pragma once
#include <cstdint>
#include <string>

#include "netguard/packet.hpp"

namespace netguard {

struct Alert {
  Timestamp ts;
  std::string detector;  // "signature", "portscan", "dns_tunnel"
  std::uint32_t sid = 0;
  std::uint32_t rev = 0;
  std::string msg;
  std::string classtype;
  std::uint8_t priority = 3;
  IpAddr src, dst;
  std::uint16_t sport = 0, dport = 0;
  Proto proto = Proto::Other;
  std::string detail;
};

std::string to_json(const Alert& a);
std::string json_escape(std::string_view s);
std::string iso8601(const Timestamp& ts);

}  // namespace netguard
