#pragma once
#include <cstdint>
#include <span>
#include <string_view>

#include "netguard/ip.hpp"

namespace netguard {

enum class Proto : std::uint8_t { Other = 0, Icmp = 1, Tcp = 6, Udp = 17, Icmp6 = 58 };

namespace tcpflag {
inline constexpr std::uint8_t FIN = 0x01, SYN = 0x02, RST = 0x04, PSH = 0x08, ACK = 0x10, URG = 0x20;
}

struct Timestamp {
  std::int64_t sec = 0;
  std::int64_t usec = 0;
  [[nodiscard]] double seconds() const { return static_cast<double>(sec) + static_cast<double>(usec) / 1e6; }
};

struct Packet {
  Timestamp ts;
  IpAddr src, dst;
  Proto proto = Proto::Other;
  std::uint16_t sport = 0, dport = 0;
  std::uint8_t tcp_flags = 0;
  std::uint8_t ttl = 0;
  std::uint32_t wire_len = 0;
  std::span<const std::uint8_t> payload;
};

std::string_view proto_name(Proto p);

}  // namespace netguard
