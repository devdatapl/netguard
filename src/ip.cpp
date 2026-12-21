#include "netguard/ip.hpp"

#include <arpa/inet.h>

#include <charconv>
#include <cstring>

namespace netguard {

IpAddr IpAddr::v4(std::uint32_t h) {
  IpAddr a;
  a.bytes[0] = static_cast<std::uint8_t>(h >> 24);
  a.bytes[1] = static_cast<std::uint8_t>(h >> 16);
  a.bytes[2] = static_cast<std::uint8_t>(h >> 8);
  a.bytes[3] = static_cast<std::uint8_t>(h);
  return a;
}

std::optional<IpAddr> IpAddr::parse(std::string_view text) {
  std::string s(text);
  IpAddr a;
  if (inet_pton(AF_INET, s.c_str(), a.bytes.data()) == 1) return a;
  if (inet_pton(AF_INET6, s.c_str(), a.bytes.data()) == 1) {
    a.v6 = true;
    return a;
  }
  return std::nullopt;
}

std::string IpAddr::to_string() const {
  char buf[INET6_ADDRSTRLEN] = {};
  inet_ntop(v6 ? AF_INET6 : AF_INET, bytes.data(), buf, sizeof buf);
  return buf;
}

std::optional<Cidr> Cidr::parse(std::string_view text) {
  auto slash = text.find('/');
  auto ip = IpAddr::parse(text.substr(0, slash));
  if (!ip) return std::nullopt;
  unsigned max = ip->v6 ? 128U : 32U;
  unsigned prefix = max;
  if (slash != std::string_view::npos) {
    auto p = text.substr(slash + 1);
    auto [ptr, ec] = std::from_chars(p.data(), p.data() + p.size(), prefix);
    if (ec != std::errc{} || ptr != p.data() + p.size() || prefix > max) return std::nullopt;
  }
  return Cidr{*ip, prefix};
}

bool Cidr::contains(const IpAddr& ip) const {
  if (ip.v6 != base.v6) return false;
  unsigned full = prefix / 8, bits = prefix % 8;
  if (std::memcmp(ip.bytes.data(), base.bytes.data(), full) != 0) return false;
  if (bits == 0) return true;
  auto mask = static_cast<std::uint8_t>(0xFF << (8 - bits));
  return (ip.bytes[full] & mask) == (base.bytes[full] & mask);
}

std::size_t IpAddrHash::operator()(const IpAddr& ip) const noexcept {
  std::size_t h = ip.v6 ? 1469598103934665603ULL : 7809847782465536322ULL;
  for (std::size_t i = 0; i < ip.length(); ++i) h = (h ^ ip.bytes[i]) * 1099511628211ULL;
  return h;
}

}  // namespace netguard
