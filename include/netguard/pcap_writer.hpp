#pragma once
// Minimal packet crafting + pcap writing, used by the demo generator, tests and the benchmark.
#include <cstdint>
#include <fstream>
#include <string>
#include <string_view>
#include <vector>

#include "netguard/ip.hpp"
#include "netguard/packet.hpp"

namespace netguard::craft {

using Bytes = std::vector<std::uint8_t>;

inline void put16(Bytes& b, std::uint16_t v) {
  b.push_back(static_cast<std::uint8_t>(v >> 8));
  b.push_back(static_cast<std::uint8_t>(v));
}
inline void put32(Bytes& b, std::uint32_t v) {
  put16(b, static_cast<std::uint16_t>(v >> 16));
  put16(b, static_cast<std::uint16_t>(v));
}
inline void put32le(Bytes& b, std::uint32_t v) {
  for (int i = 0; i < 4; ++i) b.push_back(static_cast<std::uint8_t>(v >> (8 * i)));
}

inline std::uint16_t checksum(const std::uint8_t* d, std::size_t n, std::uint32_t sum = 0) {
  for (std::size_t i = 0; i + 1 < n; i += 2) sum += static_cast<std::uint32_t>((d[i] << 8) | d[i + 1]);
  if (n & 1) sum += static_cast<std::uint32_t>(d[n - 1] << 8);
  while (sum >> 16) sum = (sum & 0xFFFF) + (sum >> 16);
  return static_cast<std::uint16_t>(~sum);
}

struct Endpoint {
  std::string ip;
  std::uint16_t port = 0;
};

// Ethernet + IPv4 + TCP/UDP frame with valid lengths and checksums.
inline Bytes ipv4_frame(Proto proto, const Endpoint& s, const Endpoint& d, std::string_view payload,
                        std::uint8_t tcp_flags = tcpflag::PSH | tcpflag::ACK, std::uint16_t vlan = 0) {
  auto sip = IpAddr::parse(s.ip).value(), dip = IpAddr::parse(d.ip).value();
  Bytes l4;
  if (proto == Proto::Tcp) {
    put16(l4, s.port); put16(l4, d.port); put32(l4, 1000); put32(l4, (tcp_flags & tcpflag::ACK) ? 2000 : 0);
    l4.push_back(0x50); l4.push_back(tcp_flags); put16(l4, 64240); put16(l4, 0); put16(l4, 0);
  } else if (proto == Proto::Udp) {
    put16(l4, s.port); put16(l4, d.port); put16(l4, static_cast<std::uint16_t>(8 + payload.size())); put16(l4, 0);
  } else {  // ICMP echo request
    l4 = {8, 0, 0, 0, 0, 1, 0, 1};
  }
  l4.insert(l4.end(), payload.begin(), payload.end());
  // L4 checksum over the IPv4 pseudo header
  std::uint32_t pseudo = 0;
  for (int i = 0; i < 4; i += 2) {
    pseudo += static_cast<std::uint32_t>((sip.bytes[static_cast<std::size_t>(i)] << 8) | sip.bytes[static_cast<std::size_t>(i) + 1]);
    pseudo += static_cast<std::uint32_t>((dip.bytes[static_cast<std::size_t>(i)] << 8) | dip.bytes[static_cast<std::size_t>(i) + 1]);
  }
  pseudo += static_cast<std::uint32_t>(proto) + static_cast<std::uint32_t>(l4.size());
  std::size_t csum_at = proto == Proto::Tcp ? 16 : proto == Proto::Udp ? 6 : 2;
  auto c = proto == Proto::Icmp ? checksum(l4.data(), l4.size()) : checksum(l4.data(), l4.size(), pseudo);
  l4[csum_at] = static_cast<std::uint8_t>(c >> 8);
  l4[csum_at + 1] = static_cast<std::uint8_t>(c);

  Bytes ip;
  ip.push_back(0x45); ip.push_back(0); put16(ip, static_cast<std::uint16_t>(20 + l4.size())); put16(ip, 0x1234);
  put16(ip, 0x4000); ip.push_back(64); ip.push_back(static_cast<std::uint8_t>(proto)); put16(ip, 0);
  ip.insert(ip.end(), sip.bytes.begin(), sip.bytes.begin() + 4);
  ip.insert(ip.end(), dip.bytes.begin(), dip.bytes.begin() + 4);
  auto ic = checksum(ip.data(), ip.size());
  ip[10] = static_cast<std::uint8_t>(ic >> 8);
  ip[11] = static_cast<std::uint8_t>(ic);

  Bytes eth = {0x02, 0, 0, 0, 0, 2, 0x02, 0, 0, 0, 0, 1};
  if (vlan) { put16(eth, 0x8100); put16(eth, vlan); }
  put16(eth, 0x0800);
  eth.insert(eth.end(), ip.begin(), ip.end());
  eth.insert(eth.end(), l4.begin(), l4.end());
  return eth;
}

inline Bytes dns_query(std::string_view name, std::uint16_t id = 0x1a2b) {
  Bytes b;
  put16(b, id); put16(b, 0x0100); put16(b, 1); put16(b, 0); put16(b, 0); put16(b, 0);
  std::size_t start = 0;
  while (start <= name.size()) {
    auto dot = name.find('.', start);
    if (dot == std::string_view::npos) dot = name.size();
    b.push_back(static_cast<std::uint8_t>(dot - start));
    b.insert(b.end(), name.begin() + static_cast<long>(start), name.begin() + static_cast<long>(dot));
    start = dot + 1;
  }
  b.push_back(0);
  put16(b, 16); put16(b, 1);  // TXT, IN
  return b;
}

class PcapWriter {
 public:
  explicit PcapWriter(const std::string& path) : out_(path, std::ios::binary) {
    Bytes h;
    put32le(h, 0xA1B2C3D4); h.push_back(2); h.push_back(0); h.push_back(4); h.push_back(0);
    put32le(h, 0); put32le(h, 0); put32le(h, 65535); put32le(h, 1);
    write(h);
  }
  void add(double ts, const Bytes& frame) {
    Bytes r;
    auto sec = static_cast<std::uint32_t>(ts);
    put32le(r, sec);
    put32le(r, static_cast<std::uint32_t>((ts - sec) * 1e6));
    put32le(r, static_cast<std::uint32_t>(frame.size()));
    put32le(r, static_cast<std::uint32_t>(frame.size()));
    write(r);
    write(frame);
    ++count_;
  }
  [[nodiscard]] std::size_t count() const { return count_; }
  [[nodiscard]] bool ok() const { return static_cast<bool>(out_); }

 private:
  void write(const Bytes& b) { out_.write(reinterpret_cast<const char*>(b.data()), static_cast<std::streamsize>(b.size())); }
  std::ofstream out_;
  std::size_t count_ = 0;
};

}  // namespace netguard::craft
