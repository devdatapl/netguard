#pragma once
#include <cstdint>
#include <span>
#include <string_view>

#include "netguard/packet.hpp"
#include "netguard/pcap_reader.hpp"

namespace netguard {

enum class DecodeStatus : std::uint8_t {
  Ok,
  Truncated,       // header shorter than its length fields claim
  Malformed,       // impossible field values (IHL < 5, TCP offset < 5, ...)
  Unsupported,     // ARP, unknown ethertype or link type
  Fragment,        // non-first IPv4 fragment: no L4 header to decode
};

std::string_view status_name(DecodeStatus s);

// Decodes link → IP → TCP/UDP/ICMP into `out`. `out.payload` points into `data`.
DecodeStatus decode(std::uint32_t linktype, std::span<const std::uint8_t> data, Packet& out);

}  // namespace netguard
