#pragma once
#include <cstdint>
#include <unordered_map>

#include "netguard/packet.hpp"

namespace netguard {

struct FlowKey {
  IpAddr a, b;  // normalised: (a, pa) <= (b, pb)
  std::uint16_t pa = 0, pb = 0;
  Proto proto = Proto::Other;
  bool operator==(const FlowKey&) const = default;
  static FlowKey from(const Packet& p);
};

struct FlowKeyHash {
  std::size_t operator()(const FlowKey& k) const noexcept;
};

struct FlowStats {
  Timestamp first, last;
  std::uint64_t packets = 0, bytes = 0;
  std::uint8_t tcp_flags_seen = 0;
};

// Bidirectional flow table with idle-timeout eviction and a hard size cap
// (bounded memory under a flood of spoofed sources).
class FlowTable {
 public:
  FlowTable(std::size_t max_flows = 1'000'000, double idle_timeout_s = 120.0)
      : max_(max_flows), idle_(idle_timeout_s) {}

  const FlowStats& update(const Packet& p);
  [[nodiscard]] std::size_t size() const { return flows_.size(); }
  [[nodiscard]] std::uint64_t total_flows() const { return total_; }
  [[nodiscard]] std::uint64_t evicted() const { return evicted_; }
  void expire(double now);

 private:
  std::unordered_map<FlowKey, FlowStats, FlowKeyHash> flows_;
  std::size_t max_;
  double idle_;
  std::uint64_t total_ = 0, evicted_ = 0, since_sweep_ = 0;
};

}  // namespace netguard
