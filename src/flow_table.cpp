#include "netguard/flow_table.hpp"

#include <tuple>

namespace netguard {

FlowKey FlowKey::from(const Packet& p) {
  FlowKey k;
  k.proto = p.proto;
  if (std::tie(p.src, p.sport) <= std::tie(p.dst, p.dport)) {
    k.a = p.src; k.pa = p.sport; k.b = p.dst; k.pb = p.dport;
  } else {
    k.a = p.dst; k.pa = p.dport; k.b = p.src; k.pb = p.sport;
  }
  return k;
}

std::size_t FlowKeyHash::operator()(const FlowKey& k) const noexcept {
  IpAddrHash h;
  std::size_t x = h(k.a) * 31 + h(k.b);
  x = x * 31 + (std::size_t{k.pa} << 16 | k.pb);
  return x * 31 + static_cast<std::size_t>(k.proto);
}

const FlowStats& FlowTable::update(const Packet& p) {
  if (++since_sweep_ >= 65536 || flows_.size() >= max_) {
    expire(p.ts.seconds());
    since_sweep_ = 0;
  }
  auto key = FlowKey::from(p);
  auto [it, inserted] = flows_.try_emplace(key);
  if (inserted) {
    ++total_;
    it->second.first = p.ts;
  }
  auto& s = it->second;
  s.last = p.ts;
  ++s.packets;
  s.bytes += p.wire_len;
  s.tcp_flags_seen |= p.tcp_flags;
  return s;
}

void FlowTable::expire(double now) {
  for (auto it = flows_.begin(); it != flows_.end();) {
    if (now - it->second.last.seconds() > idle_) {
      it = flows_.erase(it);
      ++evicted_;
    } else {
      ++it;
    }
  }
  // Still over the cap (e.g. SYN flood within the timeout): drop arbitrary flows to stay bounded.
  while (flows_.size() >= max_ && !flows_.empty()) {
    flows_.erase(flows_.begin());
    ++evicted_;
  }
}

}  // namespace netguard
