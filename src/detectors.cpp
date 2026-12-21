#include "netguard/detectors.hpp"

#include <array>
#include <cmath>

#include "netguard/bytes.hpp"

namespace netguard {

std::optional<Alert> PortScanDetector::observe(const Packet& p) {
  bool probe = (p.proto == Proto::Tcp && (p.tcp_flags & tcpflag::SYN) && !(p.tcp_flags & tcpflag::ACK)) ||
               (p.proto == Proto::Udp && p.payload.empty());
  if (!probe) return std::nullopt;
  double now = p.ts.seconds();
  auto& st = by_src_[p.src];
  if (now - st.window_start > window_) {
    st = State{};
    st.window_start = now;
  }
  IpAddrHash h;
  st.targets.insert((static_cast<std::uint64_t>(h(p.dst)) << 16) ^ p.dport);
  if (st.alerted || st.targets.size() < threshold_) return std::nullopt;
  st.alerted = true;
  Alert a;
  a.ts = p.ts;
  a.detector = "portscan";
  a.sid = 9000001;
  a.rev = 1;
  a.msg = "NETGUARD port scan detected";
  a.classtype = "attempted-recon";
  a.priority = 2;
  a.src = p.src;
  a.dst = p.dst;
  a.proto = p.proto;
  a.detail = std::to_string(st.targets.size()) + " distinct targets within " +
             std::to_string(static_cast<int>(window_)) + "s";
  return a;
}

std::optional<DnsQuestion> parse_dns_question(std::span<const std::uint8_t> payload) {
  ByteReader r(payload);
  r.skip(2);                      // id
  std::uint16_t flags = r.be16();
  std::uint16_t qd = r.be16();
  r.skip(6);
  if (!r.ok() || (flags & 0x8000) || qd == 0) return std::nullopt;  // responses ignored
  DnsQuestion q;
  std::size_t total = 0;
  while (true) {
    std::uint8_t len = r.u8();
    if (!r.ok() || (len & 0xC0)) return std::nullopt;  // compression not valid in queries
    if (len == 0) break;
    auto label = r.bytes(len);
    if (!r.ok()) return std::nullopt;
    total += len + 1U;
    if (total > 255 || q.labels.size() > 127) return std::nullopt;
    q.labels.emplace_back(label.begin(), label.end());
  }
  q.qtype = r.be16();
  if (!r.ok() || q.labels.empty()) return std::nullopt;
  return q;
}

double shannon_entropy(std::string_view s) {
  if (s.empty()) return 0;
  std::array<std::size_t, 256> freq{};
  for (char c : s) ++freq[static_cast<unsigned char>(c)];
  double h = 0, n = static_cast<double>(s.size());
  for (auto f : freq) {
    if (f == 0) continue;
    double pr = static_cast<double>(f) / n;
    h -= pr * std::log2(pr);
  }
  return h;
}

std::optional<Alert> DnsTunnelDetector::observe(const Packet& p) {
  if (p.proto != Proto::Udp || p.dport != 53) return std::nullopt;
  auto q = parse_dns_question(p.payload);
  if (!q || q->labels.size() < 3) return std::nullopt;
  std::string sub, base = q->labels[q->labels.size() - 2] + "." + q->labels.back();
  std::size_t longest = 0;
  for (std::size_t i = 0; i + 2 < q->labels.size(); ++i) {
    sub += q->labels[i];
    longest = std::max(longest, q->labels[i].size());
  }
  double ent = shannon_entropy(sub);
  bool suspicious = longest >= 40 || (sub.size() >= 30 && ent >= 4.0);
  if (!suspicious) return std::nullopt;
  std::string key = p.src.to_string() + "|" + base;
  double now = p.ts.seconds();
  if (auto it = last_alert_.find(key); it != last_alert_.end() && now - it->second < 60) return std::nullopt;
  last_alert_[key] = now;
  Alert a;
  a.ts = p.ts;
  a.detector = "dns_tunnel";
  a.sid = 9000002;
  a.rev = 1;
  a.msg = "NETGUARD possible DNS tunnelling to " + base;
  a.classtype = "policy-violation";
  a.priority = 1;
  a.src = p.src;
  a.dst = p.dst;
  a.sport = p.sport;
  a.dport = p.dport;
  a.proto = p.proto;
  char buf[96];
  std::snprintf(buf, sizeof buf, "subdomain length %zu, longest label %zu, entropy %.2f bits/char", sub.size(),
                longest, ent);
  a.detail = buf;
  return a;
}

}  // namespace netguard
