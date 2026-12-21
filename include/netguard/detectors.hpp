#pragma once
// Behavioural detectors for attacks that signatures cannot see in a single packet.
#include <optional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "netguard/alert.hpp"
#include "netguard/packet.hpp"

namespace netguard {

// Horizontal/vertical scan: one source sends SYNs (or UDP probes) to many distinct
// (destination, port) pairs within a time window.
class PortScanDetector {
 public:
  PortScanDetector(std::size_t distinct_targets = 25, double window_s = 10.0)
      : threshold_(distinct_targets), window_(window_s) {}
  std::optional<Alert> observe(const Packet& p);

 private:
  struct State {
    double window_start = 0;
    std::unordered_set<std::uint64_t> targets;
    bool alerted = false;
  };
  std::unordered_map<IpAddr, State, IpAddrHash> by_src_;
  std::size_t threshold_;
  double window_;
};

struct DnsQuestion {
  std::vector<std::string> labels;
  std::uint16_t qtype = 0;
};
std::optional<DnsQuestion> parse_dns_question(std::span<const std::uint8_t> payload);
double shannon_entropy(std::string_view s);

// DNS tunnelling / exfiltration: data encoded into long, high-entropy subdomain labels.
class DnsTunnelDetector {
 public:
  std::optional<Alert> observe(const Packet& p);

 private:
  std::unordered_map<std::string, double> last_alert_;  // src|base-domain → time
};

}  // namespace netguard
