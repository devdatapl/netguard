#pragma once
#include <functional>
#include <map>
#include <unordered_map>
#include <vector>

#include "netguard/aho_corasick.hpp"
#include "netguard/alert.hpp"
#include "netguard/detectors.hpp"
#include "netguard/flow_table.hpp"
#include "netguard/rules.hpp"

namespace netguard {

struct EngineStats {
  std::uint64_t packets = 0, bytes = 0, alerts = 0, rule_evaluations = 0;
  std::map<std::string, std::uint64_t> decode_errors;
  std::map<std::uint32_t, std::uint64_t> alerts_by_sid;
};

struct EngineConfig {
  bool portscan = true;
  bool dns_tunnel = true;
  std::size_t portscan_targets = 25;
  double portscan_window_s = 10.0;
};

class Engine {
 public:
  using Sink = std::function<void(const Alert&)>;
  Engine(std::vector<Rule> rules, EngineConfig cfg, Sink sink);

  void process(std::uint32_t linktype, const Timestamp& ts, std::span<const std::uint8_t> frame);
  void inspect(const Packet& p);  // for already decoded packets
  [[nodiscard]] const EngineStats& stats() const { return stats_; }
  [[nodiscard]] const FlowTable& flows() const { return flows_; }

 private:
  struct PatternRef {
    std::size_t rule, content;
  };
  bool header_matches(const Rule& r, const Packet& p) const;
  bool options_match(const Rule& r, const Packet& p) const;
  bool threshold_allows(const Rule& r, const Packet& p);
  void emit(const Rule& r, const Packet& p);
  void emit(const Alert& a);

  std::vector<Rule> rules_;
  EngineConfig cfg_;
  Sink sink_;
  AhoCorasick exact_, nocase_;
  std::vector<PatternRef> exact_refs_, nocase_refs_;
  std::vector<std::size_t> positive_contents_;  // per rule
  std::vector<std::size_t> always_check_;       // rules without positive content
  // per-packet scratch (generation stamps avoid clearing large arrays)
  std::vector<std::uint32_t> rule_stamp_, rule_hits_;
  std::vector<std::vector<std::uint32_t>> content_stamp_;
  std::uint32_t generation_ = 0;
  std::vector<std::uint8_t> lower_;
  struct ThresholdState {
    double start = 0;
    std::uint32_t count = 0, fired = 0;
  };
  std::unordered_map<std::string, ThresholdState> thresholds_;
  FlowTable flows_;
  PortScanDetector portscan_;
  DnsTunnelDetector dns_;
  EngineStats stats_;
};

}  // namespace netguard
