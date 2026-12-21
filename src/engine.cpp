#include "netguard/engine.hpp"

#include <algorithm>
#include <cctype>

#include "netguard/decoder.hpp"

namespace netguard {

namespace {
bool contains(std::span<const std::uint8_t> hay, const std::vector<std::uint8_t>& needle) {
  return std::search(hay.begin(), hay.end(), needle.begin(), needle.end()) != hay.end();
}
}  // namespace

Engine::Engine(std::vector<Rule> rules, EngineConfig cfg, Sink sink)
    : rules_(std::move(rules)),
      cfg_(cfg),
      sink_(std::move(sink)),
      portscan_(cfg.portscan_targets, cfg.portscan_window_s) {
  positive_contents_.assign(rules_.size(), 0);
  content_stamp_.resize(rules_.size());
  for (std::size_t ri = 0; ri < rules_.size(); ++ri) {
    const auto& r = rules_[ri];
    content_stamp_[ri].assign(r.contents.size(), 0);
    for (std::size_t ci = 0; ci < r.contents.size(); ++ci) {
      const auto& c = r.contents[ci];
      if (c.negated) continue;
      ++positive_contents_[ri];
      if (c.nocase) {
        nocase_.add(c.bytes);
        nocase_refs_.push_back({ri, ci});
      } else {
        exact_.add(c.bytes);
        exact_refs_.push_back({ri, ci});
      }
    }
    if (positive_contents_[ri] == 0) always_check_.push_back(ri);
  }
  exact_.build();
  nocase_.build();
  rule_stamp_.assign(rules_.size(), 0);
  rule_hits_.assign(rules_.size(), 0);
}

void Engine::process(std::uint32_t linktype, const Timestamp& ts, std::span<const std::uint8_t> frame) {
  Packet p;
  p.ts = ts;
  auto st = decode(linktype, frame, p);
  if (st != DecodeStatus::Ok) {
    ++stats_.decode_errors[std::string(status_name(st))];
    return;
  }
  inspect(p);
}

bool Engine::header_matches(const Rule& r, const Packet& p) const {
  if (r.proto != Proto::Other && r.proto != p.proto) return false;
  auto fwd = r.src.matches(p.src) && r.sport.matches(p.sport) && r.dst.matches(p.dst) && r.dport.matches(p.dport);
  if (fwd) return true;
  return r.bidirectional && r.src.matches(p.dst) && r.sport.matches(p.dport) && r.dst.matches(p.src) &&
         r.dport.matches(p.sport);
}

bool Engine::options_match(const Rule& r, const Packet& p) const {
  if (r.flags_exact) {
    constexpr std::uint8_t kIgnore = 0xC0;  // ECN/CWR bits
    if ((p.tcp_flags & static_cast<std::uint8_t>(~kIgnore)) != *r.flags_exact) return false;
  }
  if (r.dsize) {
    auto n = p.payload.size();
    auto [cmp, v] = *r.dsize;
    if ((cmp == Cmp::Eq && n != v) || (cmp == Cmp::Lt && n >= v) || (cmp == Cmp::Gt && n <= v)) return false;
  }
  for (const auto& c : r.contents) {
    if (!c.negated) continue;  // positive contents were confirmed by the automaton
    std::span<const std::uint8_t> hay = c.nocase ? std::span<const std::uint8_t>(lower_) : p.payload;
    if (contains(hay, c.bytes)) return false;
  }
  return true;
}

bool Engine::threshold_allows(const Rule& r, const Packet& p) {
  if (!r.threshold) return true;
  const auto& t = *r.threshold;
  std::string key = std::to_string(r.sid) + "|" + (t.by_src ? p.src : p.dst).to_string();
  auto& s = thresholds_[key];
  double now = p.ts.seconds();
  if (s.count == 0 || now - s.start > t.seconds) s = ThresholdState{now, 0, 0};
  ++s.count;
  switch (t.type) {
    case Threshold::Type::Limit:  // first `count` events per window
      return s.count <= t.count;
    case Threshold::Type::Threshold:  // every `count`-th event
      return s.count % t.count == 0;
    case Threshold::Type::Both:  // once per window, after `count` events
      if (s.count >= t.count && s.fired == 0) {
        s.fired = 1;
        return true;
      }
      return false;
  }
  return true;
}

void Engine::emit(const Alert& a) {
  ++stats_.alerts;
  ++stats_.alerts_by_sid[a.sid];
  sink_(a);
}

void Engine::emit(const Rule& r, const Packet& p) {
  Alert a;
  a.ts = p.ts;
  a.detector = "signature";
  a.sid = r.sid;
  a.rev = r.rev;
  a.msg = r.msg;
  a.classtype = r.classtype;
  a.priority = r.priority;
  a.src = p.src;
  a.dst = p.dst;
  a.sport = p.sport;
  a.dport = p.dport;
  a.proto = p.proto;
  emit(a);
}

void Engine::inspect(const Packet& p) {
  ++stats_.packets;
  stats_.bytes += p.wire_len;
  flows_.update(p);

  if (++generation_ == 0) {  // wrapped: reset stamps
    std::fill(rule_stamp_.begin(), rule_stamp_.end(), 0);
    for (auto& v : content_stamp_) std::fill(v.begin(), v.end(), 0);
    generation_ = 1;
  }
  lower_.assign(p.payload.begin(), p.payload.end());
  std::transform(lower_.begin(), lower_.end(), lower_.begin(),
                 [](std::uint8_t b) { return static_cast<std::uint8_t>(std::tolower(b)); });

  std::vector<std::size_t> candidates;
  auto on_hit = [&](const std::vector<PatternRef>& refs) {
    return [&](std::size_t id, std::size_t) {
      auto [ri, ci] = refs[id];
      if (content_stamp_[ri][ci] == generation_) return;  // count each content once
      content_stamp_[ri][ci] = generation_;
      if (rule_stamp_[ri] != generation_) {
        rule_stamp_[ri] = generation_;
        rule_hits_[ri] = 0;
      }
      if (++rule_hits_[ri] == positive_contents_[ri]) candidates.push_back(ri);
    };
  };
  if (!p.payload.empty()) {
    if (exact_.pattern_count()) exact_.scan(p.payload, on_hit(exact_refs_));
    if (nocase_.pattern_count()) nocase_.scan(lower_, on_hit(nocase_refs_));
  }
  candidates.insert(candidates.end(), always_check_.begin(), always_check_.end());
  std::sort(candidates.begin(), candidates.end());  // deterministic order = rule file order

  for (std::size_t ri : candidates) {
    const auto& r = rules_[ri];
    ++stats_.rule_evaluations;
    if (header_matches(r, p) && options_match(r, p) && threshold_allows(r, p)) emit(r, p);
  }

  if (cfg_.portscan)
    if (auto a = portscan_.observe(p)) emit(*a);
  if (cfg_.dns_tunnel)
    if (auto a = dns_.observe(p)) emit(*a);
}

}  // namespace netguard
