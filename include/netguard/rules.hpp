#pragma once
// A Snort-compatible subset of the rule language:
//   alert tcp $EXTERNAL_NET any -> $HOME_NET 80 (msg:"..."; flow:to_server; content:"union"; nocase;
//         content:"|27|"; flags:S; dsize:>100; threshold:type limit, track by_src, count 1, seconds 60;
//         classtype:web-application-attack; sid:1000001; rev:1;)
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "netguard/ip.hpp"
#include "netguard/packet.hpp"

namespace netguard {

struct AddrSpec {
  bool any = true;
  bool negated = false;
  std::vector<Cidr> nets;
  [[nodiscard]] bool matches(const IpAddr& ip) const;
};

struct PortSpec {
  bool any = true;
  bool negated = false;
  std::vector<std::pair<std::uint16_t, std::uint16_t>> ranges;
  [[nodiscard]] bool matches(std::uint16_t port) const;
};

struct Content {
  std::vector<std::uint8_t> bytes;  // lower-cased when nocase
  bool nocase = false;
  bool negated = false;
};

enum class Cmp : std::uint8_t { Eq, Lt, Gt };

struct Threshold {
  enum class Type : std::uint8_t { Limit, Threshold, Both } type = Type::Limit;
  bool by_src = true;
  std::uint32_t count = 1;
  std::uint32_t seconds = 60;
};

struct Rule {
  std::string action = "alert";
  Proto proto = Proto::Other;  // Other = "ip" (any)
  AddrSpec src, dst;
  PortSpec sport, dport;
  bool bidirectional = false;
  std::string msg;
  std::string classtype;
  std::uint32_t sid = 0;
  std::uint32_t rev = 1;
  std::uint8_t priority = 3;
  std::vector<Content> contents;
  std::optional<std::uint8_t> flags_exact;  // flags:S → only SYN set (ignoring ECN bits)
  std::optional<std::pair<Cmp, std::uint32_t>> dsize;
  std::optional<Threshold> threshold;
  int line = 0;
};

struct RuleVars {
  std::vector<Cidr> home_net;
};

struct ParseError {
  int line;
  std::string message;
};

struct RuleSet {
  std::vector<Rule> rules;
  std::vector<ParseError> errors;
};

RuleSet parse_rules(std::string_view text, const RuleVars& vars);
std::optional<Rule> parse_rule(std::string_view line, const RuleVars& vars, std::string& error);

}  // namespace netguard
