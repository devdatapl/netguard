#include "netguard/rules.hpp"

#include <algorithm>
#include <cctype>
#include <charconv>
#include <sstream>

namespace netguard {

bool AddrSpec::matches(const IpAddr& ip) const {
  if (any) return true;
  bool hit = std::any_of(nets.begin(), nets.end(), [&](const Cidr& c) { return c.contains(ip); });
  return hit != negated;
}

bool PortSpec::matches(std::uint16_t port) const {
  if (any) return true;
  bool hit = std::any_of(ranges.begin(), ranges.end(),
                         [&](const auto& r) { return port >= r.first && port <= r.second; });
  return hit != negated;
}

namespace {

std::string_view trim(std::string_view s) {
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) s.remove_prefix(1);
  while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) s.remove_suffix(1);
  return s;
}

template <typename T>
bool to_num(std::string_view s, T& out) {
  s = trim(s);
  auto [p, ec] = std::from_chars(s.data(), s.data() + s.size(), out);
  return ec == std::errc{} && p == s.data() + s.size();
}

std::vector<std::string_view> split_list(std::string_view s) {
  std::vector<std::string_view> out;
  std::size_t start = 0;
  for (std::size_t i = 0; i <= s.size(); ++i) {
    if (i == s.size() || s[i] == ',') {
      out.push_back(trim(s.substr(start, i - start)));
      start = i + 1;
    }
  }
  return out;
}

bool parse_addr(std::string_view tok, const RuleVars& vars, AddrSpec& out, std::string& err) {
  out = AddrSpec{};
  if (tok == "any") return true;
  out.any = false;
  if (!tok.empty() && tok.front() == '!') {
    out.negated = true;
    tok.remove_prefix(1);
  }
  if (tok == "$HOME_NET" || tok == "$EXTERNAL_NET") {
    if (vars.home_net.empty()) {
      err = "HOME_NET is not set";
      return false;
    }
    out.nets = vars.home_net;
    if (tok == "$EXTERNAL_NET") out.negated = !out.negated;
    return true;
  }
  if (tok.size() >= 2 && tok.front() == '[' && tok.back() == ']') tok = tok.substr(1, tok.size() - 2);
  for (auto item : split_list(tok)) {
    auto c = Cidr::parse(item);
    if (!c) {
      err = "invalid address '" + std::string(item) + "'";
      return false;
    }
    out.nets.push_back(*c);
  }
  return true;
}

bool parse_port(std::string_view tok, PortSpec& out, std::string& err) {
  out = PortSpec{};
  if (tok == "any") return true;
  out.any = false;
  if (!tok.empty() && tok.front() == '!') {
    out.negated = true;
    tok.remove_prefix(1);
  }
  if (tok.size() >= 2 && tok.front() == '[' && tok.back() == ']') tok = tok.substr(1, tok.size() - 2);
  for (auto item : split_list(tok)) {
    std::uint16_t lo = 0, hi = 65535;
    auto colon = item.find(':');
    bool ok = colon == std::string_view::npos
                  ? (to_num(item, lo) && (hi = lo, true))
                  : ((colon == 0 || to_num(item.substr(0, colon), lo)) &&
                     (colon + 1 == item.size() || to_num(item.substr(colon + 1), hi)));
    if (!ok || lo > hi) {
      err = "invalid port '" + std::string(item) + "'";
      return false;
    }
    out.ranges.emplace_back(lo, hi);
  }
  return true;
}

// Unquote "..." handling \" \\ \; escapes.
bool unquote(std::string_view v, std::string& out, std::string& err) {
  v = trim(v);
  if (v.size() < 2 || v.front() != '"' || v.back() != '"') {
    err = "expected quoted string";
    return false;
  }
  v = v.substr(1, v.size() - 2);
  out.clear();
  for (std::size_t i = 0; i < v.size(); ++i) {
    if (v[i] == '\\' && i + 1 < v.size()) ++i;
    out.push_back(v[i]);
  }
  return true;
}

// content:"abc|0D 0A|def" → bytes
bool parse_content(std::string_view raw, Content& c, std::string& err) {
  raw = trim(raw);
  if (!raw.empty() && raw.front() == '!') {
    c.negated = true;
    raw.remove_prefix(1);
  }
  std::string s;
  if (!unquote(raw, s, err)) return false;
  bool hex = false;
  std::string hexbuf;
  for (char ch : s) {
    if (ch == '|') {
      if (hex) {
        std::istringstream hs(hexbuf);
        std::string byte;
        while (hs >> byte) {
          unsigned v = 0;
          auto [p, ec] = std::from_chars(byte.data(), byte.data() + byte.size(), v, 16);
          if (ec != std::errc{} || p != byte.data() + byte.size() || v > 0xFF) {
            err = "invalid hex byte '" + byte + "'";
            return false;
          }
          c.bytes.push_back(static_cast<std::uint8_t>(v));
        }
        hexbuf.clear();
      }
      hex = !hex;
    } else if (hex) {
      hexbuf.push_back(ch);
    } else {
      c.bytes.push_back(static_cast<std::uint8_t>(ch));
    }
  }
  if (hex) {
    err = "unterminated hex block in content";
    return false;
  }
  if (c.bytes.empty()) {
    err = "empty content";
    return false;
  }
  return true;
}

std::vector<std::string> split_options(std::string_view body, std::string& err) {
  std::vector<std::string> out;
  std::string cur;
  bool quoted = false;
  for (std::size_t i = 0; i < body.size(); ++i) {
    char ch = body[i];
    if (ch == '\\' && i + 1 < body.size()) {
      cur.push_back(ch);
      cur.push_back(body[++i]);
      continue;
    }
    if (ch == '"') quoted = !quoted;
    if (ch == ';' && !quoted) {
      if (!trim(cur).empty()) out.emplace_back(trim(cur));
      cur.clear();
    } else {
      cur.push_back(ch);
    }
  }
  if (quoted) err = "unterminated quote in options";
  if (!trim(cur).empty()) out.emplace_back(trim(cur));
  return out;
}

std::optional<std::uint8_t> parse_flags(std::string_view v) {
  std::uint8_t f = 0;
  for (char ch : trim(v)) {
    switch (ch) {
      case 'F': f |= tcpflag::FIN; break;
      case 'S': f |= tcpflag::SYN; break;
      case 'R': f |= tcpflag::RST; break;
      case 'P': f |= tcpflag::PSH; break;
      case 'A': f |= tcpflag::ACK; break;
      case 'U': f |= tcpflag::URG; break;
      default: return std::nullopt;
    }
  }
  return f;
}

bool parse_threshold(std::string_view v, Threshold& t, std::string& err) {
  for (auto part : split_list(v)) {
    auto sp = part.find(' ');
    if (sp == std::string_view::npos) {
      err = "invalid threshold part '" + std::string(part) + "'";
      return false;
    }
    auto key = part.substr(0, sp), val = trim(part.substr(sp + 1));
    if (key == "type") {
      if (val == "limit") t.type = Threshold::Type::Limit;
      else if (val == "threshold") t.type = Threshold::Type::Threshold;
      else if (val == "both") t.type = Threshold::Type::Both;
      else { err = "unknown threshold type"; return false; }
    } else if (key == "track") {
      t.by_src = val == "by_src";
      if (val != "by_src" && val != "by_dst") { err = "track must be by_src or by_dst"; return false; }
    } else if (key == "count") {
      if (!to_num(val, t.count) || t.count == 0) { err = "invalid threshold count"; return false; }
    } else if (key == "seconds") {
      if (!to_num(val, t.seconds) || t.seconds == 0) { err = "invalid threshold seconds"; return false; }
    } else {
      err = "unknown threshold key '" + std::string(key) + "'";
      return false;
    }
  }
  return true;
}

}  // namespace

std::optional<Rule> parse_rule(std::string_view line, const RuleVars& vars, std::string& err) {
  auto open = line.find('('), close = line.rfind(')');
  if (open == std::string_view::npos || close == std::string_view::npos || close < open) {
    err = "missing option block ( ... )";
    return std::nullopt;
  }
  std::istringstream hs{std::string(line.substr(0, open))};
  std::vector<std::string> h;
  for (std::string t; hs >> t;) h.push_back(t);
  if (h.size() != 7) {
    err = "header must be: action proto src sport -> dst dport";
    return std::nullopt;
  }
  Rule r;
  r.action = h[0];
  if (r.action != "alert") {
    err = "only 'alert' is supported";
    return std::nullopt;
  }
  if (h[1] == "tcp") r.proto = Proto::Tcp;
  else if (h[1] == "udp") r.proto = Proto::Udp;
  else if (h[1] == "icmp") r.proto = Proto::Icmp;
  else if (h[1] == "ip") r.proto = Proto::Other;
  else { err = "unknown protocol '" + h[1] + "'"; return std::nullopt; }
  if (h[4] != "->" && h[4] != "<>") { err = "direction must be -> or <>"; return std::nullopt; }
  r.bidirectional = h[4] == "<>";
  if (!parse_addr(h[2], vars, r.src, err) || !parse_port(h[3], r.sport, err) ||
      !parse_addr(h[5], vars, r.dst, err) || !parse_port(h[6], r.dport, err))
    return std::nullopt;

  auto opts = split_options(line.substr(open + 1, close - open - 1), err);
  if (!err.empty()) return std::nullopt;
  bool pending_nocase_target = false;
  for (const auto& o : opts) {
    auto colon = o.find(':');
    std::string_view key = trim(std::string_view(o).substr(0, colon));
    std::string_view val = colon == std::string::npos ? "" : trim(std::string_view(o).substr(colon + 1));
    if (key == "msg") {
      if (!unquote(val, r.msg, err)) return std::nullopt;
    } else if (key == "content") {
      Content c;
      if (!parse_content(val, c, err)) return std::nullopt;
      r.contents.push_back(std::move(c));
      pending_nocase_target = true;
    } else if (key == "nocase") {
      if (!pending_nocase_target) { err = "nocase without preceding content"; return std::nullopt; }
      auto& c = r.contents.back();
      c.nocase = true;
      std::transform(c.bytes.begin(), c.bytes.end(), c.bytes.begin(),
                     [](std::uint8_t b) { return static_cast<std::uint8_t>(std::tolower(b)); });
    } else if (key == "sid") {
      if (!to_num(val, r.sid) || r.sid == 0) { err = "invalid sid"; return std::nullopt; }
    } else if (key == "rev") {
      if (!to_num(val, r.rev)) { err = "invalid rev"; return std::nullopt; }
    } else if (key == "priority") {
      if (!to_num(val, r.priority)) { err = "invalid priority"; return std::nullopt; }
    } else if (key == "classtype") {
      r.classtype = std::string(val);
    } else if (key == "flags") {
      r.flags_exact = parse_flags(val);
      if (!r.flags_exact) { err = "invalid flags '" + std::string(val) + "'"; return std::nullopt; }
    } else if (key == "dsize") {
      Cmp cmp = Cmp::Eq;
      if (!val.empty() && (val.front() == '<' || val.front() == '>')) {
        cmp = val.front() == '<' ? Cmp::Lt : Cmp::Gt;
        val.remove_prefix(1);
      }
      std::uint32_t n = 0;
      if (!to_num(val, n)) { err = "invalid dsize"; return std::nullopt; }
      r.dsize = {cmp, n};
    } else if (key == "threshold" || key == "detection_filter") {
      Threshold t;
      if (!parse_threshold(val, t, err)) return std::nullopt;
      r.threshold = t;
    } else if (key == "flow" || key == "reference" || key == "metadata") {
      // accepted for compatibility, not evaluated
    } else {
      err = "unsupported option '" + std::string(key) + "'";
      return std::nullopt;
    }
  }
  if (r.sid == 0) { err = "rule needs a sid"; return std::nullopt; }
  if (r.msg.empty()) { err = "rule needs a msg"; return std::nullopt; }
  return r;
}

RuleSet parse_rules(std::string_view text, const RuleVars& vars) {
  RuleSet set;
  int lineno = 0;
  std::size_t start = 0;
  while (start <= text.size()) {
    auto end = text.find('\n', start);
    if (end == std::string_view::npos) end = text.size();
    auto line = trim(text.substr(start, end - start));
    ++lineno;
    start = end + 1;
    if (line.empty() || line.front() == '#') {
      if (end == text.size()) break;
      continue;
    }
    std::string err;
    if (auto r = parse_rule(line, vars, err)) {
      r->line = lineno;
      bool dup = std::any_of(set.rules.begin(), set.rules.end(), [&](const Rule& x) { return x.sid == r->sid; });
      if (dup) set.errors.push_back({lineno, "duplicate sid " + std::to_string(r->sid)});
      else set.rules.push_back(std::move(*r));
    } else {
      set.errors.push_back({lineno, err});
    }
    if (end == text.size()) break;
  }
  return set;
}

}  // namespace netguard
