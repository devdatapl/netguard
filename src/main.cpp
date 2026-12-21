// netguard: offline network intrusion detection for pcap files.
#include <chrono>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "netguard/engine.hpp"
#include "netguard/pcap_reader.hpp"

using namespace netguard;

namespace {

void usage() {
  std::cerr << "usage: netguard -r capture.pcap -R rules.rules [options]\n"
               "  -r FILE           pcap file to analyse (libpcap format, Ethernet or raw IP)\n"
               "  -R FILE           rule file (Snort subset); may be repeated\n"
               "  --home-net LIST   comma-separated CIDRs for $HOME_NET (default 10.0.0.0/8,192.168.0.0/16,172.16.0.0/12)\n"
               "  -o FILE           write alerts as JSON lines (default: stdout)\n"
               "  --check-rules     only parse rules and report errors\n"
               "  --no-portscan     disable the port-scan detector\n"
               "  --no-dns-tunnel   disable the DNS tunnelling detector\n"
               "  --scan-targets N  distinct targets that count as a port scan (default 25)\n";
}

bool read_file(const std::string& path, std::string& out) {
  std::ifstream in(path);
  if (!in) return false;
  std::ostringstream ss;
  ss << in.rdbuf();
  out = ss.str();
  return true;
}

}  // namespace

int main(int argc, char** argv) {
  std::string pcap, out_path, home = "10.0.0.0/8,192.168.0.0/16,172.16.0.0/12";
  std::vector<std::string> rule_files;
  bool check_only = false;
  EngineConfig cfg;
  for (int i = 1; i < argc; ++i) {
    std::string a = argv[i];
    auto value = [&]() -> std::string {
      if (i + 1 >= argc) {
        std::cerr << "missing value for " << a << "\n";
        std::exit(1);
      }
      return argv[++i];
    };
    if (a == "-r") pcap = value();
    else if (a == "-R") rule_files.push_back(value());
    else if (a == "-o") out_path = value();
    else if (a == "--home-net") home = value();
    else if (a == "--check-rules") check_only = true;
    else if (a == "--no-portscan") cfg.portscan = false;
    else if (a == "--no-dns-tunnel") cfg.dns_tunnel = false;
    else if (a == "--scan-targets") cfg.portscan_targets = std::stoul(value());
    else if (a == "-h" || a == "--help") { usage(); return 0; }
    else { std::cerr << "unknown argument " << a << "\n"; usage(); return 1; }
  }
  if (rule_files.empty() || (pcap.empty() && !check_only)) {
    usage();
    return 1;
  }

  RuleVars vars;
  std::stringstream hs(home);
  for (std::string item; std::getline(hs, item, ',');) {
    auto c = Cidr::parse(item);
    if (!c) {
      std::cerr << "invalid --home-net entry: " << item << "\n";
      return 1;
    }
    vars.home_net.push_back(*c);
  }

  std::vector<Rule> rules;
  int errors = 0;
  for (const auto& f : rule_files) {
    std::string text;
    if (!read_file(f, text)) {
      std::cerr << "cannot read " << f << "\n";
      return 1;
    }
    auto set = parse_rules(text, vars);
    for (const auto& e : set.errors) {
      std::cerr << f << ":" << e.line << ": " << e.message << "\n";
      ++errors;
    }
    for (auto& r : set.rules) rules.push_back(std::move(r));
  }
  std::cerr << "loaded " << rules.size() << " rules, " << errors << " errors\n";
  if (check_only) return errors ? 2 : 0;

  PcapReader reader;
  std::string err;
  if (!reader.open(pcap, err)) {
    std::cerr << "error: " << err << "\n";
    return 1;
  }

  std::ofstream file;
  std::ostream* out = &std::cout;
  if (!out_path.empty()) {
    file.open(out_path);
    if (!file) {
      std::cerr << "cannot write " << out_path << "\n";
      return 1;
    }
    out = &file;
  }

  Engine engine(std::move(rules), cfg, [&](const Alert& a) { *out << to_json(a) << '\n'; });
  auto t0 = std::chrono::steady_clock::now();
  RawFrame frame;
  while (reader.next(frame)) engine.process(reader.linktype(), frame.ts, frame.data);
  double secs = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
  if (!reader.error().empty()) std::cerr << "warning: stopped early: " << reader.error() << "\n";

  const auto& s = engine.stats();
  std::fprintf(stderr, "packets %llu  bytes %llu  flows %llu  alerts %llu  time %.3fs  (%.0f pkt/s)\n",
               static_cast<unsigned long long>(s.packets), static_cast<unsigned long long>(s.bytes),
               static_cast<unsigned long long>(engine.flows().total_flows()),
               static_cast<unsigned long long>(s.alerts), secs,
               secs > 0 ? static_cast<double>(s.packets) / secs : 0.0);
  for (const auto& [k, v] : s.decode_errors)
    std::fprintf(stderr, "decode %-12s %llu\n", k.c_str(), static_cast<unsigned long long>(v));
  for (const auto& [sid, n] : s.alerts_by_sid)
    std::fprintf(stderr, "sid %-10u %llu\n", sid, static_cast<unsigned long long>(n));
  return 0;
}
