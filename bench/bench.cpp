// Throughput benchmark: synthetic HTTP traffic through the full engine with the default rules
// plus N filler rules, to show that Aho-Corasick keeps cost flat as the rule count grows.
#include <chrono>
#include <cstdio>
#include <fstream>
#include <sstream>

#include "netguard/engine.hpp"
#include "netguard/pcap_reader.hpp"
#include "netguard/pcap_writer.hpp"

using namespace netguard;
using namespace netguard::craft;

int main(int argc, char** argv) {
  std::size_t packets = argc > 1 ? std::stoul(argv[1]) : 200000;
  std::vector<Bytes> frames;
  for (int i = 0; i < 64; ++i) {
    std::string body = "GET /api/items/" + std::to_string(i) +
                       " HTTP/1.1\r\nHost: shop.example\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64)\r\n"
                       "Accept: text/html,application/xhtml+xml\r\nCookie: session=abcdef0123456789\r\n\r\n";
    frames.push_back(ipv4_frame(Proto::Tcp, {"198.51.100.10", static_cast<std::uint16_t>(40000 + i)},
                                {"10.0.0.5", 80}, body));
  }
  RuleVars vars{{Cidr::parse("10.0.0.0/8").value()}};
  for (std::size_t extra : {std::size_t{0}, std::size_t{1000}, std::size_t{5000}}) {
    std::ifstream in("rules/default.rules");
    std::stringstream ss;
    ss << in.rdbuf();
    for (std::size_t i = 0; i < extra; ++i)
      ss << "alert tcp any any -> $HOME_NET 80 (msg:\"filler " << i << "\"; content:\"zq" << i
         << "xv\"; nocase; sid:" << 2000000 + i << ";)\n";
    auto set = parse_rules(ss.str(), vars);
    std::size_t n_rules = set.rules.size(), alerts = 0;
    Engine e(std::move(set.rules), {}, [&](const Alert&) { ++alerts; });
    auto t0 = std::chrono::steady_clock::now();
    for (std::size_t i = 0; i < packets; ++i)
      e.process(kLinkEthernet, {static_cast<std::int64_t>(i / 1000), 0}, frames[i % frames.size()]);
    double s = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    double mbit = static_cast<double>(e.stats().bytes) * 8 / s / 1e6;
    std::printf("%6zu rules: %9.0f packets/s  %7.0f Mbit/s  (alerts %zu)\n", n_rules,
                static_cast<double>(packets) / s, mbit, alerts);
  }
}
