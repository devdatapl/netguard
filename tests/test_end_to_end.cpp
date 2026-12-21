#include <gtest/gtest.h>

#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>

#include "netguard/engine.hpp"
#include "netguard/pcap_reader.hpp"
#include "netguard/pcap_writer.hpp"

using namespace netguard;
using namespace netguard::craft;

namespace {
std::vector<Rule> load_default_rules() {
  std::ifstream in("rules/default.rules");
  std::stringstream ss;
  ss << in.rdbuf();
  auto set = parse_rules(ss.str(), {{Cidr::parse("10.0.0.0/8").value()}});
  EXPECT_TRUE(set.errors.empty());
  return set.rules;
}

std::map<std::uint32_t, int> run(const std::vector<std::pair<double, Bytes>>& frames) {
  std::map<std::uint32_t, int> by_sid;
  Engine e(load_default_rules(), {}, [&](const Alert& a) { ++by_sid[a.sid]; });
  for (const auto& [t, f] : frames) e.process(kLinkEthernet, {static_cast<std::int64_t>(t), 0}, f);
  return by_sid;
}
}  // namespace

TEST(EndToEnd, SqlInjectionNeedsBothContentsAndDirection) {
  auto sqli = "GET /?q=1 UnIoN SeLeCt pw HTTP/1.1\r\n\r\n";
  auto hits = run({{0, ipv4_frame(Proto::Tcp, {"198.51.100.1", 4000}, {"10.0.0.5", 80}, sqli)},
                   {1, ipv4_frame(Proto::Tcp, {"198.51.100.1", 4000}, {"10.0.0.5", 80}, "GET /?q=union HTTP/1.1")},
                   {2, ipv4_frame(Proto::Tcp, {"10.0.0.7", 4000}, {"10.0.0.5", 80}, sqli)}});  // internal source
  EXPECT_EQ(hits[1000001], 1);
}

TEST(EndToEnd, BruteForceThresholdFiresOncePerWindow) {
  std::vector<std::pair<double, Bytes>> frames;
  for (int i = 0; i < 45; ++i)
    frames.push_back({i, ipv4_frame(Proto::Tcp, {"203.0.113.9", static_cast<std::uint16_t>(30000 + i)},
                                    {"10.0.0.10", 22}, "", tcpflag::SYN)});
  EXPECT_EQ(run(frames)[1000010], 1);
}

TEST(EndToEnd, BenignTrafficProducesNoAlerts) {
  std::vector<std::pair<double, Bytes>> frames;
  for (int i = 0; i < 200; ++i)
    frames.push_back({i * 0.1, ipv4_frame(Proto::Tcp, {"10.0.0.20", static_cast<std::uint16_t>(40000 + i)},
                                          {"10.0.0.5", 80}, "GET /index.html HTTP/1.1\r\nHost: x\r\n\r\n")});
  EXPECT_TRUE(run(frames).empty());
}

TEST(EndToEnd, DemoPcapDetectsEveryScenario) {
  const char* path = "test_demo.pcap";
  ASSERT_EQ(std::system((std::string(NETGUARD_MAKE_PCAP) + " " + path + " 300 2>/dev/null").c_str()), 0)
      << "make_pcap not found at " << NETGUARD_MAKE_PCAP;
  PcapReader r;
  std::string err;
  ASSERT_TRUE(r.open(path, err)) << err;
  std::map<std::uint32_t, int> by_sid;
  Engine e(load_default_rules(), {}, [&](const Alert& a) { ++by_sid[a.sid]; });
  RawFrame f;
  while (r.next(f)) e.process(r.linktype(), f.ts, f.data);
  std::remove(path);
  EXPECT_EQ(by_sid[1000001], 1);  // SQLi
  EXPECT_EQ(by_sid[1000002], 1);  // traversal
  EXPECT_EQ(by_sid[1000003], 1);  // Log4Shell
  EXPECT_EQ(by_sid[1000010], 1);  // SSH brute force
  EXPECT_EQ(by_sid[1000020], 1);  // EICAR
  EXPECT_EQ(by_sid[9000001], 1);  // port scan
  EXPECT_EQ(by_sid[9000002], 1);  // DNS tunnel (12 queries, 1 alert)
  EXPECT_EQ(by_sid.size(), 7u);   // and nothing else
  EXPECT_EQ(e.stats().decode_errors.at("truncated"), 1u);
  EXPECT_EQ(e.stats().decode_errors.at("malformed"), 1u);
}
