#include <gtest/gtest.h>

#include "netguard/detectors.hpp"
#include "netguard/pcap_writer.hpp"

using namespace netguard;

static Packet syn(const char* src, const char* dst, std::uint16_t port, double t) {
  Packet p;
  p.src = IpAddr::parse(src).value();
  p.dst = IpAddr::parse(dst).value();
  p.dport = port;
  p.proto = Proto::Tcp;
  p.tcp_flags = tcpflag::SYN;
  p.ts = {static_cast<std::int64_t>(t), static_cast<std::int64_t>((t - static_cast<double>(static_cast<std::int64_t>(t))) * 1e6)};
  return p;
}

TEST(PortScan, AlertsOnceAboveThreshold) {
  PortScanDetector d(10, 5.0);
  int alerts = 0;
  for (std::uint16_t port = 1; port <= 50; ++port)
    if (d.observe(syn("203.0.113.1", "10.0.0.5", port, 0.01 * port))) ++alerts;
  EXPECT_EQ(alerts, 1);
}

TEST(PortScan, SlowProbesAcrossWindowsDoNotAlert) {
  PortScanDetector d(10, 5.0);
  int alerts = 0;
  for (std::uint16_t port = 1; port <= 50; ++port)
    if (d.observe(syn("203.0.113.1", "10.0.0.5", port, 2.0 * port))) ++alerts;
  EXPECT_EQ(alerts, 0);
}

TEST(PortScan, ManyConnectionsToOnePortAreNotAScan) {
  PortScanDetector d(10, 5.0);
  int alerts = 0;
  for (int i = 0; i < 100; ++i)
    if (d.observe(syn("10.0.0.9", "10.0.0.5", 443, 0.01 * i))) ++alerts;
  EXPECT_EQ(alerts, 0);
}

TEST(Dns, ParsesQuestionAndRejectsGarbage) {
  auto q = craft::dns_query("www.example.com");
  auto parsed = parse_dns_question(q);
  ASSERT_TRUE(parsed);
  EXPECT_EQ(parsed->labels, (std::vector<std::string>{"www", "example", "com"}));
  EXPECT_EQ(parsed->qtype, 16);
  q[12] = 0xC0;  // compression pointer in a query
  EXPECT_FALSE(parse_dns_question(q));
  EXPECT_FALSE(parse_dns_question(std::span<const std::uint8_t>(q.data(), 5)));
}

TEST(Dns, EntropyOrdersRandomAboveWords) {
  EXPECT_LT(shannon_entropy("aaaaaaaa"), 0.01);
  EXPECT_LT(shannon_entropy("mailserver"), shannon_entropy("x7k2q9vb4mz8wplr"));
}

TEST(Dns, TunnelDetectedNormalQueryNot) {
  DnsTunnelDetector d;
  auto make = [](const std::string& name) {
    static std::vector<std::uint8_t> buf;
    buf = craft::dns_query(name);
    Packet p;
    p.proto = Proto::Udp;
    p.dport = 53;
    p.src = IpAddr::parse("10.0.0.42").value();
    p.payload = buf;
    return p;
  };
  EXPECT_FALSE(d.observe(make("www.example.com")));
  EXPECT_FALSE(d.observe(make("login.microsoftonline.com")));
  EXPECT_TRUE(d.observe(make("mfzwizltoq2gk3dfmfzxg5dfmvzgk43uoruw4zlsnzsw45dpmfzxg.exfil.example.net")));
  // rate-limited per source and base domain
  EXPECT_FALSE(d.observe(make("nbswy3dpeb3w64tmmqqgczlvmfzxg5dforuw4zlsnzsw45dpmfzxg.exfil.example.net")));
}
