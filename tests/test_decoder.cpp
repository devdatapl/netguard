#include <gtest/gtest.h>

#include "netguard/decoder.hpp"
#include "netguard/pcap_writer.hpp"

using namespace netguard;
using namespace netguard::craft;

TEST(Decoder, TcpOverEthernet) {
  auto f = ipv4_frame(Proto::Tcp, {"10.0.0.1", 1234}, {"10.0.0.2", 80}, "GET /", tcpflag::PSH | tcpflag::ACK);
  Packet p;
  ASSERT_EQ(decode(kLinkEthernet, f, p), DecodeStatus::Ok);
  EXPECT_EQ(p.src.to_string(), "10.0.0.1");
  EXPECT_EQ(p.dport, 80);
  EXPECT_EQ(p.proto, Proto::Tcp);
  EXPECT_EQ(p.tcp_flags, tcpflag::PSH | tcpflag::ACK);
  EXPECT_EQ(std::string(p.payload.begin(), p.payload.end()), "GET /");
}

TEST(Decoder, VlanTaggedUdp) {
  auto f = ipv4_frame(Proto::Udp, {"10.0.0.1", 5353}, {"10.0.0.2", 53}, "abc", 0, 100);
  Packet p;
  ASSERT_EQ(decode(kLinkEthernet, f, p), DecodeStatus::Ok);
  EXPECT_EQ(p.proto, Proto::Udp);
  EXPECT_EQ(p.payload.size(), 3u);
}

TEST(Decoder, IgnoresEthernetPadding) {
  auto f = ipv4_frame(Proto::Udp, {"10.0.0.1", 1}, {"10.0.0.2", 2}, "x");
  f.resize(f.size() + 12, 0);  // short frames are padded to 60 bytes on the wire
  Packet p;
  ASSERT_EQ(decode(kLinkEthernet, f, p), DecodeStatus::Ok);
  EXPECT_EQ(p.payload.size(), 1u);
}

TEST(Decoder, TruncatedAndMalformed) {
  auto f = ipv4_frame(Proto::Tcp, {"10.0.0.1", 1}, {"10.0.0.2", 2}, "");
  Packet p;
  for (std::size_t n = 0; n < f.size(); ++n) {
    std::vector<std::uint8_t> cut(f.begin(), f.begin() + static_cast<long>(n));
    EXPECT_NE(decode(kLinkEthernet, cut, p), DecodeStatus::Ok) << "length " << n;
  }
  auto bad = f;
  bad[14] = 0x43;  // IHL = 3
  EXPECT_EQ(decode(kLinkEthernet, bad, p), DecodeStatus::Malformed);
}

TEST(Decoder, NonFirstFragmentHasNoL4) {
  auto f = ipv4_frame(Proto::Udp, {"10.0.0.1", 1}, {"10.0.0.2", 2}, "data");
  f[20] = 0x00;
  f[21] = 0x10;  // fragment offset 16
  Packet p;
  EXPECT_EQ(decode(kLinkEthernet, f, p), DecodeStatus::Fragment);
}

TEST(Decoder, RawIpv6Udp) {
  std::vector<std::uint8_t> f = {0x60, 0, 0, 0, 0, 10, 17, 64};
  auto s = IpAddr::parse("2001:db8::1").value(), d = IpAddr::parse("2001:db8::2").value();
  f.insert(f.end(), s.bytes.begin(), s.bytes.end());
  f.insert(f.end(), d.bytes.begin(), d.bytes.end());
  std::vector<std::uint8_t> udp = {0x13, 0x88, 0, 53, 0, 10, 0, 0, 'h', 'i'};
  f.insert(f.end(), udp.begin(), udp.end());
  Packet p;
  ASSERT_EQ(decode(kLinkRaw, f, p), DecodeStatus::Ok);
  EXPECT_TRUE(p.src.v6);
  EXPECT_EQ(p.dport, 53);
  EXPECT_EQ(p.payload.size(), 2u);
}
