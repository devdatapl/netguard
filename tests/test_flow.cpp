#include <gtest/gtest.h>

#include "netguard/flow_table.hpp"

using namespace netguard;

static Packet pkt(const char* s, std::uint16_t sp, const char* d, std::uint16_t dp, double t) {
  Packet p;
  p.src = IpAddr::parse(s).value();
  p.dst = IpAddr::parse(d).value();
  p.sport = sp;
  p.dport = dp;
  p.proto = Proto::Tcp;
  p.ts = {static_cast<std::int64_t>(t), 0};
  p.wire_len = 100;
  return p;
}

TEST(FlowTable, BothDirectionsShareAFlow) {
  FlowTable ft;
  ft.update(pkt("10.0.0.1", 1000, "10.0.0.2", 80, 1));
  const auto& s = ft.update(pkt("10.0.0.2", 80, "10.0.0.1", 1000, 2));
  EXPECT_EQ(ft.size(), 1u);
  EXPECT_EQ(s.packets, 2u);
  EXPECT_EQ(s.bytes, 200u);
}

TEST(FlowTable, IdleFlowsExpireAndSizeIsBounded) {
  FlowTable ft(100, 10.0);
  for (std::uint16_t i = 0; i < 50; ++i) ft.update(pkt("10.0.0.1", i, "10.0.0.2", 80, 0));
  ft.expire(100.0);
  EXPECT_EQ(ft.size(), 0u);
  for (std::uint16_t i = 0; i < 500; ++i) ft.update(pkt("10.0.0.3", i, "10.0.0.2", 80, 200));
  EXPECT_LE(ft.size(), 100u);
  EXPECT_EQ(ft.total_flows(), 550u);
}
