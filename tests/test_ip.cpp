#include <gtest/gtest.h>

#include "netguard/ip.hpp"

using namespace netguard;

TEST(Cidr, ContainsV4AndV6) {
  auto net = Cidr::parse("10.0.0.0/8").value();
  EXPECT_TRUE(net.contains(IpAddr::parse("10.200.1.1").value()));
  EXPECT_FALSE(net.contains(IpAddr::parse("11.0.0.1").value()));
  auto odd = Cidr::parse("192.168.1.128/25").value();
  EXPECT_TRUE(odd.contains(IpAddr::parse("192.168.1.200").value()));
  EXPECT_FALSE(odd.contains(IpAddr::parse("192.168.1.100").value()));
  auto v6 = Cidr::parse("2001:db8::/32").value();
  EXPECT_TRUE(v6.contains(IpAddr::parse("2001:db8:1::5").value()));
  EXPECT_FALSE(v6.contains(IpAddr::parse("10.0.0.1").value()));
}

TEST(Cidr, RejectsInvalid) {
  EXPECT_FALSE(Cidr::parse("10.0.0.0/33"));
  EXPECT_FALSE(Cidr::parse("300.1.1.1"));
  EXPECT_FALSE(Cidr::parse("10.0.0.0/x"));
}
