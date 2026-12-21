#include <gtest/gtest.h>

#include "netguard/rules.hpp"

using namespace netguard;

static RuleVars vars() { return {{Cidr::parse("10.0.0.0/8").value()}}; }

TEST(Rules, ParsesFullRule) {
  std::string err;
  auto r = parse_rule(
      R"(alert tcp $EXTERNAL_NET any -> $HOME_NET [80,8000:8100] (msg:"SQLi \"quoted\""; content:"UNION"; nocase; content:"|27 3B|"; flags:S; dsize:>10; threshold:type limit, track by_dst, count 2, seconds 30; classtype:web-application-attack; priority:1; sid:42; rev:3;))",
      vars(), err);
  ASSERT_TRUE(r) << err;
  EXPECT_EQ(r->msg, "SQLi \"quoted\"");
  EXPECT_EQ(r->sid, 42u);
  EXPECT_EQ(r->rev, 3u);
  ASSERT_EQ(r->contents.size(), 2u);
  EXPECT_EQ(std::string(r->contents[0].bytes.begin(), r->contents[0].bytes.end()), "union");  // lower-cased
  EXPECT_TRUE(r->contents[0].nocase);
  EXPECT_EQ(r->contents[1].bytes, (std::vector<std::uint8_t>{0x27, 0x3B}));
  EXPECT_TRUE(r->dport.matches(8050));
  EXPECT_FALSE(r->dport.matches(443));
  EXPECT_TRUE(r->src.matches(IpAddr::parse("8.8.8.8").value()));    // EXTERNAL = !HOME
  EXPECT_FALSE(r->src.matches(IpAddr::parse("10.1.1.1").value()));
  ASSERT_TRUE(r->threshold);
  EXPECT_FALSE(r->threshold->by_src);
}

TEST(Rules, ReportsErrorsWithLineNumbers) {
  auto set = parse_rules(
      "# comment\n"
      "alert tcp any any -> any 80 (msg:\"ok\"; sid:1;)\n"
      "alert tcp any any -> any 80 (msg:\"no sid\";)\n"
      "alert foo any any -> any 80 (msg:\"x\"; sid:2;)\n"
      "alert tcp any any -> any 99999 (msg:\"x\"; sid:3;)\n"
      "alert tcp any any -> any 80 (msg:\"x\"; content:\"|ZZ|\"; sid:4;)\n"
      "alert tcp any any -> any 80 (msg:\"dup\"; sid:1;)\n"
      "alert tcp any any -> any 80 (msg:\"x\"; nocase; sid:5;)\n",
      vars());
  EXPECT_EQ(set.rules.size(), 1u);
  ASSERT_EQ(set.errors.size(), 6u);
  EXPECT_EQ(set.errors[0].line, 3);
  EXPECT_NE(set.errors[0].message.find("sid"), std::string::npos);
  EXPECT_NE(set.errors[4].message.find("duplicate"), std::string::npos);
}

TEST(Rules, NegationAndPortRanges) {
  PortSpec p;
  std::string err;
  auto r = parse_rule(R"(alert udp !10.0.0.0/8 any -> any !:1023 (msg:"m"; sid:7;))", vars(), err);
  ASSERT_TRUE(r) << err;
  EXPECT_TRUE(r->dport.matches(5353));
  EXPECT_FALSE(r->dport.matches(53));
  EXPECT_FALSE(r->src.matches(IpAddr::parse("10.9.9.9").value()));
}
