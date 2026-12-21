#include <gtest/gtest.h>

#include <random>
#include <set>

#include "netguard/aho_corasick.hpp"

using netguard::AhoCorasick;

static std::vector<std::uint8_t> b(std::string_view s) { return {s.begin(), s.end()}; }

TEST(AhoCorasick, FindsOverlappingPatterns) {
  AhoCorasick ac;
  auto he = ac.add(b("he")), she = ac.add(b("she")), hers = ac.add(b("hers")), his = ac.add(b("his"));
  ac.build();
  std::multiset<std::pair<std::size_t, std::size_t>> hits;
  auto text = b("ushers");
  ac.scan(text, [&](std::size_t id, std::size_t end) { hits.insert({id, end}); });
  EXPECT_EQ(hits, (std::multiset<std::pair<std::size_t, std::size_t>>{{she, 4}, {he, 4}, {hers, 6}}));
  (void)his;
}

TEST(AhoCorasick, MatchesNaiveSearchOnRandomInput) {
  std::mt19937 rng(1);
  std::uniform_int_distribution<int> ch('a', 'd');
  std::vector<std::string> pats;
  AhoCorasick ac;
  for (int i = 0; i < 50; ++i) {
    std::string p(static_cast<std::size_t>(1 + i % 5), 'a');
    for (auto& c : p) c = static_cast<char>(ch(rng));
    pats.push_back(p);
    ac.add(b(p));
  }
  ac.build();
  std::string text(2000, 'a');
  for (auto& c : text) c = static_cast<char>(ch(rng));
  std::size_t ac_hits = 0, naive_hits = 0;
  ac.scan(b(text), [&](std::size_t, std::size_t) { ++ac_hits; });
  for (const auto& p : pats)
    for (std::size_t pos = text.find(p); pos != std::string::npos; pos = text.find(p, pos + 1)) ++naive_hits;
  EXPECT_EQ(ac_hits, naive_hits);
}

TEST(AhoCorasick, MisuseThrows) {
  AhoCorasick ac;
  EXPECT_THROW(ac.add({}), std::invalid_argument);
  EXPECT_THROW(ac.scan(b("x"), [](std::size_t, std::size_t) {}), std::logic_error);
}
