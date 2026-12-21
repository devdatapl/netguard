#pragma once
// Aho-Corasick automaton: finds all patterns in one pass over the payload, independent of the
// number of rules. Case-insensitive patterns are matched against a lower-cased copy of the input.
#include <array>
#include <cstdint>
#include <functional>
#include <span>
#include <string>
#include <vector>

namespace netguard {

class AhoCorasick {
 public:
  // Returns the pattern id.
  std::size_t add(std::span<const std::uint8_t> pattern);
  void build();
  // Calls `on_match(pattern_id, end_offset)` for every occurrence.
  void scan(std::span<const std::uint8_t> text,
            const std::function<void(std::size_t, std::size_t)>& on_match) const;
  [[nodiscard]] std::size_t pattern_count() const { return lengths_.size(); }
  [[nodiscard]] std::size_t state_count() const { return nodes_.size(); }

 private:
  struct Node {
    std::array<std::int32_t, 256> next;
    std::int32_t fail = 0;
    std::vector<std::size_t> out;
    Node() { next.fill(-1); }
  };
  std::vector<Node> nodes_{Node{}};
  std::vector<std::size_t> lengths_;
  bool built_ = false;
};

}  // namespace netguard
