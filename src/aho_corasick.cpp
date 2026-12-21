#include "netguard/aho_corasick.hpp"

#include <queue>
#include <stdexcept>

namespace netguard {

std::size_t AhoCorasick::add(std::span<const std::uint8_t> pattern) {
  if (built_) throw std::logic_error("add() after build()");
  if (pattern.empty()) throw std::invalid_argument("empty pattern");
  std::int32_t state = 0;
  for (std::uint8_t c : pattern) {
    if (nodes_[static_cast<std::size_t>(state)].next[c] < 0) {
      nodes_[static_cast<std::size_t>(state)].next[c] = static_cast<std::int32_t>(nodes_.size());
      nodes_.emplace_back();
    }
    state = nodes_[static_cast<std::size_t>(state)].next[c];
  }
  std::size_t id = lengths_.size();
  nodes_[static_cast<std::size_t>(state)].out.push_back(id);
  lengths_.push_back(pattern.size());
  return id;
}

void AhoCorasick::build() {
  // BFS: compute failure links and turn the trie into a full transition table (goto function),
  // so scanning is one table lookup per byte.
  std::queue<std::int32_t> q;
  for (auto& t : nodes_[0].next) {
    if (t < 0) {
      t = 0;
    } else {
      nodes_[static_cast<std::size_t>(t)].fail = 0;
      q.push(t);
    }
  }
  while (!q.empty()) {
    auto u = static_cast<std::size_t>(q.front());
    q.pop();
    auto fail = static_cast<std::size_t>(nodes_[u].fail);
    const auto& inherited = nodes_[fail].out;
    nodes_[u].out.insert(nodes_[u].out.end(), inherited.begin(), inherited.end());
    for (std::size_t c = 0; c < 256; ++c) {
      std::int32_t v = nodes_[u].next[c];
      if (v < 0) {
        nodes_[u].next[c] = nodes_[fail].next[c];
      } else {
        nodes_[static_cast<std::size_t>(v)].fail = nodes_[fail].next[c];
        q.push(v);
      }
    }
  }
  built_ = true;
}

void AhoCorasick::scan(std::span<const std::uint8_t> text,
                       const std::function<void(std::size_t, std::size_t)>& on_match) const {
  if (!built_) throw std::logic_error("scan() before build()");
  std::size_t state = 0;
  for (std::size_t i = 0; i < text.size(); ++i) {
    state = static_cast<std::size_t>(nodes_[state].next[text[i]]);
    for (std::size_t id : nodes_[state].out) on_match(id, i + 1);
  }
}

}  // namespace netguard
