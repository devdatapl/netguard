#pragma once
#include <cstdint>
#include <span>
#include <string>
#include <vector>

#include "netguard/packet.hpp"

namespace netguard {

inline constexpr std::uint32_t kLinkEthernet = 1;
inline constexpr std::uint32_t kLinkRaw = 101;

struct RawFrame {
  Timestamp ts;
  std::uint32_t wire_len = 0;
  std::span<const std::uint8_t> data;
};

// Reader for the classic libpcap file format (microsecond or nanosecond, either byte order).
// The file is loaded into memory once; frames are views into that buffer.
class PcapReader {
 public:
  static constexpr std::uint32_t kMaxFrame = 262144;

  bool open(const std::string& path, std::string& error);
  bool load(std::vector<std::uint8_t> bytes, std::string& error);
  // Returns false at end of file or on a corrupt record (see error()).
  bool next(RawFrame& frame);

  [[nodiscard]] std::uint32_t linktype() const { return linktype_; }
  [[nodiscard]] const std::string& error() const { return error_; }

 private:
  std::vector<std::uint8_t> buf_;
  std::size_t pos_ = 0;
  bool swapped_ = false, nanos_ = false;
  std::uint32_t linktype_ = 0;
  std::string error_;
  std::uint32_t rd32(std::size_t at) const;
};

}  // namespace netguard
