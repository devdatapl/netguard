#include "netguard/pcap_reader.hpp"

#include <fstream>
#include <iterator>

namespace netguard {

namespace {
constexpr std::uint32_t kMagicMicro = 0xA1B2C3D4, kMagicNano = 0xA1B23C4D;
constexpr std::size_t kGlobalHeader = 24, kRecordHeader = 16;
std::uint32_t bswap(std::uint32_t v) {
  return (v >> 24) | ((v >> 8) & 0xFF00U) | ((v << 8) & 0xFF0000U) | (v << 24);
}
}  // namespace

std::uint32_t PcapReader::rd32(std::size_t at) const {
  std::uint32_t v = std::uint32_t{buf_[at]} | (std::uint32_t{buf_[at + 1]} << 8) |
                    (std::uint32_t{buf_[at + 2]} << 16) | (std::uint32_t{buf_[at + 3]} << 24);
  return swapped_ ? bswap(v) : v;
}

bool PcapReader::open(const std::string& path, std::string& error) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    error = "cannot open " + path;
    return false;
  }
  std::vector<std::uint8_t> bytes((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
  return load(std::move(bytes), error);
}

bool PcapReader::load(std::vector<std::uint8_t> bytes, std::string& error) {
  buf_ = std::move(bytes);
  if (buf_.size() < kGlobalHeader) {
    error = "file too small for a pcap header";
    return false;
  }
  swapped_ = false;
  std::uint32_t magic = rd32(0);
  if (magic != kMagicMicro && magic != kMagicNano) {
    swapped_ = true;
    magic = rd32(0);
  }
  if (magic != kMagicMicro && magic != kMagicNano) {
    error = "not a pcap file (pcapng is not supported)";
    return false;
  }
  nanos_ = magic == kMagicNano;
  linktype_ = rd32(20) & 0x0FFFFFFFU;
  pos_ = kGlobalHeader;
  return true;
}

bool PcapReader::next(RawFrame& frame) {
  if (pos_ == buf_.size()) return false;
  if (buf_.size() - pos_ < kRecordHeader) {
    error_ = "truncated record header";
    return false;
  }
  std::uint32_t sec = rd32(pos_), frac = rd32(pos_ + 4), incl = rd32(pos_ + 8), orig = rd32(pos_ + 12);
  if (incl > kMaxFrame || incl > buf_.size() - pos_ - kRecordHeader) {
    error_ = "record length " + std::to_string(incl) + " exceeds file or limit";
    return false;
  }
  frame.ts = Timestamp{sec, nanos_ ? frac / 1000 : frac};
  frame.wire_len = orig;
  frame.data = std::span<const std::uint8_t>(buf_).subspan(pos_ + kRecordHeader, incl);
  pos_ += kRecordHeader + incl;
  return true;
}

}  // namespace netguard
