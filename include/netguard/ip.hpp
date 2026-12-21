#pragma once
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace netguard {

struct IpAddr {
  std::array<std::uint8_t, 16> bytes{};  // IPv4 stored in the first 4 bytes
  bool v6 = false;

  static IpAddr v4(std::uint32_t host_order);
  static std::optional<IpAddr> parse(std::string_view text);
  [[nodiscard]] std::string to_string() const;
  [[nodiscard]] std::size_t length() const { return v6 ? 16 : 4; }
  auto operator<=>(const IpAddr&) const = default;
};

struct Cidr {
  IpAddr base;
  unsigned prefix = 0;
  static std::optional<Cidr> parse(std::string_view text);
  [[nodiscard]] bool contains(const IpAddr& ip) const;
};

struct IpAddrHash {
  std::size_t operator()(const IpAddr& ip) const noexcept;
};

}  // namespace netguard
