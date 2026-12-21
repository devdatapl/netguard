#include "netguard/decoder.hpp"

#include "netguard/bytes.hpp"

namespace netguard {

std::string_view proto_name(Proto p) {
  switch (p) {
    case Proto::Tcp: return "TCP";
    case Proto::Udp: return "UDP";
    case Proto::Icmp: return "ICMP";
    case Proto::Icmp6: return "ICMPv6";
    default: return "OTHER";
  }
}

std::string_view status_name(DecodeStatus s) {
  switch (s) {
    case DecodeStatus::Ok: return "ok";
    case DecodeStatus::Truncated: return "truncated";
    case DecodeStatus::Malformed: return "malformed";
    case DecodeStatus::Unsupported: return "unsupported";
    case DecodeStatus::Fragment: return "fragment";
  }
  return "unknown";
}

namespace {

constexpr std::uint16_t kEtherIPv4 = 0x0800, kEtherIPv6 = 0x86DD, kEtherVlan = 0x8100, kEtherQinQ = 0x88A8;

DecodeStatus decode_l4(Proto proto, ByteReader& r, Packet& out) {
  out.proto = proto;
  switch (proto) {
    case Proto::Tcp: {
      out.sport = r.be16();
      out.dport = r.be16();
      r.skip(8);  // seq, ack
      std::uint8_t off = r.u8();
      out.tcp_flags = r.u8();
      r.skip(6);  // window, checksum, urgent
      if (!r.ok()) return DecodeStatus::Truncated;
      std::size_t header = std::size_t{static_cast<std::uint8_t>(off >> 4)} * 4;
      if (header < 20) return DecodeStatus::Malformed;
      r.skip(header - 20);  // options
      if (!r.ok()) return DecodeStatus::Truncated;
      out.payload = r.rest();
      return DecodeStatus::Ok;
    }
    case Proto::Udp: {
      out.sport = r.be16();
      out.dport = r.be16();
      std::uint16_t len = r.be16();
      r.skip(2);
      if (!r.ok()) return DecodeStatus::Truncated;
      if (len < 8) return DecodeStatus::Malformed;
      std::size_t body = std::min<std::size_t>(len - 8U, r.remaining());
      out.payload = r.bytes(body);
      return DecodeStatus::Ok;
    }
    case Proto::Icmp:
    case Proto::Icmp6: {
      out.sport = r.u8();  // type
      out.dport = r.u8();  // code
      r.skip(6);
      if (!r.ok()) return DecodeStatus::Truncated;
      out.payload = r.rest();
      return DecodeStatus::Ok;
    }
    default:
      out.payload = r.rest();
      return DecodeStatus::Ok;
  }
}

DecodeStatus decode_ipv4(ByteReader& r, Packet& out) {
  std::uint8_t vihl = r.u8();
  r.skip(1);  // DSCP/ECN
  std::uint16_t total = r.be16();
  r.skip(2);  // id
  std::uint16_t frag = r.be16();
  out.ttl = r.u8();
  std::uint8_t proto = r.u8();
  r.skip(2);  // checksum (not verified: capture offload often zeroes it)
  std::uint32_t src = r.be32(), dst = r.be32();
  if (!r.ok()) return DecodeStatus::Truncated;
  if ((vihl >> 4) != 4) return DecodeStatus::Malformed;
  std::size_t ihl = std::size_t{static_cast<std::uint8_t>(vihl & 0x0F)} * 4;
  if (ihl < 20 || total < ihl) return DecodeStatus::Malformed;
  r.skip(ihl - 20);
  if (!r.ok()) return DecodeStatus::Truncated;
  out.src = IpAddr::v4(src);
  out.dst = IpAddr::v4(dst);
  out.proto = static_cast<Proto>(proto);
  if ((frag & 0x1FFF) != 0) return DecodeStatus::Fragment;
  // Respect the IP total length (Ethernet frames may carry padding).
  std::size_t body = std::min<std::size_t>(total - ihl, r.remaining());
  ByteReader l4(r.bytes(body));
  return decode_l4(out.proto, l4, out);
}

DecodeStatus decode_ipv6(ByteReader& r, Packet& out) {
  std::uint32_t first = r.be32();
  std::uint16_t plen = r.be16();
  std::uint8_t next = r.u8();
  out.ttl = r.u8();
  auto s = r.bytes(16), d = r.bytes(16);
  if (!r.ok()) return DecodeStatus::Truncated;
  if ((first >> 28) != 6) return DecodeStatus::Malformed;
  out.src.v6 = out.dst.v6 = true;
  std::copy(s.begin(), s.end(), out.src.bytes.begin());
  std::copy(d.begin(), d.end(), out.dst.bytes.begin());
  ByteReader l4(r.bytes(std::min<std::size_t>(plen, r.remaining())));
  // Walk the common extension headers: hop-by-hop (0), routing (43), destination options (60).
  for (int hops = 0; hops < 8 && (next == 0 || next == 43 || next == 60); ++hops) {
    next = l4.u8();
    std::size_t len = (std::size_t{l4.u8()} + 1) * 8;
    l4.skip(len - 2);
    if (!l4.ok()) return DecodeStatus::Truncated;
  }
  if (next == 44) return DecodeStatus::Fragment;
  return decode_l4(static_cast<Proto>(next), l4, out);
}

}  // namespace

DecodeStatus decode(std::uint32_t linktype, std::span<const std::uint8_t> data, Packet& out) {
  ByteReader r(data);
  out.wire_len = static_cast<std::uint32_t>(data.size());
  std::uint16_t ethertype = 0;
  if (linktype == kLinkEthernet) {
    r.skip(12);
    ethertype = r.be16();
    for (int tags = 0; tags < 2 && (ethertype == kEtherVlan || ethertype == kEtherQinQ); ++tags) {
      r.skip(2);
      ethertype = r.be16();
    }
    if (!r.ok()) return DecodeStatus::Truncated;
  } else if (linktype == kLinkRaw) {
    if (data.empty()) return DecodeStatus::Truncated;
    ethertype = (data[0] >> 4) == 6 ? kEtherIPv6 : kEtherIPv4;
  } else {
    return DecodeStatus::Unsupported;
  }
  if (ethertype == kEtherIPv4) return decode_ipv4(r, out);
  if (ethertype == kEtherIPv6) return decode_ipv6(r, out);
  return DecodeStatus::Unsupported;
}

}  // namespace netguard
