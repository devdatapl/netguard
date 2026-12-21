// libFuzzer target: arbitrary bytes must never crash the decoders (Ethernet, raw IP, DNS).
#include "netguard/decoder.hpp"
#include "netguard/detectors.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  std::span<const std::uint8_t> in(data, size);
  netguard::Packet p;
  (void)netguard::decode(netguard::kLinkEthernet, in, p);
  (void)netguard::decode(netguard::kLinkRaw, in, p);
  (void)netguard::parse_dns_question(in);
  netguard::PcapReader r;
  std::string err;
  if (r.load({data, data + size}, err)) {
    netguard::RawFrame f;
    while (r.next(f)) (void)netguard::decode(r.linktype(), f.data, p);
  }
  return 0;
}
