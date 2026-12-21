// libFuzzer target: the rule parser handles untrusted rule files.
#include "netguard/rules.hpp"

extern "C" int LLVMFuzzerTestOneInput(const std::uint8_t* data, std::size_t size) {
  netguard::RuleVars vars{{netguard::Cidr::parse("10.0.0.0/8").value()}};
  (void)netguard::parse_rules(std::string_view(reinterpret_cast<const char*>(data), size), vars);
  return 0;
}
