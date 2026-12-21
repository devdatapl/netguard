#include <cstdio>
#include <ctime>
#include <sstream>

#include "netguard/alert.hpp"

namespace netguard {

std::string json_escape(std::string_view s) {
  std::string out;
  out.reserve(s.size() + 8);
  for (char c : s) {
    switch (c) {
      case '"': out += "\\\""; break;
      case '\\': out += "\\\\"; break;
      case '\n': out += "\\n"; break;
      case '\r': out += "\\r"; break;
      case '\t': out += "\\t"; break;
      default:
        if (static_cast<unsigned char>(c) < 0x20) {
          char buf[8];
          std::snprintf(buf, sizeof buf, "\\u%04x", static_cast<unsigned>(static_cast<unsigned char>(c)));
          out += buf;
        } else {
          out += c;
        }
    }
  }
  return out;
}

std::string iso8601(const Timestamp& ts) {
  std::time_t t = static_cast<std::time_t>(ts.sec);
  std::tm tm{};
  gmtime_r(&t, &tm);
  char buf[96];  // generous: the compiler cannot prove tm fields are small
  std::snprintf(buf, sizeof buf, "%04d-%02d-%02dT%02d:%02d:%02d.%06lldZ", tm.tm_year + 1900, tm.tm_mon + 1,
                tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec, static_cast<long long>(ts.usec % 1000000));
  return buf;
}

std::string to_json(const Alert& a) {
  std::ostringstream o;
  o << R"({"timestamp":")" << iso8601(a.ts) << R"(","event_type":"alert","detector":")"
    << json_escape(a.detector) << R"(","src_ip":")" << a.src.to_string() << R"(","src_port":)" << a.sport
    << R"(,"dest_ip":")" << a.dst.to_string() << R"(","dest_port":)" << a.dport << R"(,"proto":")"
    << proto_name(a.proto) << R"(","alert":{"signature_id":)" << a.sid << R"(,"rev":)" << a.rev
    << R"(,"signature":")" << json_escape(a.msg) << R"(","category":")" << json_escape(a.classtype)
    << R"(","severity":)" << static_cast<unsigned>(a.priority) << "}";
  if (!a.detail.empty()) o << R"(,"detail":")" << json_escape(a.detail) << '"';
  o << '}';
  return o.str();
}

}  // namespace netguard
