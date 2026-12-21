#include <gtest/gtest.h>

#include "netguard/bytes.hpp"

using netguard::ByteReader;

TEST(ByteReader, ReadsBigAndLittleEndian) {
  const std::uint8_t d[] = {0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc};
  ByteReader r(d);
  EXPECT_EQ(r.be16(), 0x1234);
  EXPECT_EQ(r.le16(), 0x7856);
  EXPECT_EQ(r.remaining(), 2u);
  EXPECT_TRUE(r.ok());
}

TEST(ByteReader, OverrunIsStickyAndReturnsZero) {
  const std::uint8_t d[] = {1, 2, 3};
  ByteReader r(d);
  EXPECT_EQ(r.be32(), 0u);
  EXPECT_FALSE(r.ok());
  EXPECT_EQ(r.u8(), 0);  // stays failed
  EXPECT_EQ(r.remaining(), 0u);
  EXPECT_TRUE(r.bytes(1).empty());
}
