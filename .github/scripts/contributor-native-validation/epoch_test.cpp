#include "gtest/gtest.h"
#include "timeHelper.h"

TEST(InventoryEpochTest, FormatsUtcMilliseconds)
{
#ifdef INVENTORY_HAS_EPOCH_FORMATTER
    EXPECT_EQ("2023-11-14T22:13:20.000Z", Utils::unixTimestampToISO8601(1700000000));
    EXPECT_EQ("2025-06-14T16:32:53.345Z", Utils::unixTimestampToISO8601(1749918773, 345));
#else
    GTEST_SKIP() << "This revision predates unixTimestampToISO8601";
#endif
}

TEST(InventoryEpochTest, RejectsValuesOutsideTheFormat)
{
#ifdef INVENTORY_HAS_EPOCH_FORMATTER
    EXPECT_TRUE(Utils::unixTimestampToISO8601(253402300800ULL).empty());
    EXPECT_TRUE(Utils::unixTimestampToISO8601(1700000000, 1000).empty());
#else
    GTEST_SKIP() << "This revision predates unixTimestampToISO8601";
#endif
}
