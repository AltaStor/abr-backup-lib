// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::Crc32cJoiner: the checksum it makes of the checksums of pieces is the one of all the data
//

#include <gtest/gtest.h>

#include <cstdint>
#include <vector>

#include "crc32c/crc32c.h"
#include "crc32c_combine.h"

#include "test_support.h"

namespace
{
    uint32_t crcOf(const std::vector<char> &data)
    {
        return crc32c::Crc32c(reinterpret_cast<const uint8_t *>(data.data()), data.size());
    }

    TEST(Crc32cJoinerTest, NothingHasTheChecksumOfNothing)
    {
        EXPECT_EQ(Abr::Crc32cJoiner().crc(), crcOf({}));
    }

    TEST(Crc32cJoinerTest, PiecesOfAnyLengthGiveTheChecksumOfTheWhole)
    {
        const std::vector<uint32_t> lengths = { 1, 7, 4096, 4096, 0, 65536, 4107, 1048576, 1048576, 3, 5000011 };

        Abr::Crc32cJoiner joiner;
        std::vector<char> whole;
        for (size_t i = 0; i < lengths.size(); ++i) {
            const auto piece = ut::randomBuffer(lengths[i], static_cast<uint32_t>(i + 1));
            joiner.add(crcOf(piece), piece.size());
            whole.insert(whole.end(), piece.begin(), piece.end());
            ASSERT_EQ(joiner.crc(), crcOf(whole)) << "after piece " << i;
        }
    }

    TEST(Crc32cJoinerTest, TheOrderOfPiecesCounts)
    {
        const auto first = ut::randomBuffer(4096, 1);
        const auto second = ut::randomBuffer(4096, 2);

        Abr::Crc32cJoiner inOrder;
        inOrder.add(crcOf(first), first.size());
        inOrder.add(crcOf(second), second.size());

        Abr::Crc32cJoiner swapped;
        swapped.add(crcOf(second), second.size());
        swapped.add(crcOf(first), first.size());

        EXPECT_NE(inOrder.crc(), swapped.crc());
    }
}
