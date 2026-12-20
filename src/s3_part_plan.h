// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Sizes of the parts a backup's data file is uploaded to S3 in
//

#pragma once

#include <algorithm>
#include <cstdint>

namespace Abr
{
    //
    // S3 takes 10,000 parts in one upload, so a data file that outgrows them fails after everything was sent. The plan
    // is made from the largest size the data file of a disk can reach: each part is larger than the one before it by
    // the same step, so that 10,000 of them hold that size.
    // A part is held in memory until it is sent. With growing parts that memory follows the data a backup really
    // stores: an incremental of a large disk gets along with small parts, where parts of one size would all have to be
    // as large as the full disk needs.
    //
    struct S3PartPlan
    {
        static constexpr int kMaxParts = 10000;
        static constexpr uint64_t kMiB = 0x100000;

        // S3 refuses a part under 5 MiB, unless it is the last one, and a part over 5 GiB.
        static constexpr uint64_t kSmallestPart = 5 * kMiB;

        // A part is sent once it has reached its size, with what is left of the chunk that filled it, up to this much.
        static constexpr uint64_t kPartRoom = 3 * kMiB;
        static constexpr uint64_t kLargestPart = 5 * 1024 * kMiB - kPartRoom;

        uint64_t first = kSmallestPart;
        uint64_t step = 0;

        // The largest size the data file of a disk can reach. What does not compress grows a little: by the frame of
        // its chunk and, encrypted, by the tag, together under 3 % for a chunk of 4 KiB and less for a larger one.
        static uint64_t largestDataFile(uint64_t diskBytes)
        {
            return diskBytes + diskBytes / 32 + kMiB;
        }

        // The largest disk whose data file the parts can always hold, about 47 TiB.
        static constexpr uint64_t largestDisk()
        {
            return (kMaxParts * kLargestPart - kMiB) / 33 * 32;
        }

        // Plans the parts for a disk. Returns false for a disk over largestDisk().
        static bool make(uint64_t diskBytes, S3PartPlan &plan)
        {
            plan = S3PartPlan();

            if (diskBytes > largestDisk()) {
                return false;
            }

            const uint64_t average = (largestDataFile(diskBytes) + kMaxParts - 1) / kMaxParts;
            if (average <= kSmallestPart) {
                return true;
            }

            // The sizes rise evenly around the average, from the smallest part as long as the last one stays within
            // the largest.
            if (2 * average > kLargestPart + kSmallestPart) {
                plan.first = 2 * average - kLargestPart;
            }
            plan.step = (2 * (average - plan.first) + kMaxParts - 2) / (kMaxParts - 1);

            return true;
        }

        // The size at which the part with this number, counted from 1, is sent.
        uint64_t size(int number) const
        {
            return std::min(first + step * static_cast<uint64_t>(number - 1), kLargestPart);
        }
    };
}
