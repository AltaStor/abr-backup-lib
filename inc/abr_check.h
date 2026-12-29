// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The check of a stored backup against its checksums
//
#pragma once

#include <cstdint>
#include <functional>

#include "abr_backup.h"

namespace Abr
{
    // Gets each chunk of the backup and whether it is intact.
    using RangeChecked = std::function<void(uint32_t rangeIndex, bool intact)>;

    //
    // Checks every stored chunk of a backup against its checksum, without decrypting anything.
    // onRange is called on the caller's thread, in the order of the index. stopRequested is asked before each chunk and
    // while the caller waits for one, and true ends the check.
    //
    // Where the storage takes several chunks with one request, neighbours are read together, on the given number of
    // threads, or on the caller's with none. A chunk that does not pass there is read once more on its own, so a failed
    // request or a damaged chunk costs its neighbours nothing, and what is wrong with the chunk is on std::cerr
    // when onRange hears of it. Other storage is read chunk by chunk, on the caller's thread.
    //
    // Returns whether every chunk was checked. The check also ends early, without a call for the chunk it came to, when
    // the storage no longer gives out any data.
    //
    bool checkDataRanges(IRestore &backup, uint32_t threads, const std::function<bool()> &stopRequested,
                         const RangeChecked &onRange);
}
