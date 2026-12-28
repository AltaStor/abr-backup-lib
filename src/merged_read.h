// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Which stored chunks one read of a data file takes together
//
#pragma once

#include "abr_backup.h"

namespace Abr
{
    //
    // A backup is written in the order of the disk, so chunks that are read one after another mostly lie side by side
    // in the data file. This is the part of the file that one read of such neighbours covers.
    //
    class MergedRead
    {
    public:
        // What may lie unread between two chunks. Skipping less than this costs more than reading it.
        static constexpr uint32_t kMaxGap = 64 * 1024;

        explicit MergedRead(const Range &chunk)
            : m_begin(chunk.offset)
            , m_end(chunk.offset + chunk.length)
        {}

        // Extends the read to the next chunk, unless that one lies elsewhere or the read would get longer than limit.
        bool add(const Range &chunk, uint32_t limit)
        {
            if (chunk.offset < m_begin || chunk.offset < m_end || chunk.offset - m_end > kMaxGap) {
                return false;
            }
            const uint64_t length = chunk.offset - m_begin + chunk.length;
            if (length > limit) {
                return false;
            }
            m_end = m_begin + length;
            return true;
        }

        uint64_t offset() const { return m_begin; }

        uint32_t length() const { return static_cast<uint32_t>(m_end - m_begin); }

    private:
        uint64_t m_begin;
        uint64_t m_end;
    };
}
