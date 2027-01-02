// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2, as a backup and a restore see it
//
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "abr_block_format.h"
#include "block_codec.h"

namespace Abr
{
    // What a store tells about a name without a read of the block
    struct BlockState
    {
        bool stored = false;

        uint64_t size = 0; // size of the object

        // The SHA-256 of the object that the storage took when it received it, where it keeps one
        bool hasChecksum = false;
        uint8_t checksum[32] = {};

        // What the writer of the object said it was made with, where the storage keeps that beside the object
        bool hasEncoding = false;
        int level = 0;
        uint32_t encoding = 0;
    };

    enum class BlockWrite {
        WRITTEN,       // the store took the object
        ALREADY_STORED // the name was stored, and the store is as it was
    };

    //
    // The blocks of one store. A name is all it takes to find a block, so the calls share no state, and any number of
    // threads may make them at a time.
    //
    class IBlockStore
    {
    public:
        virtual ~IBlockStore() = default;

        // Reads the description of the store as it is stored, unchecked
        virtual bool readDescription(StoreDescription &description, std::string &error) = 0;

        // The counter of the store, which is 0 for a store that has none yet
        virtual bool readCounter(uint64_t &counter, std::string &error) = 0;

        // Whether every block of the store is known to be the block of its name. A backup reuses such a block as it
        // is; in another store it first compares what the storage keeps of the object with its own.
        virtual bool holdsCheckedBlocks() const = 0;

        // Tells whether a name is stored. A hidden block is not.
        virtual bool ask(const BlockName &name, BlockState &state, std::string &error) = 0;

        // Stores the object of a block under its name, unless the name is stored
        virtual bool put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                         std::string &error) = 0;

        // Reads the object of a name. found is false for a name that is not stored, which is no failure.
        // An object longer than maxLength is no block of the store and fails the call.
        virtual bool get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                         std::string &error) = 0;
    };
}
