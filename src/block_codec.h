// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Blocks of backup format version 2: their names, and the objects they are stored as
//
#pragma once

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "abr_block_format.h"

namespace Abr
{
    using BlockName = std::array<uint8_t, BLOCK_NAME_SIZE>;

    // The name as a file name or the last part of an object key: 64 lower case hex digits
    std::string blockNameText(const BlockName &name);

    // The name that 64 lower case hex digits spell. False for any other text, so that a file of another kind is not
    // taken for a block.
    bool parseBlockName(const std::string &text, BlockName &name);

    // Where a block lies in its store: "3f/a9/3fa9...c2", the first two bytes of the name as its two folder levels
    std::string blockPath(const BlockName &name);

    // Whether the content holds nothing but zeros
    bool isZeroContent(const void *content, size_t length);

    // The keys of an encrypted store, each derived from the key of the store
    struct StoreKeys
    {
        uint8_t names[32];  // gives a content its name
        uint8_t blocks[32]; // gives a name the key of its block
        uint8_t nonces[32]; // gives a header and payload their nonce
        uint8_t index[32];  // authenticates an index

        bool derive(const uint8_t storeKey[32], const uint8_t storeId[16]);
    };

    // What a stored object says about itself in its header, without a look at the payload
    struct BlockObjectInfo
    {
        uint32_t origLength = 0;
        int level = 0;
        uint32_t encoding = 0;
        bool compressed = false;
        bool encrypted = false;
    };

    //
    // Names blocks, makes the objects they are stored as and turns objects back into blocks.
    // All blocks of a store have one size and one way of naming, so a codec serves one store.
    // It keeps no state between calls, and any number of threads may use one codec at a time.
    //
    class BlockCodec
    {
    public:
        // The codec of a store without encryption, whose names are the SHA-256 of the content
        explicit BlockCodec(uint32_t blockSize);

        // The codec of an encrypted store, whose names are keyed
        BlockCodec(uint32_t blockSize, const StoreKeys &keys);

        ~BlockCodec();

        uint32_t blockSize() const { return m_blockSize; }

        bool encrypted() const { return m_encrypted; }

        // The version of the Zstd library in use, which objects made here name as their encoding
        static uint32_t ownEncoding();

        // The largest object a block of the store can be stored as
        size_t maxObjectSize() const { return BLOCK_HEADER_SIZE + m_blockSize + BLOCK_TAG_SIZE; }

        // The name of a block with this content. The length is that of the block: the block size, or less for the last
        // block of a disk.
        bool name(const void *content, uint32_t length, BlockName &name) const;

        // Makes the object a block is stored as, at the given compression level.
        // The same content, level and Zstd version give the same object, byte for byte, in an encrypted store too.
        bool encode(const BlockName &name, const void *content, uint32_t length, int level,
                    std::vector<uint8_t> &object, std::string &error) const;

        // Reads the header of an object and checks it, and the size of the object against it
        bool inspect(const void *object, size_t objectLength, BlockObjectInfo &info, std::string &error) const;

        // Turns an object back into the content of the block and checks it against the name it was asked for by.
        // content takes up to the block size. A block that is damaged, changed or another one than its name says fails,
        // and error tells which it is.
        bool decode(const BlockName &name, const void *object, size_t objectLength, void *content, uint32_t &length,
                    std::string &error) const;

    private:
        uint32_t m_blockSize;
        bool m_encrypted;
        StoreKeys m_keys = {};
    };
}
