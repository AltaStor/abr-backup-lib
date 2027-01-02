// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// The index of backup format version 2: a header and the names of a disk's blocks
//
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "abr_block_format.h"

namespace Abr
{
    // What the header of an index says
    struct Index2Info
    {
        uint64_t imageSize = 0;

        uint16_t sectorSize = 512;

        uint16_t phySectorSize = 512;

        uint32_t blockSize = 0;

        IndexKind kind = INDEX_FULL;

        NameAlgorithm nameAlgorithm = NAME_SHA256;

        bool encrypted = false;

        int level = 0; // the compression level the writer was set to for the blocks it stored

        uint64_t recordCount = 0;

        uint64_t recordsSize = 0; // length of the packed records in the file

        uint64_t origDataSize = 0; // bytes of disk data the records stand for

        uint64_t newBlocks = 0; // blocks the writer put into the store

        uint64_t newStoredSize = 0; // size of these block objects

        uint8_t storeId[16] = {};

        std::string store; // the folder of the store, relative to the folder of the index

        std::string parent; // the parent's index without its extension, relative likewise

        uint8_t parentDigest[32] = {};

        std::string writer; // name and version of the program that wrote the index
    };

    // How many blocks an image has, the short one at its end included
    constexpr uint64_t blockCount(uint64_t imageSize, uint32_t blockSize)
    {
        return imageSize / blockSize + (imageSize % blockSize ? 1 : 0);
    }

    // How long a block of an image is: the block size, or less for the last one
    constexpr uint32_t blockLength(uint64_t imageSize, uint32_t blockSize, uint64_t block)
    {
        const uint64_t left = imageSize - block * blockSize;
        return left < blockSize ? static_cast<uint32_t>(left) : blockSize;
    }

    // Whether a path may stand in a header: parts joined with '/', which may start with ".." parts, hold at least one
    // other part and no ".." after it, no empty part or ".", no backslash and no control character.
    bool isHeaderPath(const std::string &path);

    // Where a path of a header leads from the folder of its index, both taken from the top of the repository.
    // False for a path that may not stand in a header, and for one that leaves the repository.
    bool resolveHeaderPath(const std::string &folder, const std::string &path, std::string &resolved);

    // The path from a folder to a place, both given from the top of the repository, as it stands in a header
    std::string makeHeaderPath(const std::string &folder, const std::string &place);

    // Packs records into the Zstd frames of an index and adds them to packed
    bool packRecords(const BlockRecord *records, uint64_t count, std::vector<uint8_t> &packed, std::string &error);

    // Makes the whole index file of a backup: the header with its checksums followed by the packed records.
    // The records must be sorted by block. recordCount, recordsSize and origDataSize of info are worked out here.
    // indexKey is the index key of an encrypted store and null for a plain one. digest gets the index digest.
    bool buildIndex(const Index2Info &info, const std::vector<BlockRecord> &records, const uint8_t *indexKey,
                    std::vector<uint8_t> &file, std::string &digest, std::string &error);

    // Whether a backup may build on an index as its parent: the index has the digest the child recorded, and both
    // say the same of the store and of the disk. parentDigest is the index digest of the parent as it was read.
    bool checkParent(const Index2Info &child, const Index2Info &parent, const std::string &parentDigest,
                     std::string &error);

    // Works out what a chain holds for every block of the disk: the record of the newest index that has one.
    // The chain is given oldest first, each index with its records sorted by block. A block whose newest record is
    // one of zeros holds zeros and gets no record, so the result reads as the records of a full backup.
    void mergeChain(const std::vector<const std::vector<BlockRecord> *> &chain, std::vector<BlockRecord> &merged);

    //
    // Reads an index piece by piece: the header first, then the packed records in the order of the file, in pieces of
    // any size. The records are unpacked and checked as they come, so the packed bytes of a large index are never held
    // as a whole.
    //
    class IndexScanner
    {
    public:
        IndexScanner();
        ~IndexScanner();

        IndexScanner(const IndexScanner &) = delete;
        IndexScanner &operator=(const IndexScanner &) = delete;

        // Takes the 4096 header bytes and checks them. indexKey is the index key of the store when the caller holds it,
        // and the MAC of the index is checked with it at the end.
        bool begin(const void *header, const uint8_t *indexKey, std::string &error);

        const Index2Info &info() const;

        // Takes the next packed bytes and adds the records they complete to records
        bool feed(const void *packed, size_t length, std::vector<BlockRecord> &records, std::string &error);

        // Ends the read once recordsSize bytes were given: checks the number of records, their checksum and what they
        // add up to, and the MAC where a key was given. digest gets the index digest.
        bool finish(std::string &digest, std::string &error);

    private:
        struct State;
        std::unique_ptr<State> m_state;
    };
}
