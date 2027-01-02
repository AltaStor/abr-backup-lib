// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What a backup of format version 2 needs of a repository besides its block store: the files of its own
//
#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>

#include "block_store.h"

namespace Abr
{
    //
    // The files of a repository, each named by its path from the top of the repository with '/' between the parts.
    // The calls share no state, and any number of threads may make them at a time.
    //
    class IRepositoryIo
    {
    public:
        virtual ~IRepositoryIo() = default;

        // Reads up to length bytes of a file from an offset on. got is less than length at the end of the file,
        // and found is false for a file that is not there, which is no failure.
        virtual bool readPiece(const std::string &name, uint64_t offset, size_t length, void *buffer, size_t &got,
                               bool &found, std::string &error) = 0;

        // Writes a whole file that must not be there yet, and makes it last through a crash.
        // The file is there whole or not at all. exists tells a name that is taken from any other failure.
        virtual bool writeNew(const std::string &name, const void *data, size_t length, bool &exists,
                              std::string &error) = 0;

        // The same, with the file held against deletion from the moment it is written. Storage that can hold
        // nothing refuses a hold.
        virtual bool writeNewHeld(const std::string &name, const void *data, size_t length, const BlockHold &hold,
                                  bool &exists, std::string &error)
        {
            if (hold.wanted()) {
                error = "this storage holds no file against deletion";
                return false;
            }
            return writeNew(name, data, length, exists, error);
        }

        // Removes a file. One that is not there counts as removed.
        virtual bool remove(const std::string &name, std::string &error) = 0;

        // The block store in a folder of the repository. session is the folder of a writer that leaves its new
        // blocks beside its index for the owner of the store, where the repository works that way, and empty for
        // a writer that owns the store and for a reader.
        virtual std::shared_ptr<IBlockStore> openBlockStore(const std::string &store, const std::string &session) = 0;

        // Makes the store in a folder that has none
        virtual bool createBlockStore(const std::string &store, const StoreDescription &description,
                                      std::string &error) = 0;
    };
}
