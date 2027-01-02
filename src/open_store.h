// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store with its keys, for everything that reads or writes blocks in it
//
#pragma once

#include <memory>
#include <mutex>
#include <string>

#include "block_codec.h"
#include "repository_io.h"

namespace Abr
{
    struct OpenStore
    {
        ~OpenStore();

        std::string path; // the folder of the store in the repository
        StoreDescription description = {};
        StoreInfo info;
        std::shared_ptr<IBlockStore> blocks; // as a reader sees it

        // Set for an encrypted store that was opened with its key
        StoreKeys keys = {};
        KeyCheck keyCheck = KeyCheck::NOT_CHECKED;

        // Without the keys it can still tell what a block says in its header
        std::unique_ptr<BlockCodec> codec;

        bool hasKeys() const { return !info.encrypted || keyCheck == KeyCheck::MATCHES; }
    };

    //
    // Opens the stores of a repository. Deriving the key of an encrypted store takes a good part of a second and 64 MiB
    // on purpose, and every index of a chain names the same store, so the last store is kept.
    // Its description is read again each time: only the derivation is saved.
    //
    class OpenStores
    {
    public:
        OpenStores() = default;
        ~OpenStores();

        OpenStores(const OpenStores &) = delete;
        OpenStores &operator=(const OpenStores &) = delete;

        // A wrong key opens the store as well, which keyCheck tells. Null with error when there is no such store.
        std::shared_ptr<const OpenStore> open(IRepositoryIo &io, const std::string &path, const std::string &key,
                                              std::string &error);

    private:
        std::mutex m_lock;
        std::shared_ptr<const OpenStore> m_last;
        std::string m_lastKey;
    };
}
