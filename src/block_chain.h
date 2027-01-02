// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Chains of backups of format version 2: opening one from its newest backup, and merging one into a full backup
//
#pragma once

#include <memory>
#include <string>
#include <vector>

#include "block_restore.h"

namespace Abr
{
    // What an index says wrote it
    inline constexpr const char *INDEX_WRITER_NAME = "abr-backup-lib";

    // Splits the place of a backup, a path from the top of the repository, into its folder and its name there.
    // A caller may give a part of the folder with the name, and what an index says is relative to the whole of it.
    void splitPlace(const std::string &place, std::string &folder, std::string &name);

    // Opens a backup and everything it builds on, the newest first. Each one has to be what the one after it was made
    // from, down to a full backup.
    bool openBlockChain(const std::shared_ptr<IBackupManager> &manager, IRepositoryIo &io, OpenStores &stores,
                        const std::string &place, const std::string &key,
                        std::vector<std::unique_ptr<BlockRestore>> &chain, std::string &error);

    // What such a chain holds for every block of the disk, as the records of a full backup
    void mergeBlockChain(const std::vector<std::unique_ptr<BlockRestore>> &chain, std::vector<BlockRecord> &records);

    // Makes sure that blocks an index is about to name are still stored, when the counter of the store was raised
    // since counter was read from it: blocks were hidden in between.
    bool checkStillStored(IBlockStore &store, uint64_t counter, const std::vector<BlockName> &names,
                          std::string &error);

    // Writes the merged full of a chain
    bool writeMergedFull(const std::shared_ptr<IBackupManager> &manager, IRepositoryIo &io, OpenStores &stores,
                         const std::string &newest, const std::string &place, const std::string &key, BackupInfo &info,
                         std::string &error);

    // Makes a store with a new ID. store gets its folder.
    bool makeBlockStore(IRepositoryIo &io, const BlockStoreParams &params, const std::string &key, std::string &store,
                        std::string &error);
}
