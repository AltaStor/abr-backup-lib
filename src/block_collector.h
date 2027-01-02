// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What the owner of a block store does with it as a whole: the removal of blocks that no backup names, and its checks
//
#pragma once

#include <memory>
#include <string>

#include "abr_backup.h"
#include "open_store.h"
#include "repository_io.h"

namespace Abr
{
    //
    // Every task starts from the indexes: it reads each backup below the folder of the store that names the store, and
    // so knows the blocks that are in use. A pass over the store then tells what is stored beside them, and what is
    // not stored although a backup names it.
    //
    // Blocks go in two steps. A block that no backup names, and that was stored longer ago than the waiting time, is
    // hidden: a writer does not find it and stores it again. A hidden block is deleted for good by a later run, once
    // it has been hidden for the waiting time and still no backup names it; one that a backup names by then is put
    // back. A backup that was being written while its blocks were hidden loses nothing that way.
    //
    // An index that cannot be read may name any block. A run that meets one hides and deletes nothing.
    //
    bool runStoreTask(const std::shared_ptr<IBackupManager> &manager, IRepositoryIo &io, OpenStores &stores,
                      const StoreTaskParams &params, const std::string &key, StoreReport &report, std::string &error);

    // Takes the blocks that the writers of a session left beside their indexes into the store, each one read and
    // compared with its name first. session is the folder of the indexes.
    bool acceptSessionBlocks(IRepositoryIo &io, OpenStores &stores, const std::string &store,
                             const std::string &session, const std::string &key, uint32_t threads,
                             AcceptedBlocks &result, std::string &error);
}
