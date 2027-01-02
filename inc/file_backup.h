// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor file backup definitions
//
#pragma once

#include "abr_backup.h"

namespace Abr
{
    class IRepositoryIo;
    class OpenStores;

    class FileBackupManager : public IBackupManager, public std::enable_shared_from_this<FileBackupManager>
    {
    public:
        FileBackupManager();

        ~FileBackupManager() override;

        bool initialize(const Abr::BackupManagerParams& params) override;

        bool listBackups(const std::string &path, std::vector<std::string> &backups) override;

        bool createBackup(const std::string &path, const std::string &name, const BackupInfo& info,
                     std::shared_ptr<IBackup> &pBackup, const std::string encryptionKey = "") override;

        bool openBackup(const std::string &path, const std::string &name,
                     std::shared_ptr<IRestore> &pRestore, const std::string decryptionKey = "") override;

        bool loadMetaData(const std::string &path, const std::string &name, std::ostream &metaData) override;

        bool saveMetaData(const std::string &path, const std::string &name, std::istream &metaData) override;

        bool deleteBackup(const std::string &path, const std::string &name) override;

        bool listNames(const std::string &path, bool recursive, std::vector<StoredName> &names) override;

        MetaDataPresence metaDataPresence(const std::string &path, const std::string &name) override;

        bool readBackupInfo(const std::string &path, const std::string &name, BackupInfo &info) override;

        bool readIndexDigest(const std::string &path, const std::string &name, std::string &digest) override;

        bool createBlockStore(const BlockStoreParams &params, const std::string &key, std::string &store) override;

        bool mergeBackups(const std::string &path, const std::string &newest, const std::string &name,
                          const std::string &key, BackupInfo &info) override;

        bool runStoreTask(const StoreTaskParams &params, const std::string &key, StoreReport &report) override;

        bool acceptBlocks(const std::string &store, const std::string &session, const std::string &key,
                          uint32_t threads, AcceptedBlocks &result) override;

    private:
        // What backups of format version 2 are read and written with
        std::unique_ptr<IRepositoryIo> m_io;
        std::unique_ptr<OpenStores> m_stores;
    };

}
