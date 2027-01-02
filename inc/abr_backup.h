// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor backup definitions
//
#pragma once

#include <stdint.h>
#include <atomic>
#include <functional>
#include <vector>
#include <string>
#include <memory>

namespace Abr
{
    enum ImmutabilityMode {
        NONE = 0,
        GOVERNANCE = 1,
        COMPLIANCE = 2
    };

    // How the data key of an encrypted backup is protected by the key its caller gives
    enum KeyWrap : uint8_t {
        KEY_WRAP_SHA256 = 0, // AES-256-CTR with one SHA-256 of the key, which only older backups have
        KEY_WRAP_ARGON2ID = 1 // AES-256-GCM with an Argon2id key, which also tells a wrong key when a backup is opened
    };

    // What opening a backup found out about the key it was given
    enum class KeyCheck {
        NOT_CHECKED, // nothing to check, or the backup is one that tells a wrong key only where a chunk is decrypted
        MATCHES,
        DOES_NOT_MATCH
    };

    struct BackupInfo {
        uint64_t sectors; // total number of sectors in the original data

        uint16_t sectorSize; // sector size of the original data

        uint16_t phySectorSize; // physical sector size of the original data

        uint32_t alignment; // alignment of data chunks in the backup file

        uint32_t minDataBlock; // minimum size of a data block in the backup file

        uint32_t maxDataBlock; // maximum size of a data block in the backup file

        uint8_t compression; // 0 - none, 1-9 - Zstd compression level for the backup data

        uint8_t encryption; // 0 - none, 1 - AES-256-GCM encryption  

        // How the data key of an encrypted backup is protected, a KeyWrap value.
        // The library sets it: a new backup always gets KEY_WRAP_ARGON2ID, whatever the caller asks for.
        uint8_t keyWrap;

        // 0 - full, 1 - incremental. An incremental holds only the blocks that
        // changed since its parent, so it is not restorable on its own.
        uint8_t incremental;

        ImmutabilityMode m_immutabilityMode; // immutability mode of the backup, if any

        int m_immutabilityDays; // retention period of the backup, in days, if any

        // The moment the retention of the backup ends, in seconds since the Unix epoch (UTC), if any.
        // When set it takes the place of m_immutabilityDays, so that a caller holding several backups
        // until the same moment gets the same date on all of them, however long each one takes to write.
        int64_t m_immutabilityUntil;

        uint64_t orig_data_size; // total size of the original data in bytes

        uint64_t stored_data_size; // total size of the stored and optionally compressed data in bytes

        // SHA-256 of the whole index, header and records, in lower case hex.
        // It is set once a backup is finalized and when one is opened, and stays empty where the header alone was read.
        // The index holds a checksum of every chunk, so a caller that keeps this value apart from the backup can tell
        // the backup from another one and from a changed one.
        std::string indexDigest;

        // The format version of the backup: 2 for one whose blocks are in a block store, 1 or 0 for any other
        uint8_t formatVersion;

        // The rest is set for a backup of format version 2 only.
        // The paths are those from the top of the repository, with '/' between their parts.

        uint32_t blockSize; // size of its blocks in bytes

        std::string store; // folder of the block store

        // Path and name of the backup that an incremental builds on. A full backup may be given one as well: blocks
        // that did not change since are then known to be stored, and the full still stands on its own.
        // A backup that was written or opened names here what its index names: the parent of an incremental,
        // and the newest backup of the chain that a merged full was made from.
        std::string parent;

        bool merged; // a full backup that was made from the indexes of a chain

        // How many blocks the writer of the backup put into the store, whose size is stored_data_size.
        // The other blocks of the backup were stored before.
        uint64_t newBlocks;

        // A writer that shares the repository leaves its new blocks in the folder .blocks beside the index, for
        // the owner of the store to check and move in. Without it the writer puts them into the store.
        // Storage in which every writer writes into the store, as S3 does, takes no notice of it.
        bool blocksBesideIndex;
    };

    // What comparing the data file with the index found out, without a read of the file
    enum class DataFileCheck {
        NOT_CHECKED, // nothing is wrong with what the storage tells, and it has no checksum of the whole file to compare
        MATCHES, // the storage was given the data that the index describes, which does not say it still holds it intact
        DIFFERS, // the file is missing or is not the one that the index describes
        FAILED // the storage did not tell
    };

    //
    // Backup interface
    //
    class IBackup
    {
    public:
        virtual const BackupInfo& getInfo() = 0;

        virtual bool saveDataRange(void *pDataBuf, uint32_t dataLength, uint64_t origOffset) = 0;

        virtual bool finalizeBackup(bool abort = false) = 0;
    };

    //
    // Restore interface
    //
    struct Range {
        Range(uint64_t offset_, uint32_t length_)
            : offset(offset_)
            , length(length_)
        {}

        uint64_t offset;
        uint32_t length;
    };

    //
    // loadDataRange, checkDataRange and the calls for merged reads may be called from several threads at once:
    // the storage backends read at an offset of their own. The other calls are made by one thread at a time.
    //
    class IRestore
    {
    public:
        virtual const BackupInfo& getInfo() = 0;

        virtual bool getDataRanges(std::vector<Range> &ranges) = 0;

        virtual bool loadDataRange(uint32_t rangeIndex, void *pDataBuf, uint32_t length, uint32_t offset) = 0;

        virtual bool checkDataRange(uint32_t rangeIndex, std::vector<char> &tempBuf) = 0;

        // Merged reads: a caller that wants several chunks reads the part of the data file that holds them at once, and
        // then decodes or checks each one from there.

        // The most bytes to read at once. 0 for storage that gains nothing by it, which is read chunk by chunk.
        virtual uint32_t maxMergedRead() const { return 0; }

        // Where each data range is stored in the data file, by range index
        virtual bool getStoredRanges(std::vector<Range> &) { return false; }

        // Reads length bytes at offset from the data file. A failure is told in error and not reported, as the caller
        // has another way to the chunks. The read is given up when another thread sets stop.
        virtual bool readStored(uint64_t /*offset*/, uint32_t /*length*/, void * /*pBuf*/, std::string & /*error*/,
                                const std::atomic<bool> & /*stop*/)
        {
            return false;
        }

        // Checks the stored chunk of a data range, and decodes it to the whole range
        virtual bool decodeStored(uint32_t, const void *, void *) { return false; }

        // Whether the stored chunk of a data range matches its checksum, without a report
        virtual bool checkStored(uint32_t, const void *) { return false; }

        // Whether the storage gives out nothing any more, after a read waited for it in vain. A chunk that cannot be
        // read then says nothing about the backup.
        virtual bool storageIsDown() { return false; }

        // Compares the size of the data file, and the checksum the storage took when it got the file, with the index.
        // One request serves a file of any size. With anything but MATCHES, reason says what was found.
        virtual DataFileCheck checkDataFile(std::string & /*reason*/) { return DataFileCheck::NOT_CHECKED; }

        // Whether the key given on opening is the key of the backup.
        // A backup opened with a key that does not match stays open for everything but its data.
        virtual KeyCheck keyCheck() { return KeyCheck::NOT_CHECKED; }

        // Whether checkDataRange() cannot look at the data without the key of the backup. It then only tells that
        // a block is stored and says of itself what it should, so what it finds intact is not proven to be.
        virtual bool checksNeedKey() { return false; }

        // Whether this backup was made from the one that comes before it in a chain. reason says why not.
        // Backups of format version 1 do not record it, so for them it is only told that both have that version.
        virtual bool buildsOn(IRestore &parent, std::string &reason)
        {
            if (parent.getInfo().formatVersion >= 2) {
                reason = "the backup before it has another format version";
                return false;
            }
            return true;
        }

        virtual bool close() = 0;

        virtual bool remove() = 0;
    };


    struct BackupManagerParams
    {
        uint32_t m_size; // size of the structure, used for versioning and validation

        bool m_createFolderIfMissing = false;

        std::string m_folder; // folder path or bucket name

        // A file storage folder may let its group write, as one an admin shares over SMB by hand for the hosts
        // that write into it. Others must still have no access to it.
        bool m_groupMayWrite = false;
    };

    //
    // A name a storage location holds: a backup, a metadata blob, or both under the same name
    //
    struct StoredName
    {
        std::string name; // relative to the listed path, subfolders joined with '/'

        bool backup = false; // an index is stored under the name, so a backup is there

        bool metadata = false; // a metadata blob is stored under the name
    };

    //
    // Whether a metadata blob is stored under a name, so a caller can tell a missing blob from one
    // that cannot be read
    //
    enum class MetaDataPresence {
        PRESENT,
        ABSENT,
        UNKNOWN // the storage did not say, for example because a folder on the way cannot be read
    };

    struct BackupFolderInfo
    {
        ImmutabilityMode m_immutabilitySupported = ImmutabilityMode::NONE;
        
        ImmutabilityMode m_immutabilityCurrent = ImmutabilityMode::NONE;

        int m_immutabilityDays = 0; // how long new backups are retained, in days
    };

    // What a new block store of format version 2 is made with
    struct BlockStoreParams
    {
        // The folder the store is for, from the top of the repository: that of a job, or nothing for the top.
        // The store is made in its folder .blocks, which no listing enters, in a folder that is named by its ID.
        std::string folder;

        uint32_t blockSize = 0; // one of the sizes a store may have, from 64 KiB to 4 MiB

        bool common = false; // shared by jobs, and not the store of one

        std::string owner; // ID of the server that makes it, if it has one
    };

    // What is done to a block store as a whole, by whoever owns it
    enum class StoreTask {
        COLLECT, // removes the blocks that no backup names: hides them, and deletes those that were hidden before
        CHECK,   // compares what the backups name with what is stored, without a read of any block
        VERIFY   // also reads every stored block and compares it with its name; one that fails is hidden
    };

    struct StoreTaskParams
    {
        StoreTask task = StoreTask::CHECK;

        std::string store; // folder of the block store, from the top of the repository

        // How long a block stays after it was stored before it is hidden, and how long a hidden one stays before it
        // is deleted. A backup that is being written names its blocks only at its end, and this is its time.
        int64_t waitingSeconds = 24 * 3600;

        bool reportOnly = false; // tells what it would do and changes nothing

        uint32_t threads = 8;

        int64_t now = 0; // the time to go by, in seconds since 1970 by the clock of the storage; 0 for the clock here

        std::function<bool()> stopRequested;

        // Told after each block that a task reads: how many are read, and how many there are
        std::function<void(uint64_t, uint64_t)> progress;
    };

    // A block that a backup names and that is missing or damaged
    struct StoreBlockProblem
    {
        std::string block; // its name, in hex

        std::string reason;

        std::vector<std::string> backups; // the first few backups that name it, by their paths

        uint64_t backupCount = 0; // how many name it
    };

    struct StoreReport
    {
        uint64_t backups = 0; // backups that name the store

        uint64_t namedBlocks = 0; // different blocks they name

        // What the store held when the task went over it
        uint64_t storedBlocks = 0;
        uint64_t storedBytes = 0;

        // Of these, the blocks that no backup names. The young ones among them stay for now.
        uint64_t unnamedBlocks = 0;
        uint64_t unnamedBytes = 0;

        uint64_t hiddenBefore = 0; // blocks that were hidden when the task started

        // What the task did, or with reportOnly would have done
        uint64_t hiddenBlocks = 0;
        uint64_t hiddenBytes = 0;
        uint64_t purgedBlocks = 0;
        uint64_t purgedBytes = 0;
        uint64_t putBackBlocks = 0;

        uint64_t heldBlocks = 0; // hidden blocks that the storage keeps under a lock, and that stay hidden

        uint64_t leftovers = 0; // unfinished files of killed writers that were removed

        uint64_t counter = 0; // the counter of the store after the task

        // Blocks that a backup names and the store does not hold, and blocks that are not what their names say.
        // The lists hold the first hundred of each.
        uint64_t missingBlocks = 0;
        std::vector<StoreBlockProblem> missing;
        uint64_t damagedBlocks = 0;
        std::vector<StoreBlockProblem> damaged;

        // Of the damaged ones, the blocks that had the right version below what was put on top of it, and have it
        // as their newest again
        uint64_t restoredBlocks = 0;

        // Backups below the folder of the store whose indexes could not be read, each with the reason.
        // Such a backup may name any block, so a task that meets one hides and deletes nothing.
        std::vector<std::string> unreadBackups;
        bool removalsSkipped = false;
    };

    // What came of taking the new blocks of a session into their store
    struct AcceptedBlocks
    {
        // Blocks that went into the store
        uint64_t movedBlocks = 0;
        uint64_t movedBytes = 0;

        uint64_t storedBlocks = 0; // blocks that the store held already, whose copies were dropped

        uint64_t leftovers = 0; // unfinished files of the writer that were removed

        // Files that are not the blocks of their names, each with the reason.
        // When there is one, no block of the session went into the store.
        std::vector<std::string> refused;
    };

    //
    // Interface of a backup manager
    //
    class IBackupManager
    {
    public:
        virtual ~IBackupManager() = default;

        virtual bool initialize(const BackupManagerParams& params) = 0;
        
        virtual bool listBackups(const std::string &path, std::vector<std::string> &backups) = 0;

        virtual bool createBackup(const std::string &path, const std::string &name, const BackupInfo& info,
                         std::shared_ptr<IBackup> &pBackup, const std::string encryptionKey = "") = 0;
        
        virtual bool openBackup(const std::string &path, const std::string &name,
                         std::shared_ptr<IRestore> &pRestore, const std::string decryptionKey = "") = 0;

        virtual bool loadMetaData(const std::string &path, const std::string &name, std::ostream &metaData) = 0;

        virtual bool saveMetaData(const std::string &path, const std::string &name, std::istream &metaData) = 0;

        virtual bool deleteBackup(const std::string &path, const std::string &name) = 0;

        // Lists the names stored under path that hold a backup, metadata or both, sorted by name. With recursive
        // the names in every subfolder are listed too, as "subfolder/name". The default lists the backups of
        // path alone, for a storage that cannot tell more.
        virtual bool listNames(const std::string &path, bool recursive, std::vector<StoredName> &names)
        {
            if (recursive) {
                return false;
            }
            std::vector<std::string> backups;
            if (!listBackups(path, backups)) {
                return false;
            }
            for (const auto &backup : backups) {
                StoredName entry;
                entry.name = backup;
                entry.backup = true;
                names.push_back(entry);
            }
            return true;
        }

        // Reads what a backup says about itself from its index header and, from storage that holds backups
        // immutable, the hold it is under. The index records stay unread, which verify is what checks.
        // May be called from several threads at once, as loadMetaData() and metaDataPresence() may.
        virtual bool readBackupInfo(const std::string &path, const std::string &name, BackupInfo &info)
        {
            std::shared_ptr<IRestore> pRestore;
            if (!openBackup(path, name, pRestore)) {
                return false;
            }
            info = pRestore->getInfo();
            return pRestore->close();
        }

        // The SHA-256 of a stored index as it is, also of one that is damaged and that no backup can be opened from.
        // False when the storage does not give out the whole file, so a digest is never the sign of a failed read.
        virtual bool readIndexDigest(const std::string &, const std::string &, std::string &)
        {
            return false;
        }

        // Tells whether a metadata blob is stored under the name
        virtual MetaDataPresence metaDataPresence(const std::string &, const std::string &)
        {
            return MetaDataPresence::UNKNOWN;
        }

        // Makes a block store for backups of format version 2, an encrypted one when there is a key.
        // store gets its folder from the top of the repository, which is what BackupInfo::store takes.
        virtual bool createBlockStore(const BlockStoreParams &, const std::string & /*key*/, std::string & /*store*/)
        {
            return false;
        }

        // Writes a full backup that holds what a chain of format version 2 adds up to.
        // It is made from the indexes alone: no block is read or written.
        // newest is the last backup of the chain, which names the others, and info gets what the new one says of itself.
        // The chain can be deleted afterwards.
        virtual bool mergeBackups(const std::string & /*path*/, const std::string & /*newest*/,
                                  const std::string & /*name*/, const std::string & /*key*/, BackupInfo &)
        {
            return false;
        }

        // Takes the blocks that the writers of a session left beside their indexes into the store, for the owner of
        // the store, see BackupInfo::blocksBesideIndex. Each block is read and compared with its name first, which
        // needs the key of an encrypted store, and no block goes in if one fails. session is the folder of the
        // indexes, from the top of the repository. Storage in which every writer writes into the store has nothing to
        // take.
        virtual bool acceptBlocks(const std::string & /*store*/, const std::string & /*session*/,
                                  const std::string & /*key*/, uint32_t /*threads*/, AcceptedBlocks &)
        {
            return false;
        }

        // Removes the unused blocks of a store of format version 2, or checks the store, see StoreTask.
        // Only the owner of a store runs it, and not while a backup writes into the store.
        virtual bool runStoreTask(const StoreTaskParams &, const std::string & /*key*/, StoreReport &)
        {
            return false;
        }

        // Changes the immutability a stored backup is already held under to the
        // given mode and period, the period counted from now. Storage that
        // holds nothing immutable has no retention to change and refuses.
        virtual bool updateRetention(const std::string &, const std::string &, ImmutabilityMode, int)
        {
            return false;
        }

        // The same, held until the given moment, in seconds since the Unix epoch (UTC).
        virtual bool updateRetentionUntil(const std::string &, const std::string &, ImmutabilityMode, int64_t)
        {
            return false;
        }

        const BackupFolderInfo& getFolderInfo() const {
            return m_folderInfo;
        };
         
        const std::string& getFolder() const {
            return m_folder;
        }

    protected:
        std::string m_folder;

        BackupFolderInfo m_folderInfo;
    };

    //
    // Factory method to create a backup manager instance based on the specified mode and parameters
    //
    std::shared_ptr<Abr::IBackupManager> createBackupManager(const std::string &mode, const Abr::BackupManagerParams& params);
}
