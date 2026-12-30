// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::FileBackupManager
//
// Unlike the core tests these run against a real directory, because what they
// check is exactly what a filesystem provides: which paths are accepted as a
// repository, what permissions the created folders and files end up with, and
// what a listing and a delete see. Every test gets its own temporary directory,
// which is removed again when it ends.
//

#include <gtest/gtest.h>

#include <algorithm>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#ifndef _WIN32
#include <unistd.h>
#endif

#include "abr_backup_format.h"
#include "file_backup.h"

#include "test_support.h"

#ifdef __linux__
#include <fcntl.h>
#include <sys/syscall.h>

namespace
{
    // Where the names of the flushed files go while a test asks for them
    std::vector<std::string> *flushedNames = nullptr;

    // The name of the file or folder whose flush fails, when a test set one
    std::string failingFlush;

    // What the kernel is asked to send of a file that is being written, while a test asks for it
    struct SentRange {
        off64_t from;
        off64_t to;
        bool waited;
    };
    std::vector<SentRange> *sentRanges = nullptr;

    // The error that sending fails with, when a test set one
    int failingSend = 0;
}

// Takes the place of the C library's sync_file_range in the whole test program, as fsync below does.
extern "C" int sync_file_range(int fd, off64_t offset, off64_t length, unsigned int flags)
{
    if (sentRanges) {
        sentRanges->push_back({ offset, offset + length, (flags & SYNC_FILE_RANGE_WAIT_AFTER) != 0 });
    }
    if (failingSend != 0) {
        errno = failingSend;
        return -1;
    }
    return static_cast<int>(::syscall(SYS_sync_file_range, fd, offset, length, flags));
}

// Takes the place of the C library's fsync in the whole test program.
// It notes the name of what is flushed, fails for the name a test chose, and flushes as usual otherwise.
extern "C" int fsync(int fd)
{
    if (flushedNames || !failingFlush.empty()) {
        std::error_code ec;
        const std::string name =
            std::filesystem::read_symlink("/proc/self/fd/" + std::to_string(fd), ec).filename().string();

        if (flushedNames) {
            flushedNames->push_back(name);
        }
        if (name == failingFlush) {
            errno = EIO;
            return -1;
        }
    }
    return static_cast<int>(::syscall(SYS_fsync, fd));
}
#endif

namespace
{
    namespace fs = std::filesystem;

    const std::string kPath = "vm-01";
    const std::string kName = "daily";

    Abr::BackupInfo defaultInfo()
    {
        Abr::BackupInfo info = {};

        info.sectors = 0x10000;
        info.sectorSize = 512;
        info.phySectorSize = 512;

        return info;
    }

    class FileBackupManagerTest : public testing::Test
    {
    protected:
        // A manager on the temporary directory, ready to use.
        std::shared_ptr<Abr::FileBackupManager> openManager(bool createIfMissing = false,
                                                            const std::string &folder = "",
                                                            bool groupMayWrite = false)
        {
            Abr::BackupManagerParams params;
            params.m_size = sizeof(params);
            params.m_createFolderIfMissing = createIfMissing;
            params.m_folder = folder.empty() ? tempDir.str() : folder;
            params.m_groupMayWrite = groupMayWrite;

            auto manager = std::make_shared<Abr::FileBackupManager>();
            if (!manager->initialize(params)) {
                return nullptr;
            }

            return manager;
        }

        // Writes and commits a backup holding one range of `original`.
        void writeBackup(const std::shared_ptr<Abr::FileBackupManager> &manager,
                         const std::vector<char> &original, const std::string &path = kPath,
                         const std::string &name = kName)
        {
            std::shared_ptr<Abr::IBackup> backup;
            ASSERT_TRUE(manager->createBackup(path, name, defaultInfo(), backup));

            auto bytes = original;
            ASSERT_TRUE(backup->saveDataRange(bytes.data(), static_cast<uint32_t>(bytes.size()), 0));
            ASSERT_TRUE(backup->finalizeBackup());
        }

#ifdef __linux__
        // Writes a backup of `megabytes` of data that does not compress, and tells whether every part was taken
        // and the backup was finalized.
        bool writeLargeBackup(const std::shared_ptr<Abr::FileBackupManager> &manager, uint64_t megabytes)
        {
            Abr::BackupInfo info = defaultInfo();
            info.sectors = (megabytes << 20) / info.sectorSize;

            std::shared_ptr<Abr::IBackup> backup;
            if (!manager->createBackup(kPath, kName, info, backup)) {
                return false;
            }
            auto block = ut::randomBuffer(1 << 20, 1);
            for (uint64_t done = 0; done < megabytes; ++done) {
                if (!backup->saveDataRange(block.data(), static_cast<uint32_t>(block.size()), done << 20)) {
                    return false;
                }
            }
            return backup->finalizeBackup();
        }
#endif

        ut::TempDir tempDir;
    };

    //
    // Setting up a repository
    //

    TEST_F(FileBackupManagerTest, InitializeRejectsAnEmptyFolderName)
    {
        Abr::BackupManagerParams params;
        params.m_size = sizeof(params);
        params.m_createFolderIfMissing = true;
        params.m_folder = "";

        // Even with permission to create the folder there is nothing to create.
        ut::CerrCapture cerr;
        Abr::FileBackupManager manager;
        EXPECT_FALSE(manager.initialize(params));
        EXPECT_TRUE(cerr.contains("Folder name is empty")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, InitializeRejectsAMissingFolder)
    {
        const std::string missing = (tempDir / "not-there").string();

        ut::CerrCapture cerr;
        EXPECT_EQ(openManager(false, missing), nullptr);
        EXPECT_TRUE(cerr.contains("Directory does not exist")) << cerr.text();
        EXPECT_FALSE(fs::exists(missing)) << "a rejected folder must not be created anyway";
    }

    TEST_F(FileBackupManagerTest, InitializeCreatesTheFolderWhenAsked)
    {
        const fs::path created = tempDir / "new-repo";

        ASSERT_NE(openManager(true, created.string()), nullptr);

        ASSERT_TRUE(fs::is_directory(created));

        // A repository holds backup data, so it must not be readable by others.
        if (ut::kPosixModes) {
            EXPECT_EQ(ut::modeOf(created), 0750u);
        }
    }

    TEST_F(FileBackupManagerTest, InitializeCreatesEveryMissingParentProtected)
    {
        const fs::path nested = tempDir / "tenant" / "site" / "repo";

        ASSERT_NE(openManager(true, nested.string()), nullptr);

        ASSERT_TRUE(fs::is_directory(nested));

        // create_directories() would apply the umask and leave the parents world
        // readable, so each level is created and tightened in turn.
        if (ut::kPosixModes) {
            EXPECT_EQ(ut::modeOf(tempDir / "tenant"), 0750u);
            EXPECT_EQ(ut::modeOf(tempDir.path() / "tenant" / "site"), 0750u);
            EXPECT_EQ(ut::modeOf(nested), 0750u);
        }
    }

    TEST_F(FileBackupManagerTest, InitializeRejectsAPathThatIsNotADirectory)
    {
        const fs::path file = tempDir / "a-file";
        ASSERT_TRUE(ut::writeWholeFile(file, { 'x' }));

        ut::CerrCapture cerr;
        EXPECT_EQ(openManager(false, file.string()), nullptr);
        EXPECT_TRUE(cerr.contains("is not a directory")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, InitializeRejectsAFolderThatIsTooPermissive)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to check on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::all, fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        // Without permission to fix the folder up, a world readable repository has
        // to be refused rather than used.
        ut::CerrCapture cerr;
        EXPECT_EQ(openManager(false), nullptr);
        EXPECT_TRUE(cerr.contains("expected 750 or stricter")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, InitializeTightensAFolderItWasAskedToSetUp)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to tighten on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::all, fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        ut::CerrCapture cerr;
        ASSERT_NE(openManager(true), nullptr);

        EXPECT_EQ(ut::modeOf(tempDir.path()), 0750u);
        EXPECT_TRUE(cerr.contains("Changed permissions")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, InitializeKeepsAStricterFolderAsItIs)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to keep on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::owner_all, fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        // Only the excess is removed; a repository that is already more private
        // than required stays that way.
        ASSERT_NE(openManager(true), nullptr);
        EXPECT_EQ(ut::modeOf(tempDir.path()), 0700u);
    }

    TEST_F(FileBackupManagerTest, InitializeRejectsAFolderTheGroupMayWriteInto)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to check on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::owner_all | fs::perms::group_all, fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        ut::CerrCapture cerr;
        EXPECT_EQ(openManager(false), nullptr);
        EXPECT_TRUE(cerr.contains("has permissions 770, expected 750 or stricter")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, InitializeTakesAFolderTheGroupMayWriteIntoWhenAllowed)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to check on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::owner_all | fs::perms::group_all, fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        // A folder shared with the hosts keeps the group's write, and nothing is changed.
        ASSERT_NE(openManager(false, "", true), nullptr);
        ASSERT_NE(openManager(true, "", true), nullptr);
        EXPECT_EQ(ut::modeOf(tempDir.path()), 0770u);
    }

    TEST_F(FileBackupManagerTest, InitializeRejectsAFolderOthersMayReachEvenWhenTheGroupMayWrite)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to check on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::owner_all | fs::perms::group_all | fs::perms::others_exec,
                        fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        ut::CerrCapture cerr;
        EXPECT_EQ(openManager(false, "", true), nullptr);
        EXPECT_TRUE(cerr.contains("has permissions 771, expected 770 or stricter")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, InitializeTightensOnlyWhatOthersHaveWhenTheGroupMayWrite)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to tighten on this platform";
        }

        std::error_code ec;
        fs::permissions(tempDir.path(), fs::perms::all, fs::perm_options::replace, ec);
        ASSERT_FALSE(ec);

        ut::CerrCapture cerr;
        ASSERT_NE(openManager(true, "", true), nullptr);

        EXPECT_EQ(ut::modeOf(tempDir.path()), 0770u);
        EXPECT_TRUE(cerr.contains("from 777 to 770")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, TheManagerReportsItsFolder)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        EXPECT_EQ(manager->getFolder(), tempDir.str());
    }

    //
    // Listing
    //

    TEST_F(FileBackupManagerTest, ListReturnsTheFinalizedBackups)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000), kPath, "daily"));
        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000), kPath, "weekly"));

        std::vector<std::string> backups;
        ASSERT_TRUE(manager->listBackups(kPath, backups));

        std::sort(backups.begin(), backups.end());
        EXPECT_EQ(backups, (std::vector<std::string>{ "daily", "weekly" }));
    }

    TEST_F(FileBackupManagerTest, ListIgnoresEverythingButTheIndexFiles)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        std::istringstream metaData("metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, metaData));

        // The data and metadata files belong to the same backup, so the listing
        // has to name it once, by its index.
        std::vector<std::string> backups;
        ASSERT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_EQ(backups, (std::vector<std::string>{ kName }));
    }

    TEST_F(FileBackupManagerTest, ListOfAMissingPathIsEmptyRatherThanAnError)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::vector<std::string> backups;
        EXPECT_TRUE(manager->listBackups("no-such-path", backups));
        EXPECT_TRUE(backups.empty());
    }

    //
    // Backing up and restoring
    //

    TEST_F(FileBackupManagerTest, ABackupRoundTripsThroughTheFilesystem)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        const auto original = ut::patternBuffer(0x2000, 0x2000);
        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, original));

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, kName, restore));

        std::vector<Abr::Range> ranges;
        ASSERT_TRUE(restore->getDataRanges(ranges));
        ASSERT_EQ(ranges.size(), 1u);
        EXPECT_EQ(ranges[0].length, original.size());

        std::vector<char> loaded(ranges[0].length, 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, original);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(FileBackupManagerTest, LoadsFromSeveralThreadsEachGetTheirOwnChunk)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // Sixteen chunks of 16 KiB, as ChainDecoder's threads load them from one backup at the same time.
        Abr::BackupInfo info = defaultInfo();
        info.maxDataBlock = 0x4000;
        const auto original = ut::randomBuffer(16 * 0x4000, 0x7ead);

        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kPath, kName, info, backup));
        auto bytes = original;
        ASSERT_TRUE(backup->saveDataRange(bytes.data(), static_cast<uint32_t>(bytes.size()), 0));
        ASSERT_TRUE(backup->finalizeBackup());

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, kName, restore));

        std::vector<Abr::Range> ranges;
        ASSERT_TRUE(restore->getDataRanges(ranges));
        ASSERT_EQ(ranges.size(), 16u);

        // Each thread walks the chunks from a different start, many times over.
        std::vector<int> mismatches(8, 0);
        std::vector<std::thread> threads;
        for (size_t t = 0; t < mismatches.size(); ++t) {
            threads.emplace_back([&, t] {
                std::vector<char> loaded(0x4000);
                for (int pass = 0; pass < 50; ++pass) {
                    for (size_t n = 0; n < ranges.size(); ++n) {
                        const size_t r = (n + t * 3) % ranges.size();
                        const bool ok = restore->loadDataRange(static_cast<uint32_t>(r), loaded.data(),
                                                               ranges[r].length, 0);
                        if (!ok || !std::equal(loaded.begin(), loaded.end(), original.begin() + ranges[r].offset)) {
                            ++mismatches[t];
                        }
                    }
                }
            });
        }
        for (auto &thread : threads) {
            thread.join();
        }

        EXPECT_EQ(mismatches, std::vector<int>(8, 0));
        EXPECT_TRUE(restore->close());
    }

    //
    // A backup can end up with no range at all in two ways: everything it was
    // given was empty and the empty block elimination dropped it, or it was
    // never given anything, which is what a no-change incremental looks like.
    // Both are valid backups made of an index without records and an empty data
    // file, and both have to round trip like any other backup.
    //

    TEST_F(FileBackupManagerTest, ABackupOfAnAllZeroImageRoundTripsThroughTheFilesystem)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, std::vector<char>(0x2000, 0)));

        const fs::path indexPath = tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT);
        const fs::path dataPath = tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT);

        // The index is a header without a single record, and the data file is
        // there and empty rather than missing.
        ASSERT_TRUE(fs::exists(indexPath));
        ASSERT_TRUE(fs::exists(dataPath));
        EXPECT_EQ(fs::file_size(indexPath), Abr::INDEX_FILE_HEADER_SIZE);
        EXPECT_EQ(fs::file_size(dataPath), 0u);

        std::vector<std::string> backups;
        ASSERT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_EQ(backups, (std::vector<std::string>{ kName }));

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, kName, restore));

        std::vector<Abr::Range> ranges;
        ASSERT_TRUE(restore->getDataRanges(ranges));
        EXPECT_TRUE(ranges.empty());

        const auto &info = restore->getInfo();
        EXPECT_EQ(info.sectors, defaultInfo().sectors);
        EXPECT_EQ(info.orig_data_size, 0u);
        EXPECT_EQ(info.stored_data_size, 0u);

        // There is no range to ask for, so the restore and the verify path both
        // have to turn a request down instead of reading the empty data file.
        std::vector<char> loaded(0x1000, 0);
        std::vector<char> tempBuf;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_FALSE(restore->checkDataRange(0, tempBuf));

        EXPECT_TRUE(restore->close());

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));
        EXPECT_FALSE(fs::exists(indexPath));
        EXPECT_FALSE(fs::exists(dataPath));
    }

    TEST_F(FileBackupManagerTest, ABackupThatWasGivenNothingRoundTripsThroughTheFilesystem)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // What a no-change incremental writes: created and committed without a
        // single saveDataRange() call.
        Abr::BackupInfo info = defaultInfo();
        info.incremental = true;

        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kPath, kName, info, backup));
        ASSERT_TRUE(backup->finalizeBackup());
        backup.reset();

        const fs::path dataPath = tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT);
        ASSERT_TRUE(fs::exists(dataPath));
        EXPECT_EQ(fs::file_size(dataPath), 0u);

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, kName, restore));

        std::vector<Abr::Range> ranges;
        ASSERT_TRUE(restore->getDataRanges(ranges));
        EXPECT_TRUE(ranges.empty());
        EXPECT_TRUE(restore->getInfo().incremental);

        // remove() takes the empty data file with it, the same way it does for a
        // backup that stored something.
        EXPECT_TRUE(restore->remove());
        EXPECT_FALSE(fs::exists(tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT)));
        EXPECT_FALSE(fs::exists(dataPath));
    }

    TEST_F(FileBackupManagerTest, TheBackupFilesAreNotReadableByOthers)
    {
        if (!ut::kPosixModes) {
            GTEST_SKIP() << "no permission bits to check on this platform";
        }

        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        // ofstream would create these as 0666 & ~umask; the backend tightens them.
        EXPECT_EQ(ut::modeOf(tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT)), 0640u);
        EXPECT_EQ(ut::modeOf(tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT)), 0640u);
    }

    TEST_F(FileBackupManagerTest, ANestedPathIsCreatedProtected)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(
            writeBackup(manager, ut::patternBuffer(0x1000, 0x1000), "tenant/vm-07"));

        if (ut::kPosixModes) {
            EXPECT_EQ(ut::modeOf(tempDir.path() / "tenant"), 0750u);
            EXPECT_EQ(ut::modeOf(tempDir.path() / "tenant" / "vm-07"), 0750u);
        }

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup("tenant/vm-07", kName, restore));
        EXPECT_TRUE(restore->close());
    }

    TEST_F(FileBackupManagerTest, OpeningAMissingBackupFails)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ut::CerrCapture cerr;
        std::shared_ptr<Abr::IRestore> restore;
        EXPECT_FALSE(manager->openBackup(kPath, "no-such-backup", restore));
        EXPECT_EQ(restore, nullptr);
    }

    TEST_F(FileBackupManagerTest, CreatingABackupThatAlreadyExistsFails)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        ut::CerrCapture cerr;
        std::shared_ptr<Abr::IBackup> backup;
        EXPECT_FALSE(manager->createBackup(kPath, kName, defaultInfo(), backup));

        // The backup that was already there has to survive the refused attempt.
        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, kName, restore));
        EXPECT_TRUE(restore->close());
    }

    TEST_F(FileBackupManagerTest, AnAbandonedBackupLeavesNoFilesBehind)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        {
            std::shared_ptr<Abr::IBackup> backup;
            ASSERT_TRUE(manager->createBackup(kPath, kName, defaultInfo(), backup));

            auto bytes = ut::patternBuffer(0x1000, 0x1000);
            ASSERT_TRUE(backup->saveDataRange(bytes.data(), bytes.size(), 0));

            EXPECT_TRUE(fs::exists(tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT)));
        }

        // Dropping the backup without finalizing it is a caller giving up, and
        // what it wrote must not be left in the repository.
        EXPECT_TRUE(fs::is_empty(tempDir.path() / kPath));

        std::vector<std::string> backups;
        ASSERT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_TRUE(backups.empty());
    }

    TEST_F(FileBackupManagerTest, ABackupIsNotListedBeforeItIsFinalized)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kPath, kName, defaultInfo(), backup));

        auto bytes = ut::patternBuffer(0x1000, 0x1000);
        ASSERT_TRUE(backup->saveDataRange(bytes.data(), bytes.size(), 0));

        // Until the backup is finalized its index has a temporary name, which no listing shows
        const fs::path index = tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT);
        const fs::path unfinished = index.string() + ".tmp";

        EXPECT_FALSE(fs::exists(index));
        EXPECT_TRUE(fs::exists(unfinished));

        std::vector<std::string> backups;
        ASSERT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_TRUE(backups.empty());

        std::vector<Abr::StoredName> names;
        ASSERT_TRUE(manager->listNames("", true, names));
        EXPECT_TRUE(names.empty());

        ASSERT_TRUE(backup->finalizeBackup());

        EXPECT_TRUE(fs::exists(index));
        EXPECT_FALSE(fs::exists(unfinished));

        ASSERT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_EQ(backups, (std::vector<std::string>{ kName }));
    }

    TEST_F(FileBackupManagerTest, WhatAKilledRunLeavesIsNotListedAndCanBeRemoved)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // A run that is killed cannot clean up: its unfinished index and a part of its data stay
        const fs::path folder = tempDir.path() / kPath;
        const fs::path unfinished = folder / (kName + Abr::INDEX_FILE_EXT + ".tmp");
        const fs::path data = folder / (kName + Abr::DATA_FILE_EXT);

        fs::create_directories(folder);
        ASSERT_TRUE(ut::writeWholeFile(unfinished, {}));
        ASSERT_TRUE(ut::writeWholeFile(data, std::vector<char>(64, 'x')));

        std::vector<std::string> backups;
        ASSERT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_TRUE(backups.empty());

        std::vector<Abr::StoredName> names;
        ASSERT_TRUE(manager->listNames("", true, names));
        EXPECT_TRUE(names.empty());

        // The name stays taken until the leftovers are removed, since the run could as well be alive
        {
            ut::CerrCapture cerr;
            std::shared_ptr<Abr::IBackup> backup;
            EXPECT_FALSE(manager->createBackup(kPath, kName, defaultInfo(), backup));
            EXPECT_TRUE(cerr.contains("did not finish")) << cerr.text();
        }
        EXPECT_TRUE(fs::exists(unfinished));
        EXPECT_TRUE(fs::exists(data));

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));
        EXPECT_TRUE(fs::is_empty(folder));

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));
    }

    TEST_F(FileBackupManagerTest, ASecondRunOfABackupThatIsBeingWrittenIsRefused)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::shared_ptr<Abr::IBackup> first;
        ASSERT_TRUE(manager->createBackup(kPath, kName, defaultInfo(), first));

        auto original = ut::patternBuffer(0x2000, 0x2000);
        ASSERT_TRUE(first->saveDataRange(original.data(), original.size(), 0));

        {
            ut::CerrCapture cerr;
            std::shared_ptr<Abr::IBackup> second;
            EXPECT_FALSE(manager->createBackup(kPath, kName, defaultInfo(), second));
        }

        // The refused run took nothing from the first one, which ends as if it had been alone
        ASSERT_TRUE(first->finalizeBackup());

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, kName, restore));

        std::vector<char> loaded(original.size(), 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, original);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(FileBackupManagerTest, ABackupDoesNotReplaceAnIndexThatAppearedWhileItWasWritten)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kPath, kName, defaultInfo(), backup));

        auto bytes = ut::patternBuffer(0x1000, 0x1000);
        ASSERT_TRUE(backup->saveDataRange(bytes.data(), bytes.size(), 0));

        // Something else gave the name an index meanwhile, as a copy by hand or a tool of an earlier version would
        const fs::path index = tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT);
        const std::vector<char> foreign = { 'o', 't', 'h', 'e', 'r' };
        ASSERT_TRUE(ut::writeWholeFile(index, foreign));

        ut::CerrCapture cerr;
        EXPECT_FALSE(backup->finalizeBackup());

        // The index that was there is neither replaced nor removed with what the failed backup wrote
        EXPECT_EQ(ut::readWholeFile(index), foreign);
        EXPECT_FALSE(fs::exists(index.string() + ".tmp"));
    }

#ifdef __linux__
    TEST_F(FileBackupManagerTest, AFinalizedBackupIsFlushedToStableStorage)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kPath, kName, defaultInfo(), backup));

        auto bytes = ut::patternBuffer(0x1000, 0x1000);
        ASSERT_TRUE(backup->saveDataRange(bytes.data(), bytes.size(), 0));

        std::vector<std::string> flushed;
        flushedNames = &flushed;
        const bool finalized = backup->finalizeBackup();
        flushedNames = nullptr;

        ASSERT_TRUE(finalized);

        // The data first, then the index while it has its temporary name, then the folder that got the index's name
        EXPECT_EQ(flushed, (std::vector<std::string>{ kName + Abr::DATA_FILE_EXT,
                                                      kName + Abr::INDEX_FILE_EXT + ".tmp", kPath }));
    }

    TEST_F(FileBackupManagerTest, ALargeBackupIsSentToItsStorageWhileItIsWritten)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::vector<SentRange> ranges;
        sentRanges = &ranges;
        const bool written = writeLargeBackup(manager, 110);
        sentRanges = nullptr;

        ASSERT_TRUE(written);

        // Steps of about 32 MiB: each is sent when it is written, and waited for before the one after it is sent
        std::vector<SentRange> sent, waited;
        for (const SentRange &range : ranges) {
            (range.waited ? waited : sent).push_back(range);
        }
        ASSERT_EQ(sent.size(), 3u);
        ASSERT_EQ(waited.size(), 2u);
        for (size_t i = 0; i < sent.size(); ++i) {
            EXPECT_EQ(sent[i].from, i ? sent[i - 1].to : 0);
            EXPECT_NEAR(double(sent[i].to - sent[i].from), double(32 << 20), double(4 << 20));
        }
        for (size_t i = 0; i < waited.size(); ++i) {
            EXPECT_EQ(waited[i].from, sent[i].from);
            EXPECT_EQ(waited[i].to, sent[i].to);
        }
    }

    TEST_F(FileBackupManagerTest, AStorageThatRefusesDataEndsTheBackupWithTheReason)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ut::CerrCapture cerr;
        failingSend = ENOSPC;
        const bool written = writeLargeBackup(manager, 40);
        failingSend = 0;

        EXPECT_FALSE(written);
        EXPECT_TRUE(cerr.contains("failed: No space left on device")) << cerr.text();
        EXPECT_TRUE(fs::is_empty(tempDir.path() / kPath));
    }

    TEST_F(FileBackupManagerTest, ASystemThatCannotSendAheadStillWritesTheBackup)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::vector<SentRange> ranges;
        sentRanges = &ranges;
        failingSend = ENOSYS;
        const bool written = writeLargeBackup(manager, 110);
        failingSend = 0;
        sentRanges = nullptr;

        EXPECT_TRUE(written);
        EXPECT_EQ(ranges.size(), 1u) << "it is asked once, and not again for each step";
    }

    TEST_F(FileBackupManagerTest, ABackupThatCannotBeFlushedIsNotKept)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        const std::vector<std::string> flushes = { kName + Abr::DATA_FILE_EXT, kName + Abr::INDEX_FILE_EXT + ".tmp",
                                                   kPath };
        for (const std::string &failing : flushes) {
            SCOPED_TRACE("the flush of " + failing + " fails");

            std::shared_ptr<Abr::IBackup> backup;
            ASSERT_TRUE(manager->createBackup(kPath, kName, defaultInfo(), backup));

            auto bytes = ut::patternBuffer(0x1000, 0x1000);
            ASSERT_TRUE(backup->saveDataRange(bytes.data(), bytes.size(), 0));

            ut::CerrCapture cerr;
            failingFlush = failing;
            const bool finalized = backup->finalizeBackup();
            failingFlush.clear();

            EXPECT_FALSE(finalized);
            EXPECT_TRUE(cerr.contains("Input/output error")) << cerr.text();

            // A backup that may not be on stable storage is no backup: nothing of it stays, and its name is free
            EXPECT_TRUE(fs::is_empty(tempDir.path() / kPath));
        }

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));
    }
#endif

    //
    // Metadata
    //

    TEST_F(FileBackupManagerTest, MetadataRoundTrips)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream in("some metadata for the backup");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, in));

        std::ostringstream out;
        ASSERT_TRUE(manager->loadMetaData(kPath, kName, out));
        EXPECT_EQ(out.str(), "some metadata for the backup");
    }

    TEST_F(FileBackupManagerTest, EmptyMetadataRoundTrips)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // Inserting a streambuf that transfers nothing raises failbit, which must
        // not be mistaken for a write error: the save has already truncated any
        // metadata that was stored before.
        std::istringstream in("");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, in));

        std::ostringstream out;
        EXPECT_TRUE(manager->loadMetaData(kPath, kName, out));
        EXPECT_EQ(out.str(), "");
    }

    TEST_F(FileBackupManagerTest, SavingMetadataReplacesWhatWasStored)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream first("a much longer first version of the metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, first));

        std::istringstream second("short");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, second));

        std::ostringstream out;
        ASSERT_TRUE(manager->loadMetaData(kPath, kName, out));
        EXPECT_EQ(out.str(), "short") << "the previous metadata was not truncated";
    }

    TEST_F(FileBackupManagerTest, SavingMetadataCreatesTheMissingPath)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream in("metadata");
        ASSERT_TRUE(manager->saveMetaData("brand/new/path", kName, in));

        EXPECT_TRUE(fs::exists(tempDir.path() / "brand" / "new" / "path" / (kName + Abr::META_FILE_EXT)));
    }

    TEST_F(FileBackupManagerTest, LoadingMissingMetadataFails)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ut::CerrCapture cerr;
        std::ostringstream out;
        EXPECT_FALSE(manager->loadMetaData(kPath, "no-such-backup", out));
        EXPECT_TRUE(cerr.contains("failed to open file")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, SavingMetadataLeavesNoTemporaryFile)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream first("first");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, first));
        std::istringstream second("second");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, second));

        std::vector<std::string> files;
        for (const auto &entry : fs::directory_iterator(tempDir.path() / kPath)) {
            files.push_back(entry.path().filename().string());
        }
        EXPECT_EQ(files, std::vector<std::string>{ kName + Abr::META_FILE_EXT });
    }

#ifndef _WIN32
    TEST_F(FileBackupManagerTest, SavingMetadataCreatesPrivateFoldersAndFile)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream in("metadata");
        ASSERT_TRUE(manager->saveMetaData("job/vm/session", kName, in));

        for (const fs::path folder : { tempDir.path() / "job", tempDir.path() / "job" / "vm",
                                       tempDir.path() / "job" / "vm" / "session" }) {
            EXPECT_EQ(fs::status(folder).permissions() & fs::perms::all,
                      fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec)
                << folder.string();
        }
        const auto filePerms = fs::status(tempDir.path() / "job" / "vm" / "session" / (kName + Abr::META_FILE_EXT))
                                   .permissions();
        EXPECT_EQ(filePerms & (fs::perms::others_all | fs::perms::group_write | fs::perms::group_exec),
                  fs::perms::none);
    }

    TEST_F(FileBackupManagerTest, FailedSaveKeepsThePreviousMetadata)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream first("the stored metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, first));

        // A source that fails while it is read stands for a writer that died halfway
        std::istringstream broken("partial");
        broken.setstate(std::ios::badbit);
        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->saveMetaData(kPath, kName, broken));

        std::ostringstream out;
        ASSERT_TRUE(manager->loadMetaData(kPath, kName, out));
        EXPECT_EQ(out.str(), "the stored metadata");

        std::vector<std::string> files;
        for (const auto &entry : fs::directory_iterator(tempDir.path() / kPath)) {
            files.push_back(entry.path().filename().string());
        }
        EXPECT_EQ(files, std::vector<std::string>{ kName + Abr::META_FILE_EXT });
    }
#endif

    TEST_F(FileBackupManagerTest, MetadataPresenceTellsAMissingBlob)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream in("metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, in));

        EXPECT_EQ(manager->metaDataPresence(kPath, kName), Abr::MetaDataPresence::PRESENT);
        EXPECT_EQ(manager->metaDataPresence(kPath, "other"), Abr::MetaDataPresence::ABSENT);
        EXPECT_EQ(manager->metaDataPresence("no/such/folder", kName), Abr::MetaDataPresence::ABSENT);
    }

#ifndef _WIN32
    TEST_F(FileBackupManagerTest, MetadataPresenceIsUnknownBehindAnUnreadableFolder)
    {
        if (::geteuid() == 0) {
            GTEST_SKIP() << "root reads every folder";
        }
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::istringstream in("metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, in));
        fs::permissions(tempDir.path() / kPath, fs::perms::none, fs::perm_options::replace);

        EXPECT_EQ(manager->metaDataPresence(kPath, kName), Abr::MetaDataPresence::UNKNOWN);
        std::ostringstream out;
        {
            ut::CerrCapture cerr;
            EXPECT_FALSE(manager->loadMetaData(kPath, kName, out));
        }

        fs::permissions(tempDir.path() / kPath, fs::perms::owner_all, fs::perm_options::replace);
    }
#endif

    //
    // Reading what a backup says about itself
    //

    TEST_F(FileBackupManagerTest, BackupInfoIsReadFromTheIndexHeader)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);
        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        Abr::BackupInfo info = {};
        ASSERT_TRUE(manager->readBackupInfo(kPath, kName, info));

        EXPECT_EQ(info.sectors, defaultInfo().sectors);
        EXPECT_EQ(info.sectorSize, defaultInfo().sectorSize);
        EXPECT_EQ(info.phySectorSize, defaultInfo().phySectorSize);
        EXPECT_EQ(info.incremental, 0);
        EXPECT_EQ(info.orig_data_size, 0x1000u);
        EXPECT_EQ(info.m_immutabilityMode, Abr::ImmutabilityMode::NONE);
    }

    TEST_F(FileBackupManagerTest, BackupInfoOfAMissingOrDamagedIndexFails)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        Abr::BackupInfo info = {};
        {
            ut::CerrCapture cerr;
            EXPECT_FALSE(manager->readBackupInfo(kPath, kName, info));
        }

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));
        const fs::path index = tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT);
        ASSERT_TRUE(ut::writeWholeFile(index, std::vector<char>(sizeof(Abr::IndexHeader), 'x')));

        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->readBackupInfo(kPath, kName, info));
        EXPECT_TRUE(cerr.contains("Invalid index file signature")) << cerr.text();
    }

    //
    // Listing names
    //

    TEST_F(FileBackupManagerTest, ListingNamesShowsBackupsAndMetadata)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000), kPath, "scsi0"));
        std::istringstream disk("disk metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, "scsi0", disk));
        std::istringstream manifest("{}");
        ASSERT_TRUE(manager->saveMetaData(kPath, "manifest", manifest));
        ASSERT_TRUE(ut::writeWholeFile(tempDir.path() / kPath / "notes.txt", std::vector<char>(4, 'x')));

        std::vector<Abr::StoredName> names;
        ASSERT_TRUE(manager->listNames(kPath, false, names));
        ASSERT_EQ(names.size(), 2u);
        EXPECT_EQ(names[0].name, "manifest");
        EXPECT_FALSE(names[0].backup);
        EXPECT_TRUE(names[0].metadata);
        EXPECT_EQ(names[1].name, "scsi0");
        EXPECT_TRUE(names[1].backup);
        EXPECT_TRUE(names[1].metadata);
    }

    TEST_F(FileBackupManagerTest, ListingNamesRecursivelyGivesSubpaths)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000), "job/vm/t1", "scsi0"));
        std::istringstream manifest("{}");
        ASSERT_TRUE(manager->saveMetaData("job/vm/t1", "manifest", manifest));
        std::istringstream marker("{}");
        ASSERT_TRUE(manager->saveMetaData("", "repository", marker));

        std::vector<Abr::StoredName> flat;
        ASSERT_TRUE(manager->listNames("", false, flat));
        ASSERT_EQ(flat.size(), 1u);
        EXPECT_EQ(flat[0].name, "repository");

        std::vector<Abr::StoredName> names;
        ASSERT_TRUE(manager->listNames("", true, names));
        std::vector<std::string> listed;
        for (const auto &entry : names) {
            listed.push_back(entry.name);
        }
        EXPECT_EQ(listed, (std::vector<std::string>{ "job/vm/t1/manifest", "job/vm/t1/scsi0", "repository" }));

        std::vector<Abr::StoredName> below;
        ASSERT_TRUE(manager->listNames("job", true, below));
        ASSERT_EQ(below.size(), 2u);
        EXPECT_EQ(below[0].name, "vm/t1/manifest");
    }

    TEST_F(FileBackupManagerTest, ListingNamesOfAMissingPathIsEmpty)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        std::vector<Abr::StoredName> names;
        EXPECT_TRUE(manager->listNames("no-such-path", true, names));
        EXPECT_TRUE(names.empty());
    }

    //
    // Deleting
    //

    TEST_F(FileBackupManagerTest, DeleteRemovesIndexDataAndMetadata)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        std::istringstream in("metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, kName, in));

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));

        for (const char *ext : { Abr::INDEX_FILE_EXT, Abr::DATA_FILE_EXT, Abr::META_FILE_EXT }) {
            EXPECT_FALSE(fs::exists(tempDir.path() / kPath / (kName + ext))) << "left behind: " << ext;
        }
    }

    TEST_F(FileBackupManagerTest, DeleteRemovesMetadataWithoutABackup)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);
        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        // The manifest of a VM is such a name: it lies next to the backups of its disks and has no index or data
        std::istringstream in("metadata");
        ASSERT_TRUE(manager->saveMetaData(kPath, "manifest", in));

        EXPECT_TRUE(manager->deleteBackup(kPath, "manifest"));

        EXPECT_EQ(manager->metaDataPresence(kPath, "manifest"), Abr::MetaDataPresence::ABSENT);
        EXPECT_TRUE(fs::exists(tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT)));
        EXPECT_TRUE(fs::exists(tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT)));
    }

    TEST_F(FileBackupManagerTest, DeleteFailsWhenMetadataWithoutABackupCannotBeRemoved)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // A folder that holds a file stands in for a metadata file that cannot be removed
        const fs::path metadata = tempDir.path() / kPath / (kName + Abr::META_FILE_EXT);
        fs::create_directories(metadata / "held");

        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->deleteBackup(kPath, kName));
        EXPECT_TRUE(cerr.contains("Failed to remove backup")) << cerr.text();
        EXPECT_TRUE(fs::exists(metadata));
    }

    TEST_F(FileBackupManagerTest, ADeleteThatStopsAtTheDataLeavesNoListedBackup)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);
        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        // A folder that holds a file stands in for a data file that cannot be removed
        const fs::path data = tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT);
        fs::remove(data);
        fs::create_directories(data / "held");

        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->deleteBackup(kPath, kName));

        std::vector<std::string> backups;
        EXPECT_TRUE(manager->listBackups(kPath, backups));
        EXPECT_TRUE(backups.empty());
    }

    TEST_F(FileBackupManagerTest, ADeleteThatCannotRemoveTheIndexKeepsTheData)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);
        ASSERT_NO_FATAL_FAILURE(writeBackup(manager, ut::patternBuffer(0x1000, 0x1000)));

        const fs::path index = tempDir.path() / kPath / (kName + Abr::INDEX_FILE_EXT);
        fs::remove(index);
        fs::create_directories(index / "held");

        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->deleteBackup(kPath, kName));
        EXPECT_TRUE(fs::exists(tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT)));
    }

    TEST_F(FileBackupManagerTest, DeleteFailsWhenThereIsNothingToDelete)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->deleteBackup(kPath, "no-such-backup"));
        EXPECT_TRUE(cerr.contains("not found")) << cerr.text();
    }

    TEST_F(FileBackupManagerTest, DeleteRemovesTheLeftoversOfAnInterruptedRun)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // What a run that died before finalizing leaves behind has no readable
        // index, so deleting by name is the only way to get rid of it.
        const fs::path orphan = tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT);
        fs::create_directories(orphan.parent_path());
        ASSERT_TRUE(ut::writeWholeFile(orphan, std::vector<char>(64, 'x')));

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));
        EXPECT_FALSE(fs::exists(orphan));
    }

    TEST_F(FileBackupManagerTest, ADataFileOfAnotherSizeIsFoundWithoutReadingIt)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);
        writeBackup(manager, ut::randomBuffer(0x10000, 1));

        const auto check = [&](std::string &reason) {
            std::shared_ptr<Abr::IRestore> restore;
            EXPECT_TRUE(manager->openBackup(kPath, kName, restore));
            const auto result = restore->checkDataFile(reason);
            restore->close();
            return result;
        };

        // A folder keeps no checksums, so the right size is no proof
        std::string reason;
        EXPECT_EQ(check(reason), Abr::DataFileCheck::NOT_CHECKED);

        fs::resize_file(tempDir.path() / kPath / (kName + Abr::DATA_FILE_EXT), 0x8000);
        EXPECT_EQ(check(reason), Abr::DataFileCheck::DIFFERS);
        EXPECT_EQ(reason, "the data file has 32768 bytes, and its index describes 65536");
    }

    TEST_F(FileBackupManagerTest, ReportsNoImmutability)
    {
        auto manager = openManager();
        ASSERT_NE(manager, nullptr);

        // A local folder has no Object Lock to offer, and the manager inherits
        // the default answer. A caller reading this must not be left with the
        // impression that a backup put here cannot be deleted again.
        auto info = manager->getFolderInfo();

        EXPECT_EQ(info.m_immutabilitySupported, Abr::ImmutabilityMode::NONE);
        EXPECT_EQ(info.m_immutabilityCurrent, Abr::ImmutabilityMode::NONE);
        EXPECT_EQ(info.m_immutabilityDays, 0);
    }
}
