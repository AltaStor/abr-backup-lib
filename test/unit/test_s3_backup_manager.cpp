// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::S3BackupManager, against an S3 storage in memory
//
// They check what a removal deletes, that a new backup never takes the place of a stored one, and that a read
// gets over an error that lasts for a moment.
// A name may hold only a metadata blob, such as the manifest of a VM next to the backups of its disks.
// Deleting it has to work without the index and the data that a backup of a disk has.
//

#include <gtest/gtest.h>

#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "abr_backup_format.h"
#include "s3_backup.h"

#include "memory_s3.h"
#include "test_support.h"

namespace
{
    const std::string kPath = "job/vm-01";
    const std::string kName = "manifest";

    class S3BackupManagerTest : public testing::Test
    {
    protected:
        static void SetUpTestSuite()
        {
            sdk = std::make_unique<Abr::AwsSdkGuard>();
        }

        static void TearDownTestSuite()
        {
            sdk.reset();
        }

        void SetUp() override
        {
            Aws::Http::SetHttpClientFactory(Aws::MakeShared<ut::MemoryS3ClientFactory>("MemoryS3", storage));

            Abr::S3BackupManagerParams params;
            params.m_size = sizeof(params);
            params.m_folder = ut::MemoryS3::BUCKET;
            params.m_serverUrl = "http://s3.test";
            params.m_region = "us-east-1";
            params.m_accessKey = "access";
            params.m_secretKey = "secret";
            params.m_pathStyle = true;

            manager = std::make_shared<Abr::S3BackupManager>();
            ASSERT_TRUE(manager->initialize(params));
        }

        void saveMetaData(const std::string &name, const std::string &text)
        {
            std::istringstream in(text);
            ASSERT_TRUE(manager->saveMetaData(kPath, name, in));
        }

        std::string loadMetaData(const std::string &name)
        {
            std::ostringstream out;
            EXPECT_TRUE(manager->loadMetaData(kPath, name, out));
            return out.str();
        }

        // A backup of a disk without data, which is an index and an empty data object
        bool writeBackup(const std::string &name)
        {
            Abr::BackupInfo info = {};
            info.sectors = 0x1000;
            info.sectorSize = 512;
            info.phySectorSize = 512;

            std::shared_ptr<Abr::IBackup> backup;
            return manager->createBackup(kPath, name, info, backup) && backup->finalizeBackup();
        }

        // A backup of a disk with one block of data
        void writeBackup(const std::string &name, std::vector<char> block)
        {
            Abr::BackupInfo info = {};
            info.sectors = 0x1000;
            info.sectorSize = 512;
            info.phySectorSize = 512;
            info.compression = 3;

            std::shared_ptr<Abr::IBackup> backup;
            ASSERT_TRUE(manager->createBackup(kPath, name, info, backup));
            ASSERT_TRUE(backup->saveDataRange(block.data(), static_cast<uint32_t>(block.size()), 0));
            ASSERT_TRUE(backup->finalizeBackup());
        }

        // Reads the block back, over what an earlier read has left in the buffer
        bool readsBack(const std::string &name, const std::vector<char> &block)
        {
            std::shared_ptr<Abr::IRestore> restore;
            std::vector<char> data(block.size(), 'x');
            std::vector<char> checked(block.size(), 'x');

            return manager->openBackup(kPath, name, restore) &&
                   restore->checkDataRange(0, checked) &&
                   restore->loadDataRange(0, data.data(), static_cast<uint32_t>(data.size()), 0) &&
                   data == block;
        }

        bool isStored(const std::string &name) const
        {
            return storage->versionsOf(kPath + "/" + name + Abr::INDEX_FILE_EXT) == 1 &&
                   storage->versionsOf(kPath + "/" + name + Abr::DATA_FILE_EXT) == 1;
        }

        static std::string metaDataKey(const std::string &name)
        {
            return kPath + "/" + name + Abr::META_FILE_EXT;
        }

        size_t metaDataVersions(const std::string &name) const
        {
            return storage->versionsOf(metaDataKey(name));
        }

        static std::unique_ptr<Abr::AwsSdkGuard> sdk;

        std::shared_ptr<ut::MemoryS3> storage = std::make_shared<ut::MemoryS3>();
        std::shared_ptr<Abr::S3BackupManager> manager;
    };

    std::unique_ptr<Abr::AwsSdkGuard> S3BackupManagerTest::sdk;

    TEST_F(S3BackupManagerTest, DeleteRemovesMetadataWithoutABackup)
    {
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "metadata"));
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName + "-2", "other metadata"));

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));

        EXPECT_EQ(manager->metaDataPresence(kPath, kName), Abr::MetaDataPresence::ABSENT);
        EXPECT_EQ(loadMetaData(kName + "-2"), "other metadata");
    }

    TEST_F(S3BackupManagerTest, DeleteRemovesTheVersionOfMetadataWithoutABackup)
    {
        storage->versioned = true;
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "metadata"));
        ASSERT_EQ(metaDataVersions(kName), 1u);

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));

        // Not hidden behind a delete marker, which would leave the data stored and billed
        EXPECT_EQ(metaDataVersions(kName), 0u);
    }

    TEST_F(S3BackupManagerTest, DeleteRemovesMetadataSavedMoreThanOnce)
    {
        storage->versioned = true;
        for (const char *text : { "first", "second", "third" }) {
            ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, text));
        }
        ASSERT_EQ(metaDataVersions(kName), 3u);

        EXPECT_TRUE(manager->deleteBackup(kPath, kName));

        EXPECT_EQ(manager->metaDataPresence(kPath, kName), Abr::MetaDataPresence::ABSENT);
        EXPECT_EQ(metaDataVersions(kName), 0u);
    }

    TEST_F(S3BackupManagerTest, DeleteFailsWhileObjectLockHoldsMetadataWithoutABackup)
    {
        storage->versioned = true;
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "metadata"));
        storage->hold(metaDataKey(kName));

        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->deleteBackup(kPath, kName));

        EXPECT_TRUE(cerr.contains("AccessDenied")) << cerr.text();
        EXPECT_EQ(loadMetaData(kName), "metadata");
    }

    TEST_F(S3BackupManagerTest, DeleteFailsWhileObjectLockHoldsAnEarlierVersion)
    {
        storage->versioned = true;
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "held"));
        storage->hold(metaDataKey(kName));
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "newer"));

        // The name still holds metadata, so its removal must not be reported as done
        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->deleteBackup(kPath, kName));

        EXPECT_TRUE(cerr.contains("AccessDenied")) << cerr.text();
        EXPECT_EQ(loadMetaData(kName), "held");
    }

    TEST_F(S3BackupManagerTest, DeleteFileTakesBackOnlyTheNewestVersion)
    {
        storage->versioned = true;
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "earlier"));
        ASSERT_NO_FATAL_FAILURE(saveMetaData(kName, "newest"));

        // A failed run cleans up with this call, and what was there before it has to survive
        EXPECT_TRUE(manager->deleteFile(metaDataKey(kName)));

        EXPECT_EQ(loadMetaData(kName), "earlier");
    }

    TEST_F(S3BackupManagerTest, CreateRefusesANameThatIsTaken)
    {
        ASSERT_TRUE(writeBackup("disk"));

        ut::CerrCapture cerr;
        EXPECT_FALSE(writeBackup("disk"));

        EXPECT_TRUE(cerr.contains("already exists")) << cerr.text();
        EXPECT_TRUE(isStored("disk"));
    }

    TEST_F(S3BackupManagerTest, CreateKeepsTheBackupUnderANameThatCannotBeChecked)
    {
        ASSERT_TRUE(writeBackup("disk"));

        // Every attempt of the first check fails, and the storage answers again right after it.
        // The run used to go on, and its cleanup deleted the index of the backup that was there.
        storage->failingHeads[kPath + "/disk" + Abr::INDEX_FILE_EXT] = 3;

        ut::CerrCapture cerr;
        EXPECT_FALSE(writeBackup("disk"));

        EXPECT_TRUE(cerr.contains("already exists: HTTP status 503")) << cerr.text();
        EXPECT_TRUE(isStored("disk"));
    }

    TEST_F(S3BackupManagerTest, CreateFindsTakenNamesWithoutTheRightToRead)
    {
        ASSERT_TRUE(writeBackup("disk-2"));
        storage->readsDenied = true;

        EXPECT_TRUE(writeBackup("disk"));

        ut::CerrCapture cerr;
        EXPECT_FALSE(writeBackup("disk"));
        EXPECT_TRUE(cerr.contains("already exists")) << cerr.text();
        EXPECT_TRUE(isStored("disk"));
    }

    // A block that compresses to less than the text of an error, and one that stays longer than it
    const std::vector<char> kSmallBlock(4096, 'a');
    const std::vector<char> kLargeBlock = ut::randomBuffer(4096, 1);

    TEST_F(S3BackupManagerTest, ReadsAgainWhileTheStorageIsBusy)
    {
        ASSERT_NO_FATAL_FAILURE(writeBackup("small", kSmallBlock));
        ASSERT_NO_FATAL_FAILURE(writeBackup("large", kLargeBlock));
        storage->refusalsPerRange = 1;

        ut::CerrCapture cerr;
        EXPECT_TRUE(readsBack("small", kSmallBlock)) << cerr.text();
        EXPECT_TRUE(readsBack("large", kLargeBlock)) << cerr.text();
    }

    TEST_F(S3BackupManagerTest, ReadsAgainAfterAnErrorThatOnlyItsTextTellsToBeTemporary)
    {
        // The status 400 alone is not tried again
        ASSERT_NO_FATAL_FAILURE(writeBackup("small", kSmallBlock));
        ASSERT_NO_FATAL_FAILURE(writeBackup("large", kLargeBlock));
        storage->refusalsPerRange = 1;
        storage->refusalStatus = Aws::Http::HttpResponseCode::BAD_REQUEST;
        storage->refusalCode = "RequestTimeout";

        ut::CerrCapture cerr;
        EXPECT_TRUE(readsBack("small", kSmallBlock)) << cerr.text();
        EXPECT_TRUE(readsBack("large", kLargeBlock)) << cerr.text();
    }

    TEST_F(S3BackupManagerTest, NamesTheErrorOfTheStorageThatFailsARead)
    {
        ASSERT_NO_FATAL_FAILURE(writeBackup("small", kSmallBlock));

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, "small", restore));
        storage->refusalsPerRange = 100;
        storage->refusalStatus = Aws::Http::HttpResponseCode::FORBIDDEN;
        storage->refusalCode = "AccessDenied";

        ut::CerrCapture cerr;
        std::vector<char> buffer(4096, 'x');
        EXPECT_FALSE(restore->checkDataRange(0, buffer));
        EXPECT_TRUE(cerr.contains("Error Getting object: AccessDenied")) << cerr.text();
    }

    TEST_F(S3BackupManagerTest, RefusesAnAnswerOfAnotherLength)
    {
        ASSERT_NO_FATAL_FAILURE(writeBackup("small", kSmallBlock));

        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, "small", restore));
        std::vector<char> buffer;

        {
            storage->missingBytes = 1;
            ut::CerrCapture cerr;
            EXPECT_FALSE(restore->checkDataRange(0, buffer));
            EXPECT_TRUE(cerr.contains("Error Getting object: the storage sent ")) << cerr.text();
        }

        storage->missingBytes = 0;
        EXPECT_TRUE(restore->checkDataRange(0, buffer));

        // The whole index object comes back for its header, and is longer than it
        storage->ignoresRanges = true;
        ut::CerrCapture cerr;
        EXPECT_FALSE(manager->openBackup(kPath, "small", restore));
        EXPECT_TRUE(cerr.contains("Error Getting object: the storage sent ")) << cerr.text();
    }
}
