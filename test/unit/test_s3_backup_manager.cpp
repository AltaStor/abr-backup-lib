// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::S3BackupManager, against an S3 storage in memory
//
// A name may hold only a metadata blob, such as the manifest of a VM next to the backups of its disks.
// Deleting it has to work without the index and the data that a backup of a disk has.
//

#include <gtest/gtest.h>

#include <memory>
#include <sstream>
#include <string>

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
}
