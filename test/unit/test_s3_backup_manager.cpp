// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for Abr::S3BackupManager, against an S3 storage in memory
//
// They check what a removal deletes, that a new backup never takes the place of a stored one, and that a read
// gets over an error that lasts for a moment.
// A storage may also be busy for longer than the SDK tries, which neither a read nor an upload may fail for.
// They also check what a backup finds out about its data object from the checksum the storage keeps with it.
// A name may hold only a metadata blob, such as the manifest of a VM next to the backups of its disks.
// Deleting it has to work without the index and the data that a backup of a disk has.
//

#include <gtest/gtest.h>

#include <chrono>
#include <cstring>
#include <memory>
#include <sstream>
#include <string>
#include <vector>

#include "crc32c/crc32c.h"

#include "abr_backup_format.h"
#include "abr_check.h"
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
            openManager(Abr::RetryTimes());
        }

        void openManager(const Abr::RetryTimes &times)
        {
            Abr::S3BackupManagerParams params;
            params.m_size = sizeof(params);
            params.m_folder = ut::MemoryS3::BUCKET;
            params.m_serverUrl = "http://s3.test";
            params.m_region = "us-east-1";
            params.m_accessKey = "access";
            params.m_secretKey = "secret";
            params.m_pathStyle = true;
            params.m_retryTimes = times;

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

    //
    // A storage that is busy for longer than the three attempts of the SDK
    //

    class BusyS3Test : public S3BackupManagerTest
    {
    protected:
        void SetUp() override
        {
            Aws::Http::SetHttpClientFactory(Aws::MakeShared<ut::MemoryS3ClientFactory>("MemoryS3", storage));

            Abr::RetryTimes times;
            times.firstPause = std::chrono::milliseconds(10);
            openManager(times);
        }

        // Gives up after the attempts of the SDK, as at the end of a long wait
        void giveUpSoon()
        {
            Abr::RetryTimes times;
            times.total = std::chrono::milliseconds(0);
            openManager(times);
        }

        // Checks the data of a backup that was opened before the storage became busy. Tells which ranges are damaged.
        bool check(const std::shared_ptr<Abr::IRestore> &restore, std::vector<uint32_t> &damaged)
        {
            return Abr::checkDataRanges(*restore, 1, [] { return false; }, [&](uint32_t i, bool intact) {
                if (!intact) {
                    damaged.push_back(i);
                }
            });
        }
    };

    TEST_F(BusyS3Test, ReadsAreTriedForLonger)
    {
        ASSERT_NO_FATAL_FAILURE(writeBackup("large", kLargeBlock));
        storage->refusalsPerRange = 4;

        ut::CerrCapture cerr;
        EXPECT_TRUE(readsBack("large", kLargeBlock)) << cerr.text();
        EXPECT_EQ(cerr.text(), "");
    }

    TEST_F(BusyS3Test, UploadsAreTriedForLonger)
    {
        // First the data, then the end of its upload
        storage->refusedPuts = 4;
        ut::CerrCapture cerr;
        ASSERT_NO_FATAL_FAILURE(writeBackup("data", kLargeBlock)) << cerr.text();
        EXPECT_TRUE(readsBack("data", kLargeBlock)) << cerr.text();

        storage->refusedCompletions = 4;
        ASSERT_NO_FATAL_FAILURE(writeBackup("end", kLargeBlock)) << cerr.text();
        EXPECT_TRUE(readsBack("end", kLargeBlock)) << cerr.text();
        EXPECT_EQ(cerr.text(), "");
    }

    TEST_F(BusyS3Test, ABackupWithoutDataIsTriedForLonger)
    {
        // Its data object is written on its own, and then its index
        storage->refusedPuts = 4;
        ut::CerrCapture cerr;
        EXPECT_TRUE(writeBackup("empty")) << cerr.text();
        EXPECT_TRUE(isStored("empty"));
    }

    TEST_F(BusyS3Test, AStorageThatIsDownDamagesNoBackup)
    {
        ASSERT_NO_FATAL_FAILURE(writeBackup("large", kLargeBlock));
        giveUpSoon();
        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, "large", restore));
        storage->refusalsPerRange = 1000;

        ut::CerrCapture cerr;
        std::vector<uint32_t> damaged;
        EXPECT_FALSE(check(restore, damaged));
        EXPECT_TRUE(damaged.empty());
        EXPECT_TRUE(cerr.contains("Error Getting object: SlowDown\n")) << cerr.text();
    }

    TEST_F(BusyS3Test, DataThatCannotBeReadIsDamagedWhileTheStorageAnswers)
    {
        // As an object that its storage has lost a part of
        ASSERT_NO_FATAL_FAILURE(writeBackup("large", kLargeBlock));
        giveUpSoon();
        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, "large", restore));
        storage->refusalsPerRange = 1000;
        storage->refusedKey = kPath + "/large" + Abr::DATA_FILE_EXT;

        ut::CerrCapture cerr;
        std::vector<uint32_t> damaged;
        EXPECT_TRUE(check(restore, damaged));
        EXPECT_EQ(damaged, std::vector<uint32_t>{0});
    }

    // A changed header with a checksum that matches, which claims records of 4 GiB
    TEST_F(S3BackupManagerTest, MoreRecordsThanTheIndexHoldsAreRefused)
    {
        ASSERT_NO_FATAL_FAILURE(writeBackup("disk", ut::randomBuffer(0x10000, 1)));

        auto &index = storage->body(kPath + "/disk" + Abr::INDEX_FILE_EXT);
        Abr::IndexHeader header;
        memcpy(&header, index.data(), sizeof(header));
        header.index_count = Abr::INDEX_FILE_MAX_RECORDS;
        header.header_crc32c = 0;
        header.header_crc32c = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&header), sizeof(header));
        memcpy(index.data(), &header, sizeof(header));

        ut::CerrCapture cerr;
        std::shared_ptr<Abr::IRestore> restore;
        EXPECT_FALSE(manager->openBackup(kPath, "disk", restore));
        EXPECT_TRUE(cerr.contains("the last of 134217727 index records in file " + kPath + "/disk.abri"))
            << cerr.text();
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

    //
    // The checksum of the data object
    //

    class S3ChecksumTest : public S3BackupManagerTest
    {
    protected:
        using Checksums = ut::MemoryS3::Checksums;

        // A disk of 16 MiB full of data that does not compress, which is an upload of three parts
        void writeLargeBackup(const std::string &name, uint32_t seed)
        {
            Abr::BackupInfo info = {};
            info.sectors = kDisk / 512;
            info.sectorSize = 512;
            info.phySectorSize = 512;
            info.maxDataBlock = 0x100000;
            info.compression = 1;

            auto disk = ut::randomBuffer(kDisk, seed);
            std::shared_ptr<Abr::IBackup> backup;
            ASSERT_TRUE(manager->createBackup(kPath, name, info, backup));
            ASSERT_TRUE(backup->saveDataRange(disk.data(), kDisk, 0));
            ASSERT_TRUE(backup->finalizeBackup());
        }

        Abr::DataFileCheck check(const std::string &name)
        {
            std::shared_ptr<Abr::IRestore> restore;
            EXPECT_TRUE(manager->openBackup(kPath, name, restore));
            m_reason.clear();
            const auto result = restore->checkDataFile(m_reason);
            restore->close();
            return result;
        }

        static std::string dataKey(const std::string &name)
        {
            return kPath + "/" + name + Abr::DATA_FILE_EXT;
        }

        static constexpr uint32_t kDisk = 16 * 1024 * 1024;
        std::string m_reason;
    };

    TEST_F(S3ChecksumTest, TheStorageKeepsTheChecksumTheIndexGives)
    {
        for (const Checksums kind : { Checksums::WHOLE_OBJECT, Checksums::WHOLE_OBJECT_UNTYPED }) {
            storage->checksums = kind;
            const std::string name = "disk-" + std::to_string(static_cast<int>(kind));
            ASSERT_NO_FATAL_FAILURE(writeLargeBackup(name, 1));
            EXPECT_EQ(check(name), Abr::DataFileCheck::MATCHES) << m_reason;
        }
    }

    TEST_F(S3ChecksumTest, ABackupWorksWithStorageThatHasNoChecksumOfTheObject)
    {
        for (const Checksums kind : { Checksums::PARTS_UNTYPED, Checksums::IGNORED, Checksums::NOT_NAMED,
                                      Checksums::REFUSED }) {
            storage->checksums = kind;
            const std::string name = "disk-" + std::to_string(static_cast<int>(kind));
            ASSERT_NO_FATAL_FAILURE(writeLargeBackup(name, 1));
            EXPECT_EQ(check(name), Abr::DataFileCheck::NOT_CHECKED) << name;
            EXPECT_EQ(m_reason, kind == Checksums::PARTS_UNTYPED
                                    ? "the storage has another checksum than the one of the right data, but does not "
                                      "say that it is of the whole file"
                                    : "the storage has no checksum of the whole data file");
        }
    }

    TEST_F(S3ChecksumTest, TheDataOfAnotherBackupIsFound)
    {
        ASSERT_NO_FATAL_FAILURE(writeLargeBackup("monday", 1));
        ASSERT_NO_FATAL_FAILURE(writeLargeBackup("tuesday", 2));

        // Of the same size, so only the checksum tells them apart
        storage->replace(dataKey("monday"), dataKey("tuesday"));
        EXPECT_EQ(check("monday"), Abr::DataFileCheck::DIFFERS);
        EXPECT_EQ(m_reason, "the checksum the storage took of the data file is not the one its index gives");
        EXPECT_EQ(check("tuesday"), Abr::DataFileCheck::MATCHES);
    }

    TEST_F(S3ChecksumTest, APartThatArrivesDamagedFailsTheBackup)
    {
        storage->damagesNextPart = true;

        Abr::BackupInfo info = {};
        info.sectors = 0x1000;
        info.sectorSize = 512;
        info.phySectorSize = 512;

        ut::CerrCapture cerr;
        auto block = ut::randomBuffer(4096, 1);
        std::shared_ptr<Abr::IBackup> backup;
        ASSERT_TRUE(manager->createBackup(kPath, "disk", info, backup));
        ASSERT_TRUE(backup->saveDataRange(block.data(), 4096, 0));
        EXPECT_FALSE(backup->finalizeBackup());
        EXPECT_TRUE(cerr.contains("BadDigest")) << cerr.text();
        EXPECT_FALSE(isStored("disk"));
    }

    TEST_F(S3ChecksumTest, TheDigestOfADamagedIndexIsRead)
    {
        ASSERT_NO_FATAL_FAILURE(writeLargeBackup("disk", 1));
        std::shared_ptr<Abr::IRestore> restore;
        ASSERT_TRUE(manager->openBackup(kPath, "disk", restore));
        const std::string intact = restore->getInfo().indexDigest;
        restore->close();

        std::string digest;
        EXPECT_TRUE(manager->readIndexDigest(kPath, "disk", digest));
        EXPECT_EQ(digest, intact);

        ut::CerrCapture cerr;
        storage->replace(kPath + "/disk" + Abr::INDEX_FILE_EXT, dataKey("disk"));
        EXPECT_FALSE(manager->openBackup(kPath, "disk", restore));
        EXPECT_TRUE(manager->readIndexDigest(kPath, "disk", digest));
        EXPECT_EQ(digest.size(), 64u);
        EXPECT_NE(digest, intact);
    }

    TEST_F(S3ChecksumTest, StorageThatDoesNotGiveOutTheIndexGivesNoDigest)
    {
        ASSERT_NO_FATAL_FAILURE(writeLargeBackup("disk", 1));
        ut::CerrCapture cerr;
        std::string digest;
        EXPECT_FALSE(manager->readIndexDigest(kPath, "no-such-backup", digest));

        storage->readsDenied = true;
        EXPECT_FALSE(manager->readIndexDigest(kPath, "disk", digest));
        storage->readsDenied = false;

        storage->pageForAll = "<html><body>Please sign in</body></html>";
        EXPECT_FALSE(manager->readIndexDigest(kPath, "disk", digest));
        EXPECT_TRUE(cerr.contains("has every object it is asked for")) << cerr.text();
        EXPECT_EQ(digest, "");
    }

    TEST_F(S3ChecksumTest, AMissingDataObjectIsFound)
    {
        ASSERT_NO_FATAL_FAILURE(writeLargeBackup("disk", 1));
        ASSERT_TRUE(manager->deleteFile(dataKey("disk")));
        EXPECT_EQ(check("disk"), Abr::DataFileCheck::DIFFERS);
        EXPECT_EQ(m_reason, "the data file 'job/vm-01/disk.abrd' is missing");
    }

    TEST_F(S3ChecksumTest, AMissingObjectOfABackupWithoutDataIsNoDamage)
    {
        ASSERT_TRUE(writeBackup("empty"));
        EXPECT_EQ(check("empty"), Abr::DataFileCheck::MATCHES) << m_reason;

        ASSERT_TRUE(manager->deleteFile(dataKey("empty")));
        EXPECT_EQ(check("empty"), Abr::DataFileCheck::NOT_CHECKED);
        EXPECT_EQ(m_reason, "the data file 'job/vm-01/empty.abrd' is missing, but the backup stored no data");
    }

    TEST_F(S3ChecksumTest, StorageThatDoesNotAnswerGivesNoVerdict)
    {
        ASSERT_NO_FATAL_FAILURE(writeLargeBackup("disk", 1));
        storage->failingHeads[dataKey("disk")] = 100;
        EXPECT_EQ(check("disk"), Abr::DataFileCheck::FAILED);
        EXPECT_NE(m_reason.find("the storage did not tell about 'job/vm-01/disk.abrd'"), std::string::npos) << m_reason;
    }
}
