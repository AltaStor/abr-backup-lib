// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A repository for the tests of backups of format version 2, in a folder or in the S3 storage in memory
//

#pragma once

#include <gtest/gtest.h>

#include <aws/core/http/HttpClientFactory.h>

#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "block_test_support.h"
#include "file_backup.h"
#include "file_block_store.h"
#include "index2.h"
#include "memory_s3.h"
#include "s3_block_store.h"
#include "test_support.h"

namespace bt
{
    const uint32_t kBlock = 64 * 1024;
    const std::string kSecret = "correct horse battery staple";

    // What a test runs on: files or S3, with a plain or an encrypted store
    struct Where
    {
        bool s3;
        bool encrypted;
        bool versions = false; // a bucket that keeps the versions of its objects
    };

    inline std::string nameOf(const testing::TestParamInfo<Where> &info)
    {
        return std::string(info.param.s3 ? "S3" : "Files") + (info.param.encrypted ? "Encrypted" : "Plain")
            + (info.param.versions ? "Versions" : "");
    }

    //
    // A repository with one block store, in which a test puts backups together by hand.
    // It uses the parts of the format and not the writer, so a reader is not tested against a writer's own mistakes.
    //
    class BlockRepositoryTest : public testing::TestWithParam<Where>
    {
    protected:
        static void SetUpTestSuite() { sdk = std::make_unique<Abr::AwsSdkGuard>(); }

        static void TearDownTestSuite() { sdk.reset(); }

        void SetUp() override
        {
            openRepository();

            uint8_t storeKey[32] = {};
            std::string error;
            ASSERT_TRUE(Abr::makeStoreDescription(kBlock, Abr::STORE_OF_JOB, "", secret(), 0, description, storeKey,
                                                  error))
                << error;
            storePath = "job/.blocks/" + Abr::storeIdText(description.store_id);
            ASSERT_TRUE(createStore(storePath, description, error)) << error;
            if (GetParam().encrypted) {
                ASSERT_TRUE(keys.derive(storeKey, description.store_id));
                codec = std::make_unique<Abr::BlockCodec>(kBlock, keys);
            } else {
                codec = std::make_unique<Abr::BlockCodec>(kBlock);
            }
            blocks = io->openBlockStore(storePath, "");
        }

        void openRepository()
        {
            if (!GetParam().s3) {
                Abr::BackupManagerParams params;
                params.m_size = sizeof(params);
                params.m_createFolderIfMissing = false;
                params.m_folder = folder.path().string();
                auto files = std::make_shared<Abr::FileBackupManager>();
                ASSERT_TRUE(files->initialize(params));
                manager = files;
                io = std::make_shared<Abr::FileRepositoryIo>(params.m_folder);
                return;
            }
            // A bucket that keeps versions has Object Lock as well here, as the ones of the lab have
            storage->versioned = GetParam().versions;
            storage->objectLock = GetParam().versions;
            Aws::Http::SetHttpClientFactory(Aws::MakeShared<ut::MemoryS3ClientFactory>("MemoryS3", storage));
            Abr::S3BackupManagerParams params;
            params.m_size = sizeof(params);
            params.m_folder = ut::MemoryS3::BUCKET;
            params.m_serverUrl = "http://s3.test";
            params.m_region = "us-east-1";
            params.m_accessKey = "access";
            params.m_secretKey = "secret";
            params.m_pathStyle = true;
            params.m_retryTimes.firstPause = std::chrono::milliseconds(10);
            auto bucket = std::make_shared<Abr::S3BackupManager>();
            ASSERT_TRUE(bucket->initialize(params));
            manager = bucket;
            io = std::make_shared<Abr::S3RepositoryIo>(*bucket);
        }

        bool createStore(const std::string &path, const Abr::StoreDescription &store, std::string &error)
        {
            if (!GetParam().s3) {
                return Abr::createFileBlockStore(folder.path().string(), path, store, error);
            }
            auto *bucket = static_cast<Abr::S3BackupManager *>(manager.get());
            Abr::S3BlockStoreParams params;
            params.client = bucket->getS3Client();
            params.retry = &bucket->getRetry();
            params.bucket = ut::MemoryS3::BUCKET;
            params.store = path;
            return Abr::createS3BlockStore(params, store, error);
        }

        std::string secret() const { return GetParam().encrypted ? kSecret : ""; }

        // Puts a file into the repository in the place of any other, past the library
        void plant(const std::string &name, const Bytes &content)
        {
            if (GetParam().s3) {
                storage->addPlain(name, std::string(content.begin(), content.end()));
                return;
            }
            const auto place = folder.path() / name;
            std::filesystem::create_directories(place.parent_path());
            std::ofstream(place, std::ios::binary | std::ios::trunc)
                .write(reinterpret_cast<const char *>(content.data()), static_cast<std::streamsize>(content.size()));
        }

        void erase(const std::string &name)
        {
            std::string error;
            ASSERT_TRUE(io->remove(name, error)) << error;
        }

        Bytes fileBytes(const std::string &name)
        {
            Bytes content(8 << 20);
            size_t got = 0;
            bool found = false;
            std::string error;
            EXPECT_TRUE(io->readPiece(name, 0, content.size(), content.data(), got, found, error)) << error;
            EXPECT_TRUE(found) << name;
            content.resize(got);
            return content;
        }

        // Stores a block and gives its record
        Abr::BlockRecord block(uint64_t number, const Bytes &content, int level = 3)
        {
            Abr::BlockRecord record;
            record.block = number;
            Abr::BlockName name;
            Bytes object;
            Abr::BlockWrite written;
            std::string error;
            const uint32_t length = static_cast<uint32_t>(content.size());
            EXPECT_TRUE(codec->name(content.data(), length, name));
            EXPECT_TRUE(codec->encode(name, content.data(), length, level, object, error)) << error;
            EXPECT_TRUE(blocks->put(name, object.data(), object.size(), written, error)) << error;
            EXPECT_TRUE(blocks->flush(error)) << error;
            std::copy(name.begin(), name.end(), record.name);
            return record;
        }

        static Abr::BlockRecord zeros(uint64_t number)
        {
            Abr::BlockRecord record;
            record.block = number | Abr::RECORD_ZEROS;
            return record;
        }

        static Abr::BlockName nameIn(const Abr::BlockRecord &record)
        {
            Abr::BlockName name;
            std::copy(std::begin(record.name), std::end(record.name), name.begin());
            return name;
        }

        std::string keyOf(const Abr::BlockRecord &record) const
        {
            return storePath + "/" + Abr::blockPath(nameIn(record));
        }

        // The header of a backup in the folder, as its writer fills it in
        Abr::Index2Info header(const std::string &path, uint64_t imageSize) const
        {
            Abr::Index2Info info;
            info.imageSize = imageSize;
            info.blockSize = kBlock;
            info.level = 3;
            info.encrypted = GetParam().encrypted;
            info.nameAlgorithm = info.encrypted ? Abr::NAME_HMAC_SHA256 : Abr::NAME_SHA256;
            std::copy(std::begin(description.store_id), std::end(description.store_id), info.storeId);
            info.store = Abr::makeHeaderPath(path, storePath);
            return info;
        }

        // Writes an index and returns its digest. A parent makes it an incremental of the backup with that digest.
        std::string writeIndex(const std::string &path, const std::string &name, Abr::Index2Info info,
                               const std::vector<Abr::BlockRecord> &records, const std::string &parent = "",
                               const std::string &parentDigest = "")
        {
            if (!parent.empty()) {
                info.kind = Abr::INDEX_INCREMENTAL;
                info.parent = Abr::makeHeaderPath(path, parent);
                for (size_t i = 0; i < 32; ++i) {
                    info.parentDigest[i] = static_cast<uint8_t>(std::stoi(parentDigest.substr(2 * i, 2), nullptr, 16));
                }
            }
            Bytes file;
            std::string digest;
            std::string error;
            EXPECT_TRUE(Abr::buildIndex(info, records, info.encrypted ? keys.index : nullptr, file, digest, error))
                << error;
            bool exists = false;
            EXPECT_TRUE(io->writeNew(path + "/" + name + ".abri", file.data(), file.size(), exists, error)) << error;
            return digest;
        }

        // Lets time pass for everything that is stored so far
        void age(int64_t seconds)
        {
            if (GetParam().s3) {
                storage->now += seconds;
                return;
            }
            for (const auto &entry : std::filesystem::recursive_directory_iterator(folder.path())) {
                if (entry.is_regular_file()) {
                    std::filesystem::last_write_time(entry.path(),
                                                     entry.last_write_time() - std::chrono::seconds(seconds));
                }
            }
        }

        // The time by the clock of the storage
        int64_t storageTime() const { return GetParam().s3 ? storage->now : static_cast<int64_t>(time(nullptr)); }

        std::shared_ptr<Abr::IRestore> open(const std::string &path, const std::string &name, const std::string &key)
        {
            std::shared_ptr<Abr::IRestore> restore;
            return manager->openBackup(path, name, restore, key) ? restore : nullptr;
        }

        static std::unique_ptr<Abr::AwsSdkGuard> sdk;

        ut::TempDir folder;
        std::shared_ptr<ut::MemoryS3> storage = std::make_shared<ut::MemoryS3>();
        std::shared_ptr<Abr::IBackupManager> manager;
        std::shared_ptr<Abr::IRepositoryIo> io;

        Abr::StoreDescription description = {};
        std::string storePath;
        Abr::StoreKeys keys = {};
        std::unique_ptr<Abr::BlockCodec> codec;
        std::shared_ptr<Abr::IBlockStore> blocks;
    };

    inline std::unique_ptr<Abr::AwsSdkGuard> BlockRepositoryTest::sdk;

    inline const auto everywhere = testing::Values(Where{false, false}, Where{false, true}, Where{true, false},
                                                   Where{true, true});

    // The ways blocks are hidden: in a folder, in a bucket without versions and in one with them
    inline const auto everyStorage = testing::Values(Where{false, false}, Where{true, false},
                                                     Where{true, false, true}, Where{true, true, true});
}
