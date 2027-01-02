// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for the block store in an S3 bucket
//
// The store runs against an S3 storage in memory, with the SDK and the manager as they are in the tools.
// What it sends decides whether a block can be trusted later: the condition that keeps a stored block from being
// replaced, the checksum the storage keeps, and the level and encoding another writer needs to make the same object.
//

#include <gtest/gtest.h>

#include <aws/core/http/HttpClientFactory.h>

#include <memory>
#include <string>
#include <vector>

#include <zstd.h>

#include "block_test_support.h"
#include "memory_s3.h"
#include "s3_block_store.h"

using Abr::BlockName;
using Abr::BlockState;
using Abr::BlockWrite;
using Abr::S3BlockStore;
using bt::Bytes;

namespace
{
    const uint32_t kBlockSize = 64 * 1024;
    const size_t kMaxObject = kBlockSize + 48;

    class S3BlockStoreTest : public testing::Test
    {
    protected:
        static void SetUpTestSuite() { sdk = std::make_unique<Abr::AwsSdkGuard>(); }

        static void TearDownTestSuite() { sdk.reset(); }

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
            // Pauses short enough for a test of a busy storage
            params.m_retryTimes.firstPause = std::chrono::milliseconds(10);
            manager = std::make_shared<Abr::S3BackupManager>();
            ASSERT_TRUE(manager->initialize(params));

            uint8_t key[32];
            std::string error;
            ASSERT_TRUE(Abr::makeStoreDescription(kBlockSize, Abr::STORE_OF_JOB, "server-1", "", 1798848000,
                                                  description, key, error))
                << error;
            storePath = "job/.blocks/" + Abr::storeIdText(description.store_id);
            ASSERT_TRUE(Abr::createS3BlockStore(paramsFor(storePath), description, error)) << error;
        }

        Abr::S3BlockStoreParams paramsFor(const std::string &path) const
        {
            Abr::S3BlockStoreParams params;
            params.client = manager->getS3Client();
            params.retry = &manager->getRetry();
            params.bucket = ut::MemoryS3::BUCKET;
            params.store = path;
            return params;
        }

        S3BlockStore store() const { return S3BlockStore(paramsFor(storePath)); }

        std::string keyOf(const BlockName &name) const { return storePath + "/" + Abr::blockPath(name); }

        // A block of the store as a writer makes it: named, packed at the level, with its header
        struct Block
        {
            BlockName name;
            Bytes content;
            Bytes object;
        };

        static Block blockOf(uint32_t seed, int level = 3)
        {
            const Abr::BlockCodec codec(kBlockSize);
            Block block;
            block.content = bt::text(kBlockSize, seed);
            std::string error;
            EXPECT_TRUE(codec.name(block.content.data(), kBlockSize, block.name));
            EXPECT_TRUE(codec.encode(block.name, block.content.data(), kBlockSize, level, block.object, error))
                << error;
            return block;
        }

        static BlockWrite put(S3BlockStore &blocks, const Block &block)
        {
            BlockWrite written = BlockWrite::WRITTEN;
            std::string error;
            EXPECT_TRUE(blocks.put(block.name, block.object.data(), block.object.size(), written, error)) << error;
            return written;
        }

        static BlockState ask(S3BlockStore &blocks, const BlockName &name)
        {
            BlockState state;
            std::string error;
            EXPECT_TRUE(blocks.ask(name, state, error)) << error;
            return state;
        }

        static Bytes get(S3BlockStore &blocks, const BlockName &name, bool *found = nullptr)
        {
            Bytes object;
            bool there = false;
            std::string error;
            EXPECT_TRUE(blocks.get(name, kMaxObject, object, there, error)) << error;
            if (found) {
                *found = there;
            }
            return object;
        }

        static std::string text(const Bytes &bytes) { return std::string(bytes.begin(), bytes.end()); }

        std::string header(const std::string &name) const
        {
            const auto found = storage->lastPutHeaders.find(name.c_str());
            return found == storage->lastPutHeaders.end() ? "" : std::string(found->second.c_str());
        }

        static std::string base64Sha256(const Bytes &data)
        {
            const Bytes digest = bt::sha256(data);
            return Aws::Utils::HashingUtils::Base64Encode(Aws::Utils::ByteBuffer(digest.data(), digest.size())).c_str();
        }

        static std::unique_ptr<Abr::AwsSdkGuard> sdk;

        std::shared_ptr<ut::MemoryS3> storage = std::make_shared<ut::MemoryS3>();
        std::shared_ptr<Abr::S3BackupManager> manager;
        Abr::StoreDescription description;
        std::string storePath;
    };

    std::unique_ptr<Abr::AwsSdkGuard> S3BlockStoreTest::sdk;
}

TEST_F(S3BlockStoreTest, ANewStoreIsItsDescriptionWrittenOnlyWhereThereIsNone)
{
    const std::string key = storePath + "/.store.abrs";

    EXPECT_EQ(storage->body(key), text(bt::bytesOf(description)));
    EXPECT_EQ(header("if-none-match"), "*");
    EXPECT_EQ(header("x-amz-checksum-sha256"), base64Sha256(bt::bytesOf(description)));
    EXPECT_EQ(header("x-amz-meta-abr-level"), "");

    Abr::StoreDescription read;
    std::string error;
    S3BlockStore blocks = store();
    ASSERT_TRUE(blocks.readDescription(read, error)) << error;
    EXPECT_EQ(bt::bytesOf(read), bt::bytesOf(description));
    EXPECT_FALSE(blocks.holdsCheckedBlocks());
}

TEST_F(S3BlockStoreTest, AStoreIsNotMadeTwice)
{
    Abr::StoreDescription other = description;
    other.created += 1;
    storage->versioned = true;

    std::string error;
    EXPECT_FALSE(Abr::createS3BlockStore(paramsFor(storePath), description, error));
    EXPECT_NE(error.find("already"), std::string::npos) << error;
    EXPECT_EQ(storage->versionsOf(storePath + "/.store.abrs"), 1u);
}

TEST_F(S3BlockStoreTest, AStoreIsMadeOnlyUnderAKeyNamedByItsId)
{
    std::string error;
    const std::string id = Abr::storeIdText(description.store_id);

    EXPECT_FALSE(Abr::createS3BlockStore(paramsFor("job/.blocks/another-name"), description, error));
    EXPECT_NE(error.find("ID of the store"), std::string::npos) << error;
    for (const std::string &path : {"../" + id, "job//" + id, "/" + id, std::string()}) {
        EXPECT_FALSE(Abr::createS3BlockStore(paramsFor(path), description, error)) << path;
    }
    EXPECT_EQ(storage->versionsOf("job/.blocks/another-name/.store.abrs"), 0u);
}

TEST_F(S3BlockStoreTest, AKeyWithoutADescriptionIsNoStore)
{
    S3BlockStore blocks(paramsFor("job/.blocks/empty"));
    Abr::StoreDescription read;
    std::string error;

    EXPECT_FALSE(blocks.readDescription(read, error));
    EXPECT_NE(error.find(".store.abrs"), std::string::npos) << error;

    storage->addPlain("job/.blocks/short/.store.abrs", "too short");
    S3BlockStore shortStore(paramsFor("job/.blocks/short"));
    EXPECT_FALSE(shortStore.readDescription(read, error));
}

TEST_F(S3BlockStoreTest, TheStoreIsTheOneItsFolderIsNamedAfter)
{
    S3BlockStore blocks = store();
    Abr::StoreDescription read;
    Abr::StoreInfo info;
    std::string error;

    ASSERT_TRUE(Abr::readStoreInfo(blocks, storePath, read, info, error)) << error;
    EXPECT_EQ(info.blockSize, kBlockSize);
    EXPECT_EQ(info.id, Abr::storeIdText(description.store_id));

    // The description of one store under the key of another
    const std::string other = "job/.blocks/11111111-2222-4333-8444-555555555555";
    storage->addPlain(other + "/.store.abrs", text(bt::bytesOf(description)));
    S3BlockStore moved(paramsFor(other));
    EXPECT_FALSE(Abr::readStoreInfo(moved, other, read, info, error));
    EXPECT_NE(error.find("description of the store"), std::string::npos) << error;
}

TEST_F(S3BlockStoreTest, TheCounterIsADecimalNumberAndAStoreWithoutOneCountsZero)
{
    S3BlockStore blocks = store();
    uint64_t counter = 99;
    std::string error;

    ASSERT_TRUE(blocks.readCounter(counter, error)) << error;
    EXPECT_EQ(counter, 0u);

    storage->addPlain(storePath + "/.counter", "41\n");
    ASSERT_TRUE(blocks.readCounter(counter, error)) << error;
    EXPECT_EQ(counter, 41u);

    storage->addPlain(storePath + "/.counter", "41");
    EXPECT_FALSE(blocks.readCounter(counter, error));
}

TEST_F(S3BlockStoreTest, ABlockIsOneObjectUnderTheTwoFolderLevelsOfItsName)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(1);

    EXPECT_FALSE(ask(blocks, block.name).stored);
    EXPECT_EQ(put(blocks, block), BlockWrite::WRITTEN);

    const std::string nameText = Abr::blockNameText(block.name);
    const std::string key = storePath + "/" + nameText.substr(0, 2) + "/" + nameText.substr(2, 2) + "/" + nameText;
    EXPECT_EQ(storage->body(key), text(block.object));
    EXPECT_EQ(storage->puts[key], 1);

    bool found = false;
    EXPECT_EQ(get(blocks, block.name, &found), block.object);
    EXPECT_TRUE(found);
}

TEST_F(S3BlockStoreTest, AWriteNamesItsConditionItsChecksumAndHowTheBlockWasMade)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(2, 9);

    put(blocks, block);

    EXPECT_EQ(header("if-none-match"), "*");
    EXPECT_EQ(header("x-amz-checksum-sha256"), base64Sha256(block.object));
    EXPECT_EQ(header("x-amz-meta-abr-level"), "9");
    EXPECT_EQ(header("x-amz-meta-abr-encoding"), std::to_string(ZSTD_versionNumber()));

    // One checksum, the one the storage is to keep: a second one of another kind makes S3 refuse the request
    for (const auto &each : storage->lastPutHeaders) {
        const std::string name = each.first.c_str();
        if (name.compare(0, 15, "x-amz-checksum-") == 0) {
            EXPECT_EQ(name, "x-amz-checksum-sha256") << each.second;
        }
    }
    EXPECT_EQ(header("x-amz-object-lock-mode"), "");
}

TEST_F(S3BlockStoreTest, TheStorageTellsChecksumLevelAndEncodingOfAStoredBlockInOneAnswer)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(3, 9);
    put(blocks, block);

    const BlockState state = ask(blocks, block.name);

    EXPECT_TRUE(state.stored);
    EXPECT_EQ(state.size, block.object.size());
    ASSERT_TRUE(state.hasChecksum);
    EXPECT_EQ(bt::bytesOf(state.checksum), bt::sha256(block.object));
    ASSERT_TRUE(state.hasEncoding);
    EXPECT_EQ(state.level, 9);
    EXPECT_EQ(state.encoding, ZSTD_versionNumber());
}

TEST_F(S3BlockStoreTest, AWriterWithAnotherLevelMakesTheStoredObjectAgainAndFindsItEqual)
{
    // The comparison before a block is reused: the writer is set to level 3, the block was stored at level 9
    S3BlockStore blocks = store();
    const Block stored = blockOf(4, 9);
    put(blocks, stored);
    const Block own = blockOf(4, 3);
    ASSERT_NE(own.object, stored.object);

    const BlockState state = ask(blocks, own.name);
    ASSERT_TRUE(state.hasChecksum && state.hasEncoding);
    ASSERT_EQ(state.encoding, Abr::BlockCodec::ownEncoding());

    const Abr::BlockCodec codec(kBlockSize);
    Bytes again;
    std::string error;
    ASSERT_TRUE(codec.encode(own.name, own.content.data(), kBlockSize, state.level, again, error)) << error;
    EXPECT_EQ(bt::sha256(again), bt::bytesOf(state.checksum));
}

TEST_F(S3BlockStoreTest, AStoredBlockIsNotWrittenAgain)
{
    storage->versioned = true;
    S3BlockStore blocks = store();
    const Block block = blockOf(5);
    Block other = blockOf(6);
    other.name = block.name;

    EXPECT_EQ(put(blocks, block), BlockWrite::WRITTEN);
    EXPECT_EQ(put(blocks, other), BlockWrite::ALREADY_STORED);

    EXPECT_EQ(storage->versionsOf(keyOf(block.name)), 1u);
    EXPECT_EQ(get(blocks, block.name), block.object);
}

TEST_F(S3BlockStoreTest, AHiddenBlockIsNotStoredAndIsWrittenAgainAsANewVersion)
{
    storage->versioned = true;
    S3BlockStore blocks = store();
    const Block block = blockOf(7);
    put(blocks, block);

    // What hides a block in a bucket with versions: a delete marker on its name
    storage->hide(keyOf(block.name));

    EXPECT_FALSE(ask(blocks, block.name).stored);
    bool found = true;
    get(blocks, block.name, &found);
    EXPECT_FALSE(found);

    EXPECT_EQ(put(blocks, block), BlockWrite::WRITTEN);
    EXPECT_TRUE(ask(blocks, block.name).stored);
    EXPECT_EQ(storage->versionsOf(keyOf(block.name)), 3u);
}

TEST_F(S3BlockStoreTest, AStorageThatIgnoresTheConditionReplacesTheBlock)
{
    // Garage takes the write: there a writer is as much to be trusted as anyone who can write to the bucket
    storage->ignoresIfNoneMatch = true;
    S3BlockStore blocks = store();
    const Block block = blockOf(8, 3);
    const Block again = blockOf(8, 9);

    EXPECT_EQ(put(blocks, block), BlockWrite::WRITTEN);
    EXPECT_EQ(put(blocks, again), BlockWrite::WRITTEN);
    EXPECT_EQ(get(blocks, block.name), again.object);
}

TEST_F(S3BlockStoreTest, ABlockPutOverAStoredNameLandsOnTopAndTheStoredVersionStays)
{
    storage->versioned = true;
    S3BlockStore blocks = store();
    const Block block = blockOf(9);
    Block wrong = blockOf(10);
    wrong.name = block.name;
    put(blocks, wrong);

    std::string error;
    ASSERT_TRUE(blocks.putOver(block.name, block.object.data(), block.object.size(), error)) << error;

    EXPECT_EQ(storage->versionsOf(keyOf(block.name)), 2u);
    EXPECT_EQ(get(blocks, block.name), block.object);
    EXPECT_EQ(header("if-none-match"), "");
    EXPECT_EQ(bt::bytesOf(ask(blocks, block.name).checksum), bt::sha256(block.object));
}

TEST_F(S3BlockStoreTest, ANameThatIsNotStoredIsAnAnswerAndNoFailure)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(11);

    EXPECT_FALSE(ask(blocks, block.name).stored);
    bool found = true;
    EXPECT_TRUE(get(blocks, block.name, &found).empty());
    EXPECT_FALSE(found);
}

TEST_F(S3BlockStoreTest, AnObjectLongerThanABlockOfTheStoreCanBeIsNotRead)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(12);
    storage->addPlain(keyOf(block.name), std::string(kMaxObject + 1, 'x'));

    Bytes object;
    bool found = false;
    std::string error;
    EXPECT_FALSE(blocks.get(block.name, kMaxObject, object, found, error));
    EXPECT_NE(error.find("longer"), std::string::npos) << error;

    storage->addPlain(keyOf(block.name), std::string(kMaxObject, 'x'));
    EXPECT_EQ(get(blocks, block.name).size(), kMaxObject);
}

TEST_F(S3BlockStoreTest, AnObjectWithoutChecksumOrEncodingTellsNothingToCompareWith)
{
    // What another program stored under the name of a block, or a storage that keeps no checksum
    S3BlockStore blocks = store();
    const Block plain = blockOf(13);
    storage->addPlain(keyOf(plain.name), text(plain.object));

    BlockState state = ask(blocks, plain.name);
    EXPECT_TRUE(state.stored);
    EXPECT_FALSE(state.hasChecksum);
    EXPECT_FALSE(state.hasEncoding);

    storage->forgetsSha256 = true;
    const Block forgotten = blockOf(14);
    put(blocks, forgotten);
    state = ask(blocks, forgotten.name);
    EXPECT_FALSE(state.hasChecksum);
    EXPECT_TRUE(state.hasEncoding);
}

TEST_F(S3BlockStoreTest, ALevelOrAnEncodingThatIsNoNumberOfTheFormatIsNotTaken)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(15);
    put(blocks, block);

    for (const auto &[level, encoding] : std::vector<std::pair<std::string, std::string>>{
             {"nine", "10507"}, {"23", "10507"}, {"-8", "10507"}, {"3", ""}, {"3", "1.5.7"}, {"3 ", "10507"},
             {"3", "-1"}, {"3", "99999999999999"}}) {
        storage->metadata(keyOf(block.name)) = {{"abr-level", level}, {"abr-encoding", encoding}};
        EXPECT_FALSE(ask(blocks, block.name).hasEncoding) << level << " / " << encoding;
    }

    storage->metadata(keyOf(block.name)) = {{"abr-level", "-7"}, {"abr-encoding", "10507"}};
    const BlockState state = ask(blocks, block.name);
    ASSERT_TRUE(state.hasEncoding);
    EXPECT_EQ(state.level, -7);
    EXPECT_EQ(state.encoding, 10507u);
}

TEST_F(S3BlockStoreTest, ABusyStorageIsAskedAgain)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(16);

    // More refusals than the SDK tries a request for on its own
    storage->refusedPuts = 4;
    EXPECT_EQ(put(blocks, block), BlockWrite::WRITTEN);
    EXPECT_EQ(storage->refusedPuts, 0);
    EXPECT_EQ(get(blocks, block.name), block.object);

    storage->failingHeads[keyOf(block.name)] = 4;
    EXPECT_TRUE(ask(blocks, block.name).stored);
}

TEST_F(S3BlockStoreTest, AWriterWhoseKeyMayHoldBlocksWritesThemWithTheHold)
{
    Abr::S3BlockStoreParams params = paramsFor(storePath);
    params.retention.m_mode = Abr::ImmutabilityMode::GOVERNANCE;
    params.retention.m_retainUntil = Aws::Utils::DateTime(static_cast<int64_t>(1893456000000));
    S3BlockStore blocks(params);

    put(blocks, blockOf(17));

    EXPECT_EQ(header("x-amz-object-lock-mode"), "GOVERNANCE");
    EXPECT_EQ(header("x-amz-object-lock-retain-until-date").substr(0, 10), "2030-01-01");
}

TEST_F(S3BlockStoreTest, WhatIsNoBlockIsNotSent)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(18);
    BlockWrite written;
    std::string error;

    EXPECT_FALSE(blocks.put(block.name, block.object.data(), 32, written, error));
    EXPECT_FALSE(blocks.putOver(block.name, block.object.data(), 10, error));
    EXPECT_EQ(storage->puts[keyOf(block.name)], 0);
}

TEST_F(S3BlockStoreTest, AStoreWithoutAValidPathOrABucketServesNothing)
{
    const Block block = blockOf(19);
    Abr::S3BlockStoreParams noClient = paramsFor(storePath);
    noClient.client = nullptr;

    for (const Abr::S3BlockStoreParams &params : {paramsFor("../outside"), paramsFor("job/../x"), paramsFor(""),
                                                  paramsFor("job\\vm"), noClient}) {
        S3BlockStore blocks(params);
        BlockState state;
        BlockWrite written;
        Bytes read;
        bool found = false;
        uint64_t counter = 0;
        Abr::StoreDescription readDescription;
        std::string error;

        EXPECT_FALSE(blocks.ask(block.name, state, error)) << params.store;
        EXPECT_FALSE(blocks.put(block.name, block.object.data(), block.object.size(), written, error));
        EXPECT_FALSE(blocks.putOver(block.name, block.object.data(), block.object.size(), error));
        EXPECT_FALSE(blocks.get(block.name, kMaxObject, read, found, error));
        EXPECT_FALSE(blocks.readCounter(counter, error));
        EXPECT_FALSE(blocks.readDescription(readDescription, error));
        EXPECT_FALSE(error.empty());
    }
}

TEST_F(S3BlockStoreTest, ABlockGoesThroughTheStoreAndComesBackAsItsContent)
{
    S3BlockStore blocks = store();
    const Block block = blockOf(20);
    put(blocks, block);

    const Bytes stored = get(blocks, block.name);
    const Abr::BlockCodec codec(kBlockSize);
    Bytes restored(kBlockSize);
    uint32_t length = 0;
    std::string error;
    ASSERT_TRUE(codec.decode(block.name, stored.data(), stored.size(), restored.data(), length, error)) << error;
    EXPECT_EQ(restored, block.content);
}
