// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Tests for encrypted backups
//
// Encryption has to hold up against more than a round trip: the plaintext must
// not be recoverable from the repository, a wrong key must fail instead of
// returning rubbish, and altered ciphertext must be rejected even when every
// checksum over it has been repaired - that last one is what the GCM tag is for
// and what a plain checksum cannot do.
//

#include <gtest/gtest.h>

#include <cstring>
#include <memory>
#include <string>
#include <vector>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>

#include "core_fixture.h"

namespace
{
    const std::string kKey = "0123456789abcdef0123456789abcdef";
    const std::string kOtherKey = "fedcba9876543210fedcba9876543210";

    //
    // The key chain of the format, made with plain OpenSSL calls and nothing of the library.
    // The tests below rebuild with it what the library stored, so a change in how the library derives a key or
    // a nonce breaks a test before it can break the backups already written.
    //

    // The key that wraps the data key: Argon2id of the secret with one lane, salted with the IV of the backup
    bool argon2idKey(const std::string &secret, const uint8_t salt[16], uint32_t memoryMib, uint32_t passes,
                     unsigned char key[32])
    {
        std::unique_ptr<EVP_KDF, decltype(&EVP_KDF_free)> kdf(EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr),
                                                              EVP_KDF_free);
        if (!kdf) {
            return false;
        }
        std::unique_ptr<EVP_KDF_CTX, decltype(&EVP_KDF_CTX_free)> ctx(EVP_KDF_CTX_new(kdf.get()),
                                                                      EVP_KDF_CTX_free);
        if (!ctx) {
            return false;
        }

        uint32_t memoryKib = memoryMib * 1024;
        uint32_t lanes = 1;
        std::string password = secret;
        uint8_t saltBytes[16];
        memcpy(saltBytes, salt, sizeof(saltBytes));

        const OSSL_PARAM params[] = {
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, password.data(), password.size()),
            OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, saltBytes, sizeof(saltBytes)),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memoryKib),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
            OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
            OSSL_PARAM_construct_end()
        };
        return EVP_KDF_derive(ctx.get(), key, 32, params) == 1;
    }

    // The key that wrapped the data key before the key derivation was added: one SHA-256 of the secret
    bool sha256Key(const std::string &secret, unsigned char key[32])
    {
        unsigned int length = 0;
        return EVP_Digest(secret.data(), secret.size(), key, &length, EVP_sha256(), nullptr) == 1 && length == 32;
    }

    using CipherCtx = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

    // AES-256-GCM with a 12 byte nonce: the ciphertext is as long as the plaintext, the 16 byte tag comes apart
    bool gcmEncrypt(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *plain,
                    int length, unsigned char *cipher, unsigned char tag[16])
    {
        CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int done = 0;
        int rest = 0;
        return ctx
            && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1
            && EVP_EncryptInit_ex(ctx.get(), nullptr, nullptr, key, nonce) == 1
            && EVP_EncryptUpdate(ctx.get(), cipher, &done, plain, length) == 1
            && EVP_EncryptFinal_ex(ctx.get(), cipher + done, &rest) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;
    }

    // False when the tag does not accept the key, the nonce or the ciphertext
    bool gcmDecrypt(const unsigned char key[32], const unsigned char nonce[12], const unsigned char *cipher,
                    int length, const unsigned char tag[16], unsigned char *plain)
    {
        CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int done = 0;
        int rest = 0;
        return ctx
            && EVP_DecryptInit_ex(ctx.get(), EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1
            && EVP_DecryptInit_ex(ctx.get(), nullptr, nullptr, key, nonce) == 1
            && EVP_DecryptUpdate(ctx.get(), plain, &done, cipher, length) == 1
            && EVP_CIPHER_CTX_ctrl(ctx.get(), EVP_CTRL_GCM_SET_TAG, 16, const_cast<unsigned char *>(tag)) == 1
            && EVP_DecryptFinal_ex(ctx.get(), plain + done, &rest) == 1;
    }

    // AES-256-CTR with the whole 16 byte IV as the counter, the same call for both directions
    bool ctrCrypt(const unsigned char key[32], const unsigned char iv[16], const unsigned char *input, int length,
                  unsigned char *output)
    {
        CipherCtx ctx(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
        int done = 0;
        return ctx
            && EVP_EncryptInit_ex(ctx.get(), EVP_aes_256_ctr(), nullptr, key, iv) == 1
            && EVP_EncryptUpdate(ctx.get(), output, &done, input, length) == 1
            && done == length;
    }

    // The nonce of a chunk: the first 12 bytes of the IV, the original offset XORed little-endian into the first 8
    void chunkNonce(const uint8_t iv[16], uint64_t offset, unsigned char nonce[12])
    {
        memcpy(nonce, iv, 12);
        for (int i = 0; i < 8; i++) {
            nonce[i] ^= static_cast<unsigned char>(offset >> (i * 8));
        }
    }

    class EncryptionTest : public ut::CoreTest
    {
    protected:
        static Abr::BackupInfo encryptedInfo(uint8_t compression = 0)
        {
            auto info = ut::defaultInfo();
            info.encryption = 1;
            info.compression = compression;
            return info;
        }

        // Puts a changed header back and repairs its checksum, so that the change reaches what reads the header.
        void storeHeader(const Abr::IndexHeader &header, const std::string &name = kName)
        {
            patchHeader<Abr::IndexHeader>(0, header, name);
            resealHeader(name);
        }

        // The data key of a stored backup, unwrapped the documented way with the secret it was written with
        void dataKeyOf(const Abr::IndexHeader &header, const std::string &secret, unsigned char dataKey[32])
        {
            unsigned char wrappingKey[32];
            ASSERT_TRUE(argon2idKey(secret, header.encryption_iv, header.key_memory, header.key_passes, wrappingKey));
            ASSERT_TRUE(gcmDecrypt(wrappingKey, header.encryption_iv, header.encryption_key,
                                   sizeof(header.encryption_key), header.encryption_key_tag, dataKey))
                << "the tag of the wrapped key does not accept the documented key and nonce";
        }

        // Turns the stored backup into one written before the key derivation was added.
        // Its data key is wrapped with AES-256-CTR under one SHA-256 of the secret, and the header fields that came
        // with the key derivation are zero, as they were while they were reserved.
        void makeItAnOlderBackup(const std::string &secret, const std::string &name = kName)
        {
            auto header = readHeader(name);

            unsigned char dataKey[32];
            ASSERT_NO_FATAL_FAILURE(dataKeyOf(header, secret, dataKey));

            unsigned char hashedSecret[32];
            ASSERT_TRUE(sha256Key(secret, hashedSecret));
            ASSERT_TRUE(ctrCrypt(hashedSecret, header.encryption_iv, dataKey, sizeof(dataKey),
                                 header.encryption_key));

            header.key_wrap = 0;
            header.key_memory = 0;
            header.key_passes = 0;
            memset(header.encryption_key_tag, 0, sizeof(header.encryption_key_tag));

            storeHeader(header, name);
        }

        // Opens the stored backup with a key and tells what the opening found out about it
        Abr::KeyCheck keyCheckWith(const std::string &key, const std::string &name = kName)
        {
            auto restore = newRestore();
            EXPECT_TRUE(restore->open(kPath, name, key));

            const Abr::KeyCheck check = restore->keyCheck();
            EXPECT_TRUE(restore->close());
            return check;
        }
    };

    TEST_F(EncryptionTest, AnEncryptedBackupRoundTrips)
    {
        const auto first = ut::patternBuffer(0x1000, 0x1000, 'A');
        const auto second = ut::randomBuffer(0x1000, 0xabcd);

        writeBackup(encryptedInfo(), { { 0, first }, { 0x8000, second } }, kKey);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::MATCHES);
        EXPECT_EQ(restore->getInfo().keyWrap, Abr::KEY_WRAP_ARGON2ID);

        std::vector<Abr::Range> ranges;
        ASSERT_TRUE(restore->getDataRanges(ranges));
        ASSERT_EQ(ranges.size(), 2u);

        std::vector<char> loaded(0x1000, 0);

        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, first);

        ASSERT_TRUE(restore->loadDataRange(1, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, second);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, ABackupWithoutRandomDataForItsKeyIsRefused)
    {
        ut::MemoryBackup backup(repo, manager);
        backup.failRandomBytes = true;

        ut::CerrCapture cerr;
        EXPECT_FALSE(backup.create(kPath, kName, encryptedInfo(), kKey));
        EXPECT_TRUE(cerr.contains("random source")) << cerr.text();
        EXPECT_TRUE(repo.files.empty()) << "a file was left in the repository";
    }

    TEST_F(EncryptionTest, TheHeaderRecordsTheAlgorithmAndKeyMaterial)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        const auto header = readHeader();
        EXPECT_EQ(header.encryption, 1u);

        // The data key is random per backup and stored wrapped, so neither field
        // may be left at zero.
        const uint8_t zeroKey[sizeof(header.encryption_key)] = {};
        const uint8_t zeroIv[sizeof(header.encryption_iv)] = {};
        EXPECT_NE(memcmp(header.encryption_key, zeroKey, sizeof(zeroKey)), 0);
        EXPECT_NE(memcmp(header.encryption_iv, zeroIv, sizeof(zeroIv)), 0);

        // What is stored is the wrapped data key, never the key the caller gave.
        EXPECT_NE(memcmp(header.encryption_key, kKey.data(), sizeof(header.encryption_key)), 0);
    }

    TEST_F(EncryptionTest, TheHeaderRecordsHowTheDataKeyIsProtected)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        const auto header = readHeader();

        // Every new backup wraps its data key under an Argon2id key and says what the derivation costs, so that
        // a reader repeats it with the same costs.
        EXPECT_EQ(header.key_wrap, 1u);
        EXPECT_EQ(header.key_memory, Abr::KEY_DERIVATION_MEMORY);
        EXPECT_EQ(header.key_passes, Abr::KEY_DERIVATION_PASSES);
        EXPECT_EQ(header.reserved0, 0u);

        const uint8_t zeroTag[sizeof(header.encryption_key_tag)] = {};
        EXPECT_NE(memcmp(header.encryption_key_tag, zeroTag, sizeof(zeroTag)), 0);
    }

    TEST_F(EncryptionTest, AnUnencryptedBackupLeavesTheKeyFieldsZeroed)
    {
        writeBackup(ut::defaultInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } });

        const auto header = readHeader();
        EXPECT_EQ(header.encryption, 0u);
        EXPECT_EQ(header.key_wrap, 0u);
        EXPECT_EQ(header.key_memory, 0u);
        EXPECT_EQ(header.key_passes, 0u);

        const uint8_t zeros[sizeof(header.encryption_key)] = {};
        EXPECT_EQ(memcmp(header.encryption_key, zeros, sizeof(header.encryption_key)), 0);
        EXPECT_EQ(memcmp(header.encryption_iv, zeros, sizeof(header.encryption_iv)), 0);
        EXPECT_EQ(memcmp(header.encryption_key_tag, zeros, sizeof(header.encryption_key_tag)), 0);
    }

    TEST_F(EncryptionTest, TheStoredBytesAreNotThePlaintext)
    {
        const auto original = ut::patternBuffer(0x1000, 0x1000);
        writeBackup(encryptedInfo(), { { 0, original } }, kKey);

        const auto *stored = repo.find(dataFile());
        ASSERT_NE(stored, nullptr);
        ASSERT_GE(stored->size(), original.size());

        EXPECT_NE(memcmp(stored->data(), original.data(), original.size()), 0);
    }

    TEST_F(EncryptionTest, EachChunkCarriesAnAuthenticationTag)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        const auto records = readRecords();
        ASSERT_EQ(records.size(), 1u);

        // AES-256-GCM appends a 16 byte tag to the ciphertext.
        EXPECT_EQ(records[0].chunk_length, records[0].orig_length + 16);
    }

    TEST_F(EncryptionTest, TheStoredChunkDecryptsWithTheDocumentedKeyAndNonce)
    {
        // Rebuilds the whole key and nonce chain with plain OpenSSL calls:
        //   wrapping key = Argon2id(secret, salt = header IV, one lane, memory and passes from the header)
        //   data key     = AES-256-GCM(wrapping key, first 12 bytes of the header IV) over the wrapped key and its tag
        //   nonce        = first 12 bytes of the header IV, the chunk's original offset XORed little-endian into
        //                  the first 8 of them
        //   chunk        = AES-256-GCM(data key, nonce) ciphertext followed by a 16 byte tag
        const uint64_t offset = 0x0102030405060000ull;
        const auto original = ut::randomBuffer(0x1000, 0x5eed);

        auto info = encryptedInfo();
        info.sectors = (offset + 0x10000) / info.sectorSize;
        writeBackup(info, { { offset, original } }, kKey);

        const auto header = readHeader();
        const auto records = readRecords();
        ASSERT_EQ(records.size(), 1u);
        ASSERT_EQ(records[0].orig_offset, offset);

        const auto *data = repo.find(ut::dataName(kPath, kName));
        ASSERT_NE(data, nullptr);

        unsigned char dataKey[32];
        ASSERT_NO_FATAL_FAILURE(dataKeyOf(header, kKey, dataKey));

        unsigned char nonce[12];
        chunkNonce(header.encryption_iv, offset, nonce);

        const auto *chunk = reinterpret_cast<const unsigned char *>(data->data() + records[0].chunk_offset);
        const int cipherLen = static_cast<int>(records[0].chunk_length) - 16;
        ASSERT_EQ(cipherLen, static_cast<int>(original.size()));

        std::vector<char> plain(original.size());
        EXPECT_TRUE(gcmDecrypt(dataKey, nonce, chunk, cipherLen, chunk + cipherLen,
                               reinterpret_cast<unsigned char *>(plain.data())))
            << "the authentication tag does not match the documented nonce";

        EXPECT_EQ(plain, original);
    }

    TEST_F(EncryptionTest, ABackupBuiltByHandFromTheReferenceArgon2idRestores)
    {
        // The wrapping key below was computed by the reference implementation of Argon2, not by OpenSSL:
        //   echo -n "correct horse battery staple" | argon2 abr-golden-iv-01 -id -t 3 -k 65536 -p 1 -l 32 -r
        // The data key 00 01 .. 1f was then wrapped under it with AES-256-GCM and the nonce "abr-golden-i".
        // A header that holds these values must open with the secret, and the data key it gives must decrypt
        // a chunk encrypted with 00 01 .. 1f, or the format is not what its description says.
        const std::string secret = "correct horse battery staple";
        const uint8_t iv[16] = { 'a', 'b', 'r', '-', 'g', 'o', 'l', 'd', 'e', 'n', '-', 'i', 'v', '-', '0', '1' };
        const uint8_t wrappedKey[32] = { 0x75, 0xf0, 0x4f, 0xfe, 0xcb, 0x8d, 0x96, 0xe4, 0x91, 0xf6, 0xa9,
                                         0x7a, 0xb7, 0x98, 0xfa, 0x43, 0xe0, 0x9e, 0x88, 0xfc, 0xa1, 0xf9,
                                         0x58, 0x26, 0x05, 0x04, 0xee, 0xc1, 0x43, 0xc7, 0x96, 0xbb };
        const uint8_t tag[16] = { 0x4c, 0x3f, 0x6f, 0x93, 0xb7, 0xac, 0xd5, 0xe1,
                                  0x27, 0xbc, 0xad, 0x63, 0x16, 0x9b, 0x48, 0xc9 };

        unsigned char dataKey[32];
        for (int i = 0; i < 32; i++) {
            dataKey[i] = static_cast<unsigned char>(i);
        }

        const uint64_t offset = 0x3000;
        const auto original = ut::randomBuffer(0x1000, 0x601d);
        writeBackup(encryptedInfo(), { { offset, original } }, kKey);

        // The chunk is encrypted again with the known data key, in place: its length stays what the index says.
        const auto records = readRecords();
        ASSERT_EQ(records.size(), 1u);
        ASSERT_EQ(records[0].chunk_length, original.size() + 16);

        auto *data = repo.find(dataFile());
        ASSERT_NE(data, nullptr);
        auto *chunk = reinterpret_cast<unsigned char *>(data->data() + records[0].chunk_offset);

        unsigned char nonce[12];
        chunkNonce(iv, offset, nonce);
        ASSERT_TRUE(gcmEncrypt(dataKey, nonce, reinterpret_cast<const unsigned char *>(original.data()),
                               static_cast<int>(original.size()), chunk, chunk + original.size()));
        resealChunk(0);

        auto header = readHeader();
        memcpy(header.encryption_iv, iv, sizeof(iv));
        memcpy(header.encryption_key, wrappedKey, sizeof(wrappedKey));
        memcpy(header.encryption_key_tag, tag, sizeof(tag));
        header.key_memory = 64;
        header.key_passes = 3;
        storeHeader(header);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, secret));
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::MATCHES);

        std::vector<char> loaded(original.size(), 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, original);
        EXPECT_TRUE(restore->close());

        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::DOES_NOT_MATCH);
    }

    TEST_F(EncryptionTest, EveryBackupGetsFreshKeyMaterial)
    {
        const auto original = ut::patternBuffer(0x1000, 0x1000);

        writeBackup(encryptedInfo(), { { 0, original } }, kKey, "first");
        writeBackup(encryptedInfo(), { { 0, original } }, kKey, "second");

        const auto firstHeader = readHeader("first");
        const auto secondHeader = readHeader("second");

        // The same passphrase and the same plaintext must not produce the same
        // ciphertext: the data key and the IV are generated per backup.
        EXPECT_NE(memcmp(firstHeader.encryption_iv, secondHeader.encryption_iv,
                         sizeof(firstHeader.encryption_iv)), 0);
        EXPECT_NE(memcmp(firstHeader.encryption_key, secondHeader.encryption_key,
                         sizeof(firstHeader.encryption_key)), 0);
        EXPECT_NE(*repo.find(ut::dataName(kPath, "first")),
                  *repo.find(ut::dataName(kPath, "second")));
    }

    TEST_F(EncryptionTest, BackupsOfOneSecretAreWrappedWithDifferentKeys)
    {
        const auto original = ut::patternBuffer(0x1000, 0x1000);

        writeBackup(encryptedInfo(), { { 0, original } }, kKey, "first");
        writeBackup(encryptedInfo(), { { 0, original } }, kKey, "second");

        const auto firstHeader = readHeader("first");
        const auto secondHeader = readHeader("second");

        // The IV of a backup salts the derivation, so a guess of the secret that was worked out for one backup
        // is worth nothing on the next.
        unsigned char firstKey[32];
        unsigned char secondKey[32];
        ASSERT_TRUE(argon2idKey(kKey, firstHeader.encryption_iv, firstHeader.key_memory, firstHeader.key_passes,
                                firstKey));
        ASSERT_TRUE(argon2idKey(kKey, secondHeader.encryption_iv, secondHeader.key_memory,
                                secondHeader.key_passes, secondKey));
        EXPECT_NE(memcmp(firstKey, secondKey, sizeof(firstKey)), 0);

        // Each wrapping key opens its own backup and not the other one.
        unsigned char dataKey[32];
        EXPECT_TRUE(gcmDecrypt(firstKey, firstHeader.encryption_iv, firstHeader.encryption_key, 32,
                               firstHeader.encryption_key_tag, dataKey));
        EXPECT_FALSE(gcmDecrypt(firstKey, secondHeader.encryption_iv, secondHeader.encryption_key, 32,
                                secondHeader.encryption_key_tag, dataKey));
    }

    TEST_F(EncryptionTest, AWrongKeyIsToldWhenTheBackupIsOpened)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        auto restore = newRestore();

        // The backup still opens: its header and its checksums are worth reading with any key.
        // The tag of the wrapped data key is what says that the key is not the one of the backup.
        ASSERT_TRUE(restore->open(kPath, kName, kOtherKey));
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::DOES_NOT_MATCH);

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("Failed to decrypt backup chunk")) << cerr.text();
        EXPECT_TRUE(cerr.contains("not the key of the backup")) << cerr.text();

        // Checking the stored bytes needs no key, so it goes on working.
        std::vector<char> scratch;
        EXPECT_TRUE(restore->checkDataRange(0, scratch));

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, AMissingKeyDoesNotReturnData)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName));
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::NOT_CHECKED);

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("Failed to decrypt backup chunk")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, ABackupThatStoredNothingStillChecksItsKey)
    {
        // With no chunk to try a key on, the tag of the wrapped data key is the only thing that can tell.
        writeBackup(encryptedInfo(), {}, kKey);
        ASSERT_TRUE(readRecords().empty());

        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::MATCHES);
        EXPECT_EQ(keyCheckWith(kOtherKey), Abr::KeyCheck::DOES_NOT_MATCH);
    }

    TEST_F(EncryptionTest, AnUnencryptedBackupHasNoKeyToCheck)
    {
        writeBackup(ut::defaultInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } });

        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::NOT_CHECKED);
    }

    TEST_F(EncryptionTest, AChangedKeyProtectionReadsAsAWrongKey)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);
        const auto written = readHeader();

        // Whatever of the wrapped key, its tag, its salt or the costs of its derivation is changed, the right
        // secret no longer gives the data key, and the reader says so instead of handing out a wrong one.
        auto header = written;
        header.encryption_key[5] ^= 0x01;
        storeHeader(header);
        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::DOES_NOT_MATCH) << "wrapped key";

        header = written;
        header.encryption_key_tag[15] ^= 0x80;
        storeHeader(header);
        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::DOES_NOT_MATCH) << "tag";

        // Byte 14 of the IV is part of the salt and not of the nonce.
        header = written;
        header.encryption_iv[14] ^= 0x01;
        storeHeader(header);
        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::DOES_NOT_MATCH) << "salt";

        header = written;
        header.key_passes += 1;
        storeHeader(header);
        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::DOES_NOT_MATCH) << "passes";

        header = written;
        header.key_memory /= 2;
        storeHeader(header);
        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::DOES_NOT_MATCH) << "memory";

        storeHeader(written);
        EXPECT_EQ(keyCheckWith(kKey), Abr::KeyCheck::MATCHES);
    }

    TEST_F(EncryptionTest, KeyDerivationCostsOutsideTheLimitsAreRefused)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);
        const auto written = readHeader();

        // The costs come from a header that anyone who can write to the repository may have changed, so a reader
        // does not spend more memory or time on them than the format allows, and it refuses before it derives.
        struct Costs {
            uint16_t memory;
            uint8_t passes;
        };
        const Costs refused[] = {
            { 0, written.key_passes },
            { written.key_memory, 0 },
            { static_cast<uint16_t>(Abr::KEY_DERIVATION_MAX_MEMORY + 1), written.key_passes },
            { written.key_memory, static_cast<uint8_t>(Abr::KEY_DERIVATION_MAX_PASSES + 1) },
            { 0xffff, 0xff },
        };

        for (const auto &costs : refused) {
            auto header = written;
            header.key_memory = costs.memory;
            header.key_passes = costs.passes;
            storeHeader(header);

            ut::CerrCapture cerr;
            EXPECT_FALSE(newRestore()->open(kPath, kName, kKey))
                << costs.memory << " MiB, " << static_cast<int>(costs.passes) << " passes";
            EXPECT_TRUE(cerr.contains("Unsupported key derivation costs")) << cerr.text();
            EXPECT_EQ(repo.openHandles, 0) << "the index file handle was leaked";
        }
    }

    TEST_F(EncryptionTest, OtherCostsWithinTheLimitsAreRead)
    {
        // A later version may write backups with other costs. This one reads them as long as they are within
        // the limits: here a backup wrapped again by hand with 8 MiB and 1 pass.
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);
        auto header = readHeader();

        unsigned char dataKey[32];
        ASSERT_NO_FATAL_FAILURE(dataKeyOf(header, kKey, dataKey));

        header.key_memory = 8;
        header.key_passes = 1;

        unsigned char wrappingKey[32];
        ASSERT_TRUE(argon2idKey(kKey, header.encryption_iv, header.key_memory, header.key_passes, wrappingKey));
        ASSERT_TRUE(gcmEncrypt(wrappingKey, header.encryption_iv, dataKey, sizeof(dataKey), header.encryption_key,
                               header.encryption_key_tag));
        storeHeader(header);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::MATCHES);

        std::vector<char> loaded(0x1000, 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, ut::patternBuffer(0x1000, 0x1000));
        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, TheKeyProtectionFlagOnAnUnencryptedBackupIsRefused)
    {
        writeBackup(ut::defaultInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } });

        auto header = readHeader();
        header.key_wrap = 1;
        header.key_memory = Abr::KEY_DERIVATION_MEMORY;
        header.key_passes = Abr::KEY_DERIVATION_PASSES;
        storeHeader(header);

        ut::CerrCapture cerr;
        EXPECT_FALSE(newRestore()->open(kPath, kName));
        EXPECT_TRUE(cerr.contains("Invalid key protection")) << cerr.text();
        EXPECT_EQ(repo.openHandles, 0) << "the index file handle was leaked";
    }

    //
    // Backups written before the key derivation was added
    //

    TEST_F(EncryptionTest, ABackupWithTheOlderKeyProtectionStillRestores)
    {
        const auto first = ut::patternBuffer(0x1000, 0x1000, 'A');
        const auto second = ut::randomBuffer(0x1000, 0xabcd);

        writeBackup(encryptedInfo(), { { 0, first }, { 0x8000, second } }, kKey);
        ASSERT_NO_FATAL_FAILURE(makeItAnOlderBackup(kKey));

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));

        EXPECT_EQ(restore->getInfo().encryption, 1u);
        EXPECT_EQ(restore->getInfo().keyWrap, Abr::KEY_WRAP_SHA256);

        // Such a backup has nothing in its header that could tell a wrong key, so the opening leaves that open.
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::NOT_CHECKED);

        std::vector<char> loaded(0x1000, 0);

        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, first);

        ASSERT_TRUE(restore->loadDataRange(1, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, second);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, AWrongKeyOnABackupWithTheOlderKeyProtectionShowsAtTheFirstChunk)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);
        ASSERT_NO_FATAL_FAILURE(makeItAnOlderBackup(kKey));

        auto restore = newRestore();

        // Unwrapping with AES-CTR is unauthenticated, so the wrong key gives a wrong data key and no error.
        // The GCM tag of the chunk is what stops the wrong plaintext from being handed out.
        ASSERT_TRUE(restore->open(kPath, kName, kOtherKey));
        EXPECT_EQ(restore->keyCheck(), Abr::KeyCheck::NOT_CHECKED);

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("Failed to decrypt backup chunk")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, TamperedCiphertextIsCaughtByTheChecksum)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));

        ASSERT_TRUE(repo.corrupt(dataFile(), 0x20));

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("CRC32C mismatch")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, TamperedCiphertextIsCaughtByTheAuthenticationTag)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        // Alter the ciphertext and repair every checksum covering it, so the
        // backup looks intact to the integrity checks. Only the GCM tag can tell
        // that the data was changed by someone without the key.
        ASSERT_TRUE(repo.corrupt(dataFile(), 0x20));
        resealChunk(0);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));

        std::vector<char> loaded(0x1000, 0);

        ut::CerrCapture cerr;
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_TRUE(cerr.contains("Failed to finalize AES-GCM decryption")) << cerr.text();

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, ATruncatedTagIsRejected)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) } }, kKey);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));

        // Losing the tail of the data file has to fail the read, not decrypt a
        // chunk whose tag is missing.
        repo.find(dataFile())->resize(0x800);

        std::vector<char> loaded(0x1000, 0);
        EXPECT_FALSE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, APartialReadOfAnEncryptedChunkReturnsTheRightSlice)
    {
        const auto original = ut::patternBuffer(0x1000, 0x1000);
        writeBackup(encryptedInfo(), { { 0, original } }, kKey);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));

        std::vector<char> loaded(0x200, 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0x300));

        EXPECT_EQ(memcmp(loaded.data(), original.data() + 0x300, loaded.size()), 0);
        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, CompressionAndEncryptionTogetherRoundTrip)
    {
        const auto original = ut::patternBuffer(0x4000, 0x4000);
        writeBackup(encryptedInfo(9), { { 0, original } }, kKey);

        // The chunk is compressed first and encrypted after, so the stored chunk
        // is smaller than the original even with the tag added.
        const auto records = readRecords();
        ASSERT_EQ(records.size(), 1u);
        EXPECT_LT(records[0].chunk_length, records[0].orig_length);

        auto restore = newRestore();
        ASSERT_TRUE(restore->open(kPath, kName, kKey));

        std::vector<char> loaded(original.size(), 0);
        ASSERT_TRUE(restore->loadDataRange(0, loaded.data(), loaded.size(), 0));
        EXPECT_EQ(loaded, original);

        EXPECT_TRUE(restore->close());
    }

    TEST_F(EncryptionTest, EmptyBlocksAreStillEliminated)
    {
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x2000, 0x1000) } }, kKey);

        const auto records = readRecords();
        ASSERT_EQ(records.size(), 1u);
        EXPECT_EQ(records[0].orig_length, 0x1000u);
    }

    TEST_F(EncryptionTest, StoredSizeAccountsForTheBytesActuallyWritten)
    {
        // The counter has to include the authentication tag appended to every
        // chunk, otherwise it does not describe the data file it summarises.
        writeBackup(encryptedInfo(), { { 0, ut::patternBuffer(0x1000, 0x1000) },
                                       { 0x8000, ut::patternBuffer(0x1000, 0x1000) } },
                    kKey);

        EXPECT_EQ(readHeader().stored_data_size, repo.sizeOf(dataFile()));
    }
}
