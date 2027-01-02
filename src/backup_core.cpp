// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// Backup and restore core classes
//

#include "backup_core.h"
#include "abr_block_format.h"
#include "crc32c_combine.h"
#include <iostream>
#include <memory>
#include <algorithm>
#include <bit>
#include <cstring>
#include <new>
#include <numeric>
#include <assert.h>
#include <zstd.h>
#include <openssl/aes.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/rand.h>
#include <openssl/err.h>
#include "crc32c/crc32c.h"

static_assert(sizeof(Abr::IndexHeader) == Abr::INDEX_FILE_HEADER_SIZE, "ABR IndexHeader size mismatch");
static_assert(sizeof(Abr::IndexRecord) == Abr::INDEX_FILE_RECORD_SIZE, "ABR IndexRecord size mismatch");

// The index is written and read as the in-memory image of IndexHeader and IndexRecord, and the format defines that
// image as little-endian. A big-endian build would write backups no other build can read, so it is refused here
// rather than left to produce them.
static_assert(std::endian::native == std::endian::little, "ABR index format requires a little-endian host");

#ifdef _WIN32
// OpenSSL reads openssl.cnf from the directory it was built for when an algorithm is first asked for, and loads the
// libraries that file names. On Windows that directory is a path below the root of the drive, where any local user
// may create it, and the process that would load those libraries is often an administrator's.
// Nothing here needs a configuration file, since the default provider is built in. So OpenSSL is told, before
// anything else can use it, never to read one.
static const int g_opensslReadsNoConfiguration = OPENSSL_init_crypto(OPENSSL_INIT_NO_LOAD_CONFIG, nullptr);
#endif

// AES-256-GCM is used with the standard 12-byte nonce. The header keeps a 16-byte IV, of which only the first 12
// bytes form the nonce: that is what OpenSSL used when the IV length was left at its default, and every existing
// encrypted backup depends on exactly that. The chunk's original offset is XORed little-endian into the first 8
// bytes, so each chunk of a backup gets its own nonce under the backup's own key.
static const int kGcmNonceLength = 12;

static void makeChunkNonce(const uint8_t iv[16], uint64_t offset, uint8_t nonce[kGcmNonceLength])
{
    memcpy(nonce, iv, kGcmNonceLength);
    for (size_t i = 0; i < sizeof(offset); ++i) {
        nonce[i] ^= (offset >> (i * 8)) & 0xFF;
    }
}

//
// SHA-256 of data that comes in pieces, in lower case hex
//
class Sha256
{
public:
    Sha256()
        : m_ctx(EVP_MD_CTX_new(), EVP_MD_CTX_free)
        , m_ok(m_ctx && EVP_DigestInit_ex(m_ctx.get(), EVP_sha256(), nullptr) == 1)
    {}

    void update(const void *pData, size_t length)
    {
        m_ok = m_ok && EVP_DigestUpdate(m_ctx.get(), pData, length) == 1;
    }

    bool finish(std::string &hex)
    {
        uint8_t digest[EVP_MAX_MD_SIZE];
        unsigned int length = 0;

        if (!m_ok || EVP_DigestFinal_ex(m_ctx.get(), digest, &length) != 1) {
            std::cerr << "Failed to calculate the SHA-256 of the index" << std::endl;
            return false;
        }

        static const char digits[] = "0123456789abcdef";
        hex.clear();
        for (unsigned int i = 0; i < length; ++i) {
            hex += digits[digest[i] >> 4];
            hex += digits[digest[i] & 0xF];
        }
        return true;
    }

private:
    std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> m_ctx;
    bool m_ok;
};

// The data key of a backup is stored wrapped with a key made from the secret the caller gives.
// Backups written before the key derivation was added made it with one SHA-256 of the secret and wrapped with
// AES-256-CTR, which has no way to tell a wrong secret.
// They are still read that way, and no backup is written that way any more.
static bool hashSecret(const std::string &password, uint8_t derivedKey[32])
{
    unsigned int digestLen = 0;

    if (!EVP_Digest(reinterpret_cast<const unsigned char*>(password.data()), password.size(),
                    derivedKey, &digestLen, EVP_sha256(), nullptr)) {
        return false;
    }

    return digestLen == 32;
}

static bool unwrapHashedKey(const uint8_t *wrappedKey, size_t keyLen, const std::string &password,
                            uint8_t *key, const uint8_t *iv)
{
    uint8_t derivedKey[32] = {};
    if (!hashSecret(password, derivedKey)) {
        return false;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }

    int rv = 0;
    int len = 0;
    int finalLen = 0;

    rv = EVP_DecryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr, nullptr, nullptr);
    if (rv != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    rv = EVP_CIPHER_CTX_set_padding(ctx, 0);
    if (rv != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    rv = EVP_DecryptInit_ex(ctx, nullptr, nullptr, derivedKey, iv);
    if (rv != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    rv = EVP_DecryptUpdate(ctx, key, &len, wrappedKey, static_cast<int>(keyLen));
    if (rv != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    rv = EVP_DecryptFinal_ex(ctx, key + len, &finalLen);
    if (rv != 1) {
        EVP_CIPHER_CTX_free(ctx);
        return false;
    }

    EVP_CIPHER_CTX_free(ctx);
    return true;
}

// New backups make the wrapping key with Argon2id, salted with the IV of the backup.
// A guess of the secret then costs the memory and the passes the header names, and it has to be made again for
// every backup, where one SHA-256 let billions of guesses a second be tried on all backups at once.
// One lane is used: the number of lanes changes the key, and OpenSSL computes them one after another unless
// the program sets up its thread pool.
static bool deriveWrappingKey(const std::string &password, const uint8_t salt[16], uint32_t memoryMib,
                              uint32_t passes, uint8_t derivedKey[32])
{
    EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
    if (!kdf) {
        std::cerr << "The OpenSSL library in use has no Argon2id key derivation" << std::endl;
        return false;
    }

    EVP_KDF_CTX *ctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);
    if (!ctx) {
        return false;
    }

    uint32_t memoryKib = memoryMib * 1024;
    uint32_t lanes = 1;

    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, const_cast<char*>(password.data()),
                                          password.size()),
        OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, const_cast<uint8_t*>(salt), 16),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &memoryKib),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &passes),
        OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
        OSSL_PARAM_construct_end()
    };

    const int rv = EVP_KDF_derive(ctx, derivedKey, 32, params);
    EVP_KDF_CTX_free(ctx);

    if (rv != 1) {
        std::cerr << "Failed to derive the key that protects the data key: Argon2id with " << memoryMib
                  << " MiB of memory did not run" << std::endl;
        return false;
    }
    return true;
}

// Wraps the data key with AES-256-GCM under the derived key.
// The nonce is the first 12 bytes of the IV of the backup: the derived key is used for this one encryption only,
// and the chunks, whose nonces start from the same bytes, are encrypted with another key.
// The tag is what tells a wrong secret from the right one when the backup is opened.
static bool wrapDataKey(const uint8_t key[32], const uint8_t derivedKey[32], const uint8_t iv[16],
                        uint8_t wrappedKey[32], uint8_t tag[16])
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }

    int len = 0;
    int finalLen = 0;

    const bool wrapped = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceLength, nullptr) == 1
        && EVP_EncryptInit_ex(ctx, nullptr, nullptr, derivedKey, iv) == 1
        && EVP_EncryptUpdate(ctx, wrappedKey, &len, key, 32) == 1
        && EVP_EncryptFinal_ex(ctx, wrappedKey + len, &finalLen) == 1
        && len + finalLen == 32
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag) == 1;

    EVP_CIPHER_CTX_free(ctx);
    return wrapped;
}

// Unwraps the data key. matches tells whether the tag accepted the derived key, so a wrong secret is told apart
// from a failure of the library, which returns false.
static bool unwrapDataKey(const uint8_t wrappedKey[32], const uint8_t tag[16], const uint8_t derivedKey[32],
                          const uint8_t iv[16], uint8_t key[32], bool &matches)
{
    matches = false;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return false;
    }

    int len = 0;
    int finalLen = 0;

    const bool ready = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceLength, nullptr) == 1
        && EVP_DecryptInit_ex(ctx, nullptr, nullptr, derivedKey, iv) == 1
        && EVP_DecryptUpdate(ctx, key, &len, wrappedKey, 32) == 1
        && EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, const_cast<uint8_t*>(tag)) == 1;

    if (ready) {
        matches = EVP_DecryptFinal_ex(ctx, key + len, &finalLen) == 1 && len + finalLen == 32;
    }

    EVP_CIPHER_CTX_free(ctx);
    return ready;
}

std::string join_backup_path(const std::string &path, const std::string &name)
{
    if (path.empty()) {
        return name;
    }
    if (name.empty()) {
        return path;
    }
    return path + "/" + name;
}

Abr::BackupCore::~BackupCore()
{
    // Nothing may be left over here: the file operations needed to remove it are
    // pure virtual, so the derived destructor is the last place that can clean up
    // and it is required to have called discardPartialBackup().
    assert(m_hIndexFile == nullptr);
    assert(m_hDataFile == nullptr);
    assert(!m_indexFileCreated && !m_dataFileCreated);
}

bool Abr::BackupCore::discardPartialBackup()
{
    bool ok = true;

    // The index goes first: while it is absent the data file is not visible as a
    // backup at all, so a cleanup that is itself interrupted never leaves a
    // listed but unrestorable backup behind.
    if (m_hIndexFile) {
        ok = closeFile(m_hIndexFile, true) && ok;
        m_hIndexFile = nullptr;
    } else if (m_indexFileCreated) {
        ok = deleteFile(join_backup_path(m_path, m_name) + Abr::INDEX_FILE_EXT) && ok;
    }
    m_indexFileCreated = false;

    if (m_hDataFile) {
        ok = closeFile(m_hDataFile, true) && ok;
        m_hDataFile = nullptr;
    } else if (m_dataFileCreated) {
        ok = deleteFile(join_backup_path(m_path, m_name) + Abr::DATA_FILE_EXT) && ok;
    }
    m_dataFileCreated = false;

    m_dataBufLength = 0;
    m_dataFileLength = 0;
    m_indexRecords.clear();

    if (!ok) {
        std::cerr << "Failed to remove the partial backup '" << m_name << "', it has to be deleted manually!"
                  << std::endl;
    }

    return ok;
}

bool Abr::BackupCore::create(const std::string &path, const std::string &name,
     const BackupInfo &info, const std::string encryptionKey)
{
    if (info.sectors == 0 || info.sectorSize == 0) {
        std::cerr << "Invalid backup info: sectors and sectorSize must be greater than zero" << std::endl;
        return false;
    }
    if (info.sectorSize != 512 && info.sectorSize != 4096) {
        std::cerr << "Invalid backup info: sectorSize must be 512 or 4096" << std::endl;
        return false;
    }
    if (info.phySectorSize % info.sectorSize || !info.phySectorSize) {
        std::cerr << "Invalid backup info: phySectorSize must be a multiple of sectorSize" << std::endl;
        return false;
    }
    if (info.alignment > 0x100000) {
        std::cerr << "Invalid backup info: alignment is too large" << std::endl;
        return false;
    }

    // finalizeBackup() records the data file name in the fixed size name list of
    // the index header. A name that does not fit there could not be written back,
    // so it is refused here rather than after a whole backup has been written.
    if (name.size() + strlen(Abr::DATA_FILE_EXT) >= sizeof(Abr::IndexHeader::data_file_names)) {
        std::cerr << "Invalid backup name: it needs " << (name.size() + strlen(Abr::DATA_FILE_EXT))
                  << " bytes with the data file extension, the name list of the index header holds "
                  << sizeof(Abr::IndexHeader::data_file_names) - 1 << std::endl;
        return false;
    }

    if (info.compression != 0) {
        if (info.compression > 22) {
            std::cerr << "Unsupported Zstd compression level " << info.compression << std::endl;
            return false;
        }
    }

    if (info.encryption) {
        if (info.encryption > 1) {
            std::cerr << "Unsupported encryption algorithm " << info.encryption << std::endl;
            return false;
        }
        if (encryptionKey.empty()) {
            std::cerr << "Encryption key is required for algorithm " << info.encryption << std::endl;
            return false;
        }

        // Generate random data encryption key and IV for AES-256-GCM
        if (!randomBytes(m_cryptoKey, sizeof(m_cryptoKey)) || !randomBytes(m_cryptoIV, sizeof(m_cryptoIV))) {
            std::cerr << "Failed to generate the data encryption key: the random source gave no data" << std::endl;
            return false;
        }

        uint8_t derivedKey[32] = {};
        const bool wrapped = deriveWrappingKey(encryptionKey, m_cryptoIV, Abr::KEY_DERIVATION_MEMORY,
                                               Abr::KEY_DERIVATION_PASSES, derivedKey)
            && wrapDataKey(m_cryptoKey, derivedKey, m_cryptoIV, m_encryptedKey, m_encryptedKeyTag);
        OPENSSL_cleanse(derivedKey, sizeof(derivedKey));

        if (!wrapped) {
            std::cerr << "Failed to wrap encryption key" << std::endl;
            return false;
        }
    }

    m_path = path;
    m_name = name;
    m_info = info;
    m_info.indexDigest.clear();
    m_info.keyWrap = info.encryption ? Abr::KEY_WRAP_ARGON2ID : Abr::KEY_WRAP_SHA256;

    m_info.orig_data_size = 0;
    m_info.stored_data_size = 0;
    
    m_dataBufLength = 0;
    if (m_maxWriteSize && !reserveDataBuffer()) {
        return false;
    }

    // Create index file
    std::string fullPath = join_backup_path(path, name) + Abr::INDEX_FILE_EXT;

    m_hIndexFile = createFile(fullPath, false);
    if (!m_hIndexFile) {
        std::cerr << "Failed to create index file " << fullPath << std::endl;
        return false;
    }
    m_indexFileCreated = true;

    // Create data file
    fullPath = join_backup_path(path, name) + Abr::DATA_FILE_EXT;

    m_hDataFile = createFile(fullPath, true);
    if (!m_hDataFile) {
        std::cerr << "Failed to create backup file " << fullPath << std::endl;
        // The caller never gets a backup object it could abort, so the index file
        // created above would stay behind as an orphan.
        discardPartialBackup();
        return false;
    }
    m_dataFileCreated = true;

    return true;
}

int Abr::BackupCore::encryptData(const void *input, int inlen, void *output, int outlen, uint64_t offset)
{
    int finalLen = 0;

    if (outlen < inlen || outlen - inlen < 16) {
        std::cerr << "Output buffer is too small for encryption" << std::endl;
        return 0;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        std::cerr << "Failed to create AES-GCM context" << std::endl;
        return 0;
    }

    int rv = 0;
    int len = 0;

    do {
        unsigned char nonce[kGcmNonceLength];
        makeChunkNonce(m_cryptoIV, offset, nonce);

        rv = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
        if (rv != 1) {
            std::cerr << "Failed to init AES-GCM cipher" << std::endl;
            break;
        }

        rv = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceLength, nullptr);
        if (rv != 1) {
            std::cerr << "Failed to set AES-GCM nonce length" << std::endl;
            break;
        }

        rv = EVP_EncryptInit_ex(ctx, nullptr, nullptr, m_cryptoKey, nonce);
        if (rv != 1) {
            std::cerr << "Failed to init AES-GCM key/IV" << std::endl;
            break;
        }

        rv = EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(output), &len,
                                reinterpret_cast<const unsigned char*>(input), inlen);
        if (rv != 1) {
            std::cerr << "Failed to encrypt data with AES-GCM" << std::endl;
            break;
        }

        rv = EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(output) + len, &finalLen);
        if (rv != 1) {
            std::cerr << "Failed to finalize AES-GCM encryption" << std::endl;
            break;
        }

        finalLen += len;

        rv = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, reinterpret_cast<unsigned char*>(output) + finalLen);
        if (rv != 1) {
            std::cerr << "Failed to get AES-GCM tag" << std::endl;
            break;
        }

        finalLen += 16;
    } while (0);

    EVP_CIPHER_CTX_free(ctx);

    return (rv == 1) ? finalLen : 0;
}

bool Abr::BackupCore::randomBytes(uint8_t *buf, size_t length)
{
    return RAND_bytes(buf, static_cast<int>(length)) == 1;
}

bool Abr::BackupCore::reserveDataBuffer()
{
    if (m_dataBufSize >= m_maxWriteSize) {
        return true;
    }

    // Grows ahead of the need, so that write sizes that rise a little each time do not take a new buffer each time.
    // The old one goes first: it is empty, and the two need not fit in memory together.
    const uint64_t size = std::max(m_maxWriteSize, m_dataBufSize + m_dataBufSize / 4);
    m_dataBuf.reset();
    m_dataBufSize = 0;

    m_dataBuf.reset(new (std::nothrow) char[size]);
    if (!m_dataBuf) {
        std::cerr << "Failed to allocate data buffer of size " << size << std::endl;
        return false;
    }
    m_dataBufSize = size;

    return true;
}

bool Abr::BackupCore::flushDataBuffer()
{
    if (!writeFile(m_hDataFile, m_dataBuf.get(), m_dataBufLength)) {
        return false;
    }

    m_dataFileLength += m_dataBufLength;
    m_dataBufLength = 0;

    return true;
}

bool Abr::BackupCore::saveDataRange(void *pDataBuf, uint32_t dataLength, uint64_t origOffset)
{
    uint32_t blockSize = std::max(m_info.phySectorSize, (uint16_t)0x1000);
    blockSize = std::max(blockSize, m_info.minDataBlock);

    // Dropping all-zero blocks is only safe when a missing block means "zero",
    // which is what a full backup of a whole disk says. In an incremental a
    // missing block means "unchanged", so a block that changed from data to
    // zeroes has to be stored: skipping it would leave the parent's stale data
    // in place at restore time.
    const bool skipEmptyBlocks = !m_info.incremental;

    while (dataLength) {
        // remove empty blocks from the data
        uint32_t length = skipEmptyBlocks ? findEmptyBlockLength((uint8_t *)pDataBuf, dataLength, blockSize) : 0;
        if (length) {
            origOffset += length;
            dataLength -= length;
            if (dataLength == 0) {
                // the block is empty, we can skip it without writing to the backup file and creating index record
                return true;
            }
            pDataBuf = (uint8_t *)pDataBuf + length;
        }

        length = skipEmptyBlocks ? findNonEmptyBlockLength((uint8_t *)pDataBuf, dataLength, blockSize) : dataLength;

        if (length == 0) {
            // What is left is shorter than a block and holds no data: the empty
            // block scan reports whole blocks only, so it left this tail behind.
            // A block that is not in the backup reads back as zeroes, so the tail
            // is dropped like any other empty block.
            //
            // This is also what guarantees the loop terminates. Both scans
            // returning zero would consume nothing, and the loop would spin while
            // appending an index record on every pass.
            return true;
        }

        if (m_info.maxDataBlock && length > m_info.maxDataBlock) {
            length = m_info.maxDataBlock;
        }

        // Every record stays in memory until the backup ends, and its index has room for this many
        if (m_indexRecords.size() >= m_maxIndexRecords) {
            std::cerr << "Error: backup '" << m_name << "' needs more than " << m_maxIndexRecords
                      << " data blocks, which is the most that the index of a backup holds" << std::endl;
            return false;
        }

        // Prepare index record for this chunk (orig length is 'length')
        Abr::IndexRecord record(origOffset, length);
        record.chunk_offset = m_dataFileLength + m_dataBufLength;

        // By default assume no compression
        uint32_t storedLen = length;
        const uint8_t *writePtr = (const uint8_t*)pDataBuf;
        std::unique_ptr<uint8_t[]> compressedBuf;

        m_info.orig_data_size += storedLen;

        if (m_info.compression) {
            size_t maxCSize = ZSTD_compressBound(length);

            compressedBuf.reset(new (std::nothrow) uint8_t[maxCSize]);
            if (!compressedBuf) {
                std::cerr << "Memory alloc error for compression!" << std::endl;
                return false;
            }

            size_t cSize = ZSTD_compress(compressedBuf.get(), maxCSize, pDataBuf, length, m_info.compression);
            if (ZSTD_isError(cSize)) {
                std::cerr << "ZSTD compression error: " << ZSTD_getErrorName(cSize) << std::endl;
                return false;
            }

            if (cSize > UINT32_MAX) {
                std::cerr << "Compressed chunk too large" << std::endl;
                return false;
            }

            storedLen = (uint32_t)cSize;
            writePtr = compressedBuf.get();
        }

        std::unique_ptr<uint8_t[]> encryptedBuf;

        if (m_info.encryption) {
            uint32_t bufLen = storedLen + 16;
            
            encryptedBuf.reset(new (std::nothrow) uint8_t[bufLen]);
            if (!encryptedBuf) {
                std::cerr << "Memory alloc error for encryption!" << std::endl;
                return false;
            }

            storedLen = encryptData(writePtr, storedLen, encryptedBuf.get(), bufLen, origOffset);
            if (storedLen == 0) {
                std::cerr << "Failed to encrypt backup chunk at offset " << origOffset << std::endl;
                return false;
            }

            writePtr = encryptedBuf.get();
        }

        record.chunk_length = storedLen;

        // Counted after both transformations, so it describes the size of the
        // data file: the compressed size of the chunk plus the authentication
        // tag the encryption appends to it.
        m_info.stored_data_size += storedLen;

        // Calculate CRC32C for stored chunk (compressed/raw/encrypted)
        record.chunk_crc32c = crc32c::Crc32c(writePtr, storedLen);

        try {
            m_indexRecords.emplace_back(record);
        } catch (const std::bad_alloc &) {
            std::cerr << "Error: not enough memory for the index of backup '" << m_name << "', which has "
                      << m_indexRecords.size() << " records so far" << std::endl;
            return false;
        }
        origOffset += length; // advance by original (uncompressed) length

        // Write stored data (either compressed buffer or original data)
        uint32_t remaining = storedLen;
        const uint8_t *bufPtr = writePtr;

        if (m_minWriteSize) {
            // buffered write
            while (remaining) {
                if (m_dataBufLength == 0 && !reserveDataBuffer()) {
                    return false;
                }

                const auto lenToCopy = static_cast<uint32_t>(
                    std::min<uint64_t>(remaining, m_maxWriteSize - m_dataBufLength));

                memcpy(m_dataBuf.get() + m_dataBufLength, bufPtr, lenToCopy);
                m_dataBufLength += lenToCopy;

                remaining -= lenToCopy;
                bufPtr += lenToCopy;

                if (m_minWriteSize > m_dataBufLength) {
                    continue;
                }

                if (!flushDataBuffer()) {
                    return false;
                }
            }
        } else {
            // direct write
            if (!writeFile(m_hDataFile, (void*)bufPtr, remaining)) {
                return false;
            }
            m_dataFileLength += remaining;
            remaining = 0;
        }

        // consume original input data
        dataLength -= length;
        pDataBuf = (uint8_t *)pDataBuf + length;
    }

    return true;
}

bool Abr::BackupCore::finalizeBackup(bool abort)
{
    if (abort) {
        return discardPartialBackup();
    }

    if (!m_hIndexFile) {
        // Already finalized or already discarded, there is nothing to commit and
        // no data of this backup left in the repository.
        std::cerr << "Backup '" << m_name << "' is not open, it cannot be finalized!" << std::endl;
        return false;
    }

    if (m_minWriteSize && m_dataBufLength) {
        // write the last part of the data
        if (!flushDataBuffer()) {
            std::cerr << "Failed to write the last data chunk of backup '" << m_name << "'!\n";
            discardPartialBackup();
            return false;
        }
    }

    // The data file has to be closed before the index that points into it is
    // written: on S3 closing is the multipart completion, and a failed completion
    // leaves no data file at all, so the index would describe a backup that is
    // not there.
    bool dataFileClosed = closeFile(m_hDataFile);
    m_hDataFile = nullptr;

    if (!dataFileClosed) {
        std::cerr << "Failed to close the data file of backup '" << m_name << "'!\n";
        discardPartialBackup();
        return false;
    }

    const auto indexCount = static_cast<uint32_t>(m_indexRecords.size());
    const uint64_t indexSize = Abr::indexRecordsSize(indexCount);

    char *pBuf = new (std::nothrow) char[Abr::INDEX_FILE_HEADER_SIZE + indexSize];
    if (!pBuf) {
        std::cerr << "Memory alloc error!\n";
        discardPartialBackup();
        return false;
    }

    auto pHeader = reinterpret_cast<Abr::IndexHeader *>(pBuf);

    memset(pHeader, 0, Abr::INDEX_FILE_HEADER_SIZE);
    memcpy(pHeader->signature, Abr::INDEX_FILE_SIGNATURE, sizeof(pHeader->signature));
    pHeader->version = Abr::INDEX_FILE_VERSION;
    pHeader->compression = m_info.compression;
    pHeader->encryption = m_info.encryption;
    pHeader->incremental = m_info.incremental ? 1 : 0;
    pHeader->index_offset = sizeof(*pHeader);
    pHeader->index_count = indexCount;
    pHeader->image_size = m_info.sectors * m_info.sectorSize;
    pHeader->sector_size = m_info.sectorSize;
    pHeader->phy_sector_size = m_info.phySectorSize;
    pHeader->min_data_block = m_info.minDataBlock;
    pHeader->max_data_block = m_info.maxDataBlock;
    pHeader->orig_data_size = m_info.orig_data_size;
    pHeader->stored_data_size = m_info.stored_data_size;

    if (m_info.encryption) {
        pHeader->key_wrap = 1;
        pHeader->key_memory = Abr::KEY_DERIVATION_MEMORY;
        pHeader->key_passes = Abr::KEY_DERIVATION_PASSES;
        memcpy(pHeader->encryption_key, m_encryptedKey, sizeof(m_encryptedKey));
        memcpy(pHeader->encryption_key_tag, m_encryptedKeyTag, sizeof(m_encryptedKeyTag));
        memcpy(pHeader->encryption_iv, m_cryptoIV, sizeof(m_cryptoIV));
    }
 
    pHeader->data_file_names_offset = (uint16_t)(pHeader->data_file_names - (uint8_t*)pHeader);

    // create() refuses a name that does not fit, so this cannot trigger; the copy
    // is bounded anyway, because overrunning the name list here would write over
    // the index records that follow the header. The header was zeroed above, so
    // the copy leaves the list terminated.
    const std::string dataFile = m_name + Abr::DATA_FILE_EXT;

    if (dataFile.size() >= sizeof(pHeader->data_file_names)) {
        std::cerr << "Backup name does not fit in the index header!\n";
        delete[] pBuf;
        discardPartialBackup();
        return false;
    }

    memcpy(pHeader->data_file_names, dataFile.c_str(), dataFile.size());

    auto pRecord = reinterpret_cast<Abr::IndexRecord *>(pBuf + pHeader->index_offset);

    // copy range records to the buffer
    for (auto &record : m_indexRecords) {
        *pRecord++ = record;
    }
    
    // create crc32c for the index records
    if (indexSize > 0) {
        pHeader->index_crc32c = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(pBuf + pHeader->index_offset), indexSize);
    }

    // create crc32c for the index header
    pHeader->header_crc32c = 0;
    pHeader->header_crc32c = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(pBuf), Abr::INDEX_FILE_HEADER_SIZE);

    // Taken from the memory the index is written from, so it also tells an index that the storage did not keep right
    std::string indexDigest;
    Sha256 digest;
    digest.update(pBuf, Abr::INDEX_FILE_HEADER_SIZE + indexSize);
    if (!digest.finish(indexDigest)) {
        delete[] pBuf;
        discardPartialBackup();
        return false;
    }

    if (!writeFile(m_hIndexFile, pBuf, Abr::INDEX_FILE_HEADER_SIZE + indexSize)) {
        std::cerr << "Failed to write backup file index '" << m_name << "'!\n";
        delete[] pBuf;
        discardPartialBackup();
        return false;
    }

    delete[] pBuf;

    if (!closeFile(m_hIndexFile)) {
        std::cerr << "Failed to close backup file index '" << m_name << "'!\n";
        m_hIndexFile = nullptr;
        discardPartialBackup();
        return false;
    }

    m_hIndexFile = nullptr;

    // From here on the backup is complete: it is a repository object of its own
    // and must not be touched by any later cleanup.
    m_indexFileCreated = false;
    m_dataFileCreated = false;
    m_info.indexDigest = indexDigest;

    //std::cout << "Backup file index '" << m_name << "' created\n";

    return true;
}

// Tell whether any of `count` bytes is not zero.
// Compares 8 bytes at a time, and the rest one by one when `count` is not a multiple of 8, so it never reads past it.
// The buffer needs no alignment.
inline bool blockHasData(const uint8_t *buf, uint32_t count)
{
    uint64_t word;

    for (; count >= sizeof(word); count -= sizeof(word), buf += sizeof(word)) {
        memcpy(&word, buf, sizeof(word));
        if (word != 0) {
            return true;
        }
    }

    for (; count && *buf == 0; count--, buf++) {}

    return count != 0;
}

uint32_t Abr::BackupCore::findEmptyBlockLength(uint8_t *buf, uint32_t length, uint32_t blockSize)
{
    // Return the length of the leading run of whole empty blocks. The final
    // partial block (length not a multiple of blockSize) is never reported as a
    // skippable empty block, matching the original blockSize-floored behaviour.
    uint32_t offset = 0;
    while (offset + blockSize <= length) {
        if (blockHasData(buf + offset, blockSize)) {
            break;
        }
        offset += blockSize;
    }
    return offset;
}

uint32_t Abr::BackupCore::findNonEmptyBlockLength(uint8_t *buf, uint32_t length, uint32_t blockSize)
{
    // Return the length of the leading run of non-empty blocks. The scan is
    // clamped to `length` for both the per-block read and the running offset, so
    // it never reads past the buffer nor returns more than the caller supplied.
    uint32_t offset = 0;
    while (offset < length) {
        uint32_t blockLen = std::min(blockSize, length - offset);
        if (!blockHasData(buf + offset, blockLen)) {
            break;
        }
        offset += blockLen;
    }
    return offset;
}

///////

Abr::RestoreCore::~RestoreCore()
{
    freeRecords();

    assert(m_hDataFile == nullptr);
}

void Abr::RestoreCore::freeRecords()
{
    ::operator delete[](m_pIndexRecords);
    m_pIndexRecords = nullptr;
    m_numIndexRecords = 0;
}

bool Abr::RestoreCore::readHeader(Handle hIndexFile, const std::string &indexPath, Abr::IndexHeader &indexHeader)
{
    if (!readOrReport(hIndexFile, &indexHeader, 0, sizeof(indexHeader))) {
        std::cerr << "Failed to read index header from file " << indexPath << std::endl;
        return false;
    }

    if (memcmp(indexHeader.signature, Abr::INDEX_FILE_SIGNATURE, sizeof(indexHeader.signature)) != 0) {
        std::cerr << "Invalid index file signature in file " << indexPath << std::endl;
        return false;
    }

    if (indexHeader.version == Abr::INDEX_FILE_VERSION_2) {
        m_isVersion2 = true;
        return false;
    }

    if (indexHeader.version != Abr::INDEX_FILE_VERSION) {
        std::cerr << "Invalid index file version in file " << indexPath << std::endl;
        return false;
    }

    // Every writer stores the checksums, so a zero is checked like any other value: it is either the real CRC32C
    // of the data or a sign of damage, never a marker for "not checksummed".
    {
        uint32_t savedHeaderCrc = indexHeader.header_crc32c;
        uint32_t computedHeaderCrc = 0;

        indexHeader.header_crc32c = 0;
        computedHeaderCrc = crc32c::Crc32c(reinterpret_cast<const uint8_t *>(&indexHeader), sizeof(indexHeader));
        if (computedHeaderCrc != savedHeaderCrc) {
            std::cerr << "Header CRC32C mismatch in file " << indexPath << std::endl;
            return false;
        }
        indexHeader.header_crc32c = savedHeaderCrc;
    }

    m_info.formatVersion = 1;
    m_info.sectorSize = indexHeader.sector_size;
    m_info.phySectorSize = indexHeader.phy_sector_size;
    m_info.maxDataBlock = indexHeader.max_data_block;
    m_info.minDataBlock = indexHeader.min_data_block;
    m_info.compression = indexHeader.compression;
    m_info.encryption = indexHeader.encryption;
    m_info.incremental = indexHeader.incremental;
    m_info.orig_data_size = indexHeader.orig_data_size;
    m_info.stored_data_size = indexHeader.stored_data_size;
    
    if (m_info.sectorSize != 512 && m_info.sectorSize != 4096) {
        std::cerr << "Invalid sector size in file " << indexPath << std::endl;
        return false;
    }

    if (m_info.compression) {
        // Support only zstd for now
        if (m_info.compression > 22) {
            std::cerr << "Unsupported zstd compression level " << m_info.compression << std::endl;
            return false;
        }
    }

    if (m_info.encryption > 1) {
        std::cerr << "Unsupported encryption algorithm " << static_cast<int>(m_info.encryption) << std::endl;
        return false;
    }

    // A bit no writer of this version sets says that the backup holds something this version cannot read.
    // It is refused here, since reading on would return wrong data or blame the key.
    if (indexHeader.reserved0) {
        std::cerr << "The backup in file " << indexPath << " was written by a newer version of the software: "
                  << "its header has flags this version does not know" << std::endl;
        return false;
    }

    m_info.keyWrap = indexHeader.key_wrap ? Abr::KEY_WRAP_ARGON2ID : Abr::KEY_WRAP_SHA256;

    if (indexHeader.key_wrap) {
        if (!m_info.encryption) {
            std::cerr << "Invalid key protection in file " << indexPath << ": the backup is not encrypted"
                      << std::endl;
            return false;
        }
        if (indexHeader.key_memory == 0 || indexHeader.key_memory > Abr::KEY_DERIVATION_MAX_MEMORY
            || indexHeader.key_passes == 0 || indexHeader.key_passes > Abr::KEY_DERIVATION_MAX_PASSES) {
            std::cerr << "Unsupported key derivation costs in file " << indexPath << ": "
                      << indexHeader.key_memory << " MiB of memory and "
                      << static_cast<int>(indexHeader.key_passes) << " passes, this version takes up to "
                      << Abr::KEY_DERIVATION_MAX_MEMORY << " MiB and "
                      << static_cast<int>(Abr::KEY_DERIVATION_MAX_PASSES) << " passes" << std::endl;
            return false;
        }
    }

    m_info.sectors = indexHeader.image_size / m_info.sectorSize;

    return true;
}

bool Abr::RestoreCore::readInfo(const std::string &path, const std::string &name)
{
    const std::string indexPath = join_backup_path(path, name) + Abr::INDEX_FILE_EXT;

    Handle hIndexFile = openFile(indexPath);
    if (!hIndexFile) {
        std::cerr << "Failed to open index file " << indexPath << std::endl;
        return false;
    }

    Abr::IndexHeader indexHeader;
    const bool read = readHeader(hIndexFile, indexPath, indexHeader);

    closeFile(hIndexFile);
    return read;
}

bool Abr::RestoreCore::readIndexDigest(const std::string &path, const std::string &name, std::string &digest)
{
    Handle hIndexFile = openFile(join_backup_path(path, name) + Abr::INDEX_FILE_EXT);
    if (!hIndexFile) {
        return false;
    }

    // The size comes from the storage, since the header may be what is damaged
    StoredFileState state;
    std::string error;
    bool read = fileState(hIndexFile, state, error) && state.exists;

    Sha256 sha256;
    std::vector<char> piece(static_cast<size_t>(std::min<uint64_t>(state.size, 4 * 1024 * 1024)));
    for (uint64_t offset = 0; read && offset < state.size;) {
        const auto length = static_cast<uint32_t>(std::min<uint64_t>(piece.size(), state.size - offset));
        read = readFile(hIndexFile, piece.data(), offset, length, error, nullptr);
        sha256.update(piece.data(), length);
        offset += length;
    }

    closeFile(hIndexFile);
    if (!read) {
        std::cerr << "Failed to read the index for its digest: " << error << std::endl;
        return false;
    }
    return sha256.finish(digest);
}

// A record of no data, which no backup has
static bool hasNoLength(const Abr::IndexRecord &record)
{
    return record.orig_length == 0 || record.chunk_length == 0;
}

bool Abr::RestoreCore::readRecords(Handle hIndexFile, const std::string &indexPath,
                                   const Abr::IndexHeader &indexHeader)
{
    Sha256 digest;
    digest.update(&indexHeader, sizeof(indexHeader));

    // A backup that stored nothing, of an image without any data or an incremental without any change, has no records.
    // It is a valid backup with an empty data file, and its header has no checksum of the records to check.
    m_numIndexRecords = indexHeader.index_count;
    if (m_numIndexRecords > Abr::INDEX_FILE_MAX_RECORDS) {
        std::cerr << "Error: the header of file " << indexPath << " claims " << m_numIndexRecords
                  << " index records, and a backup has at most " << Abr::INDEX_FILE_MAX_RECORDS << std::endl;
        return false;
    }
    if (m_numIndexRecords) {
        // A changed header can claim more records than the file holds, and memory is reserved for all of them at once.
        // So the end of the last one is read first, where the records take more than one piece.
        char last;
        const uint64_t end = indexHeader.index_offset + Abr::indexRecordsSize(m_numIndexRecords);
        if (m_numIndexRecords > m_recordsPerRead && !readOrReport(hIndexFile, &last, end - 1, sizeof(last))) {
            std::cerr << "Error: the last of " << m_numIndexRecords << " index records in file " << indexPath
                      << " cannot be read" << std::endl;
            return false;
        }

        // The memory stays untouched, so the system provides it only as the records arrive
        m_pIndexRecords = static_cast<Abr::IndexRecord *>(
            ::operator new[](static_cast<size_t>(Abr::indexRecordsSize(m_numIndexRecords)), std::nothrow));
        if (!m_pIndexRecords) {
            std::cerr << "Memory alloc error!\n";
            return false;
        }

        // One read takes less than 4 GiB, and a piece that fails on the way costs less to read again
        uint32_t crc = 0;
        for (uint32_t first = 0; first < m_numIndexRecords;) {
            const uint32_t count = std::min(m_recordsPerRead, m_numIndexRecords - first);
            const auto length = static_cast<uint32_t>(Abr::indexRecordsSize(count));
            Abr::IndexRecord *pPiece = m_pIndexRecords + first;

            if (!readOrReport(hIndexFile, pPiece, indexHeader.index_offset + Abr::indexRecordsSize(first), length)) {
                std::cerr << "Failed to read index records from file " << indexPath << std::endl;
                return false;
            }
            crc = crc32c::Extend(crc, reinterpret_cast<const uint8_t *>(pPiece), length);
            digest.update(pPiece, length);
            first += count;

            // A file can have the length without the records: a sparse one reads as zeros and takes no space.
            // So the first piece with a record that says nothing is also the last one that takes memory.
            const auto *pEmpty = std::find_if(pPiece, pPiece + count, hasNoLength);
            if (first < m_numIndexRecords && pEmpty != pPiece + count) {
                std::cerr << "Error: index record " << pEmpty - m_pIndexRecords << " in file " << indexPath
                          << " has no length" << std::endl;
                return false;
            }
        }

        if (crc != indexHeader.index_crc32c) {
            std::cerr << "Index records CRC32C mismatch in file " << indexPath << std::endl;
            return false;
        }
    }

    return digest.finish(m_info.indexDigest);
}

bool Abr::RestoreCore::checkRecords(const std::string &indexPath, const Abr::IndexHeader &indexHeader) const
{
    uint64_t stored = 0;
    uint64_t original = 0;
    uint64_t end = 0;
    bool inOrder = true;

    // Reserved bytes are not looked at: the first versions of the software left them unset.
    for (uint32_t i = 0; i < m_numIndexRecords; i++) {
        const auto &record = m_pIndexRecords[i];
        const auto refuse = [&](const std::string &reason) {
            std::cerr << "Error: index record " << i << " in file " << indexPath << " " << reason << std::endl;
            return false;
        };

        // The format reserves file_id for backups split across several data files, but only one data file is ever
        // written and only that one is opened. A record of another file would be read from the wrong place.
        if (record.file_id != 0) {
            return refuse("refers to data file " + std::to_string(record.file_id)
                          + ", only single data file backups are supported");
        }
        if (hasNoLength(record)) {
            return refuse("has no length");
        }
        if (record.orig_offset > indexHeader.image_size
            || record.orig_length > indexHeader.image_size - record.orig_offset) {
            return refuse("lies outside of the disk, which has " + std::to_string(indexHeader.image_size) + " bytes");
        }
        // Chunks are stored one after another, so a record that starts anywhere else was not written this way
        if (record.chunk_offset != stored) {
            return refuse("has its data at offset " + std::to_string(record.chunk_offset)
                          + " of the data file, where the chunk before it ends at " + std::to_string(stored));
        }

        inOrder = inOrder && record.orig_offset >= end;
        end = record.orig_offset + record.orig_length;
        stored += record.chunk_length;
        original += record.orig_length;
    }

    if (original != indexHeader.orig_data_size || stored != indexHeader.stored_data_size) {
        std::cerr << "Error: the index records in file " << indexPath << " hold " << original << " bytes stored in " << stored
                  << ", and the header says " << indexHeader.orig_data_size << " stored in "
                  << indexHeader.stored_data_size << std::endl;
        return false;
    }

    // Records in the order of the disk, as the tools write them, were compared above. The format takes any other order.
    return inOrder || checkOverlaps(indexPath);
}

bool Abr::RestoreCore::checkOverlaps(const std::string &indexPath) const
{
    std::vector<uint32_t> order;
    try {
        order.resize(m_numIndexRecords);
    } catch (const std::bad_alloc &) {
        std::cerr << "Memory alloc error!\n";
        return false;
    }

    std::iota(order.begin(), order.end(), 0u);
    std::sort(order.begin(), order.end(), [this](uint32_t a, uint32_t b) {
        return m_pIndexRecords[a].orig_offset < m_pIndexRecords[b].orig_offset;
    });

    for (size_t i = 1; i < order.size(); i++) {
        const auto &before = m_pIndexRecords[order[i - 1]];
        if (m_pIndexRecords[order[i]].orig_offset < before.orig_offset + before.orig_length) {
            std::cerr << "Error: index records " << order[i - 1] << " and " << order[i] << " in file " << indexPath
                      << " hold the same part of the disk" << std::endl;
            return false;
        }
    }
    return true;
}

bool Abr::RestoreCore::open(const std::string &path, const std::string &name, const std::string decryptionKey)
{
    std::string indexPath = join_backup_path(path, name) + Abr::INDEX_FILE_EXT;

    Handle hIndexFile = openFile(indexPath);
    if (!hIndexFile) {
        std::cerr << "Failed to open index file " << indexPath << std::endl;
        return false;
    }

    Abr::IndexHeader indexHeader;

    if (!readHeader(hIndexFile, indexPath, indexHeader)) {
        closeFile(hIndexFile);
        return false;
    }

    m_keyCheck = KeyCheck::NOT_CHECKED;

    if (m_info.encryption) {
        memcpy(m_cryptoIV, indexHeader.encryption_iv, sizeof(m_cryptoIV));
        memset(m_cryptoKey, 0, sizeof(m_cryptoKey));

        if (!decryptionKey.empty() && indexHeader.key_wrap) {
            uint8_t derivedKey[32] = {};
            bool matches = false;
            const bool unwrapped = deriveWrappingKey(decryptionKey, m_cryptoIV, indexHeader.key_memory,
                                                     indexHeader.key_passes, derivedKey)
                && unwrapDataKey(indexHeader.encryption_key, indexHeader.encryption_key_tag, derivedKey,
                                 m_cryptoIV, m_cryptoKey, matches);
            OPENSSL_cleanse(derivedKey, sizeof(derivedKey));

            if (!unwrapped) {
                std::cerr << "Failed to unwrap encryption key" << std::endl;
                closeFile(hIndexFile);
                return false;
            }

            // A backup opened with a wrong key stays open, as a backup with the older key protection does:
            // its header and its checksums are still worth reading. Its data key stays unset, so no chunk decrypts.
            if (!matches) {
                memset(m_cryptoKey, 0, sizeof(m_cryptoKey));
            }
            m_keyCheck = matches ? KeyCheck::MATCHES : KeyCheck::DOES_NOT_MATCH;
        } else if (!decryptionKey.empty()) {
            if (!unwrapHashedKey(indexHeader.encryption_key, sizeof(indexHeader.encryption_key),
                                 decryptionKey, m_cryptoKey, m_cryptoIV)) {
                std::cerr << "Failed to unwrap encryption key" << std::endl;
                closeFile(hIndexFile);
                return false;
            }
        }
    }

    m_path = path;
    m_name = name;
   
    const bool recordsRead = readRecords(hIndexFile, indexPath, indexHeader);
    closeFile(hIndexFile);

    if (!recordsRead || !checkRecords(indexPath, indexHeader)) {
        freeRecords();
        return false;
    }

    std::string dataPath = join_backup_path(path, name) + Abr::DATA_FILE_EXT;

    m_hDataFile = openFile(dataPath);
    if (!m_hDataFile) {
        std::cerr << "Failed to open data file " << dataPath << std::endl;
        return false;
    }

    return true;
}

bool Abr::RestoreCore::getDataRanges(std::vector<Range> &ranges)
{
    if (ranges.size()) {
        std::cerr << "Vector is not empty!\n";
        return false;
    }

    Abr::IndexRecord *pRecord = m_pIndexRecords;

    for (uint32_t i = 0; i < m_numIndexRecords; i++) {
        ranges.emplace_back(Range(pRecord[i].orig_offset, pRecord[i].orig_length));
    }

    return true;
}

int Abr::RestoreCore::decryptData(const void *input, int inlen, void *output, int outlen, uint64_t offset)
{
    int finalLen = 0;

    if ( inlen <= 16 || outlen < (inlen - 16)) {
        std::cerr << "Input buffer length is invalid!" << std::endl;
        return 0;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        std::cerr << "Failed to create AES-GCM context" << std::endl;
        return 0;
    }

    int rv = 0;
    int len = 0;

    inlen -= 16; // last 16 bytes are the tag
    unsigned char *tag = reinterpret_cast<unsigned char *>(const_cast<void *>(input)) + inlen;

    do {
        unsigned char nonce[kGcmNonceLength];
        makeChunkNonce(m_cryptoIV, offset, nonce);

        rv = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
        if (rv != 1) {
            std::cerr << "Failed to init AES-GCM cipher" << std::endl;
            break;
        }

        rv = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, kGcmNonceLength, nullptr);
        if (rv != 1) {
            std::cerr << "Failed to set AES-GCM nonce length" << std::endl;
            break;
        }

        rv = EVP_DecryptInit_ex(ctx, nullptr, nullptr, m_cryptoKey, nonce);
        if (rv != 1) {
            std::cerr << "Failed to init AES-GCM key/IV" << std::endl;
            break;
        }

        rv = EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(output), &len,
                                reinterpret_cast<const unsigned char*>(input), inlen);
        if (rv != 1) {
            std::cerr << "Failed to decrypt data with AES-GCM" << std::endl;
            break;
        }

        rv = EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
        if (rv != 1) {
            std::cerr << "Failed to set AES-GCM tag" << std::endl;
            break;
        }

        rv = EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(output) + len, &finalLen);
        if (rv != 1) {
            std::cerr << "Failed to finalize AES-GCM decryption (" << ERR_peek_last_error() << ")" << std::endl;
            break;
        }

        finalLen += len;
    } while (0);

    EVP_CIPHER_CTX_free(ctx);

    return (rv == 1) ? finalLen : 0;
}

bool Abr::RestoreCore::readOrReport(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength)
{
    std::string error;
    if (!readFile(hFile, pDataBuf, offset, dataLength, error, nullptr)) {
        std::cerr << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::RestoreCore::checkChunk(uint32_t rangeIndex, const void *pStored)
{
    if (!checkStored(rangeIndex, pStored)) {
        std::cerr << "CRC32C mismatch for restored chunk " << rangeIndex << "!" << std::endl;
        return false;
    }
    return true;
}

bool Abr::RestoreCore::checkKeyMatches(uint32_t rangeIndex) const
{
    if (m_info.encryption && m_keyCheck == KeyCheck::DOES_NOT_MATCH) {
        std::cerr << "Failed to decrypt backup chunk " << rangeIndex << ": the key given is not the key of the backup"
                  << std::endl;
        return false;
    }
    return true;
}

bool Abr::RestoreCore::decodeChunk(uint32_t rangeIndex, const char *pStored, void *pDataBuf, uint32_t length,
                                   uint32_t offset)
{
    const auto &record = m_pIndexRecords[rangeIndex];

    std::unique_ptr<char[]> payloadBuf;
    const char *payloadPtr = pStored;
    int bufLen = record.chunk_length;

    if (m_info.encryption) {
        payloadBuf.reset(new (std::nothrow) char[bufLen]);
        if (!payloadBuf) {
            std::cerr << "Memory alloc error!" << std::endl;
            return false;
        }

        bufLen = decryptData(pStored, record.chunk_length, payloadBuf.get(), bufLen, record.orig_offset);
        if (bufLen <= 0) {
            std::cerr << "Failed to decrypt backup chunk " << rangeIndex << "!" << std::endl;
            return false;
        }

        payloadPtr = payloadBuf.get();
    }

    if (m_info.compression == 0) {
        // An index that gives a chunk fewer bytes than its range has would have the copy read past the chunk
        if (static_cast<uint32_t>(bufLen) < record.orig_length) {
            std::cerr << "Stored size mismatch for restored chunk " << rangeIndex << "!" << std::endl;
            return false;
        }
        memcpy(pDataBuf, payloadPtr + offset, length);
        return true;
    }

    // zstd decompression, straight to the caller when it wants the whole range
    std::unique_ptr<char[]> decompBuf;
    void *pDecomp = pDataBuf;

    if (length != record.orig_length) {
        decompBuf.reset(new (std::nothrow) char[record.orig_length]);
        if (!decompBuf) {
            std::cerr << "Memory alloc error!" << std::endl;
            return false;
        }
        pDecomp = decompBuf.get();
    }

    size_t dSize = ZSTD_decompress(pDecomp, record.orig_length, payloadPtr, bufLen);
    if (ZSTD_isError(dSize)) {
        std::cerr << "ZSTD decompression error: " << ZSTD_getErrorName(dSize) << std::endl;
        return false;
    }
    if (dSize != record.orig_length) {
        std::cerr << "Decompressed size mismatch for restored chunk " << rangeIndex << "!" << std::endl;
        return false;
    }

    if (decompBuf) {
        memcpy(pDataBuf, decompBuf.get() + offset, length);
    }
    return true;
}

bool Abr::RestoreCore::loadDataRange(uint32_t rangeIndex, void *pDataBuf, uint32_t length, uint32_t offset)
{
    if (rangeIndex >= m_numIndexRecords) {
        std::cerr << "Invalid range index " << rangeIndex << "!\n";
        return false;
    }
    auto &record = m_pIndexRecords[rangeIndex];

    if (offset > record.orig_length || length > record.orig_length - offset) {
        std::cerr << "Invalid data len " << length << " and offset " << offset << " for index " << rangeIndex << "!\n";
        return false;
    }

    if (!checkKeyMatches(rangeIndex)) {
        return false;
    }

    if (m_info.compression == 0 && m_info.encryption == 0 &&
        offset == 0 && length == record.orig_length && record.chunk_length == record.orig_length) {
        // Fast path: uncompressed full-chunk read with CRC

        if (!readOrReport(m_hDataFile, pDataBuf, record.chunk_offset, length)) {
            std::cerr << "Failed to read from data file!" << std::endl;
            return false;
        }
        return checkChunk(rangeIndex, pDataBuf);
    }

    // Read stored chunk (compressed or raw) into temporary buffer
    std::unique_ptr<char[]> storedBuf(new (std::nothrow) char[record.chunk_length]);
    if (!storedBuf) {
        std::cerr << "Memory alloc error!" << std::endl;
        return false;
    }

    if (!readOrReport(m_hDataFile, storedBuf.get(), record.chunk_offset, record.chunk_length)) {
        std::cerr << "Failed to read from data file!" << std::endl;
        return false;
    }

    return checkChunk(rangeIndex, storedBuf.get())
        && decodeChunk(rangeIndex, storedBuf.get(), pDataBuf, length, offset);
}

bool Abr::RestoreCore::checkDataRange(uint32_t rangeIndex, std::vector<char> &tempBuf)
{
    if (rangeIndex >= m_numIndexRecords) {
        std::cerr << "Invalid range index " << rangeIndex << "!\n";
        return false;
    }

    auto &record = *(m_pIndexRecords + rangeIndex);

    // Read stored chunk into temporary buffer

    if (tempBuf.size() < record.chunk_length) {
        tempBuf.resize(record.chunk_length);
    }

    if (!readOrReport(m_hDataFile, tempBuf.data(), record.chunk_offset, record.chunk_length)) {
        std::cerr << "Failed to read from data file!" << std::endl;
        return false;
    }

    return checkChunk(rangeIndex, tempBuf.data());
}

bool Abr::RestoreCore::getStoredRanges(std::vector<Range> &ranges)
{
    ranges.clear();
    ranges.reserve(m_numIndexRecords);
    for (uint32_t i = 0; i < m_numIndexRecords; i++) {
        ranges.emplace_back(m_pIndexRecords[i].chunk_offset, m_pIndexRecords[i].chunk_length);
    }
    return true;
}

bool Abr::RestoreCore::readStored(uint64_t offset, uint32_t length, void *pBuf, std::string &error,
                                  const std::atomic<bool> &stop)
{
    return readFile(m_hDataFile, pBuf, offset, length, error, &stop);
}

bool Abr::RestoreCore::checkStored(uint32_t rangeIndex, const void *pStored)
{
    if (rangeIndex >= m_numIndexRecords) {
        return false;
    }
    const auto &record = m_pIndexRecords[rangeIndex];
    return crc32c::Crc32c(static_cast<const uint8_t *>(pStored), record.chunk_length) == record.chunk_crc32c;
}

bool Abr::RestoreCore::decodeStored(uint32_t rangeIndex, const void *pStored, void *pDataBuf)
{
    if (rangeIndex >= m_numIndexRecords) {
        std::cerr << "Invalid range index " << rangeIndex << "!\n";
        return false;
    }
    return checkKeyMatches(rangeIndex) && checkChunk(rangeIndex, pStored)
        && decodeChunk(rangeIndex, static_cast<const char *>(pStored), pDataBuf,
                       m_pIndexRecords[rangeIndex].orig_length, 0);
}

Abr::DataFileCheck Abr::RestoreCore::checkDataFile(std::string &reason)
{
    // The chunks fill the data file from its start to its end, so their checksums give the one of the whole file
    uint64_t size = 0;
    Abr::Crc32cJoiner joiner;
    for (uint32_t i = 0; i < m_numIndexRecords; i++) {
        size += m_pIndexRecords[i].chunk_length;
        joiner.add(m_pIndexRecords[i].chunk_crc32c, m_pIndexRecords[i].chunk_length);
    }

    StoredFileState state;
    if (!fileState(m_hDataFile, state, reason)) {
        return DataFileCheck::FAILED;
    }

    if (!state.exists) {
        reason = "the data file '" + join_backup_path(m_path, m_name) + Abr::DATA_FILE_EXT + "' is missing";
        if (size != 0) {
            return DataFileCheck::DIFFERS;
        }
        // Nothing is lost, since a restore of such a backup does not read the file
        reason += ", but the backup stored no data";
        return DataFileCheck::NOT_CHECKED;
    }

    if (state.size != size) {
        reason = "the data file has " + std::to_string(state.size) + " bytes, and its index describes "
            + std::to_string(size);
        return DataFileCheck::DIFFERS;
    }
    if (size == 0 || (state.crc32c && *state.crc32c == joiner.crc())) {
        return DataFileCheck::MATCHES;
    }
    if (state.crc32c && state.crcOfWholeFile) {
        reason = "the checksum the storage took of the data file is not the one its index gives";
        return DataFileCheck::DIFFERS;
    }

    reason = state.crc32c
        ? "the storage has another checksum than the one of the right data, but does not say that it is of the whole file"
        : "the storage has no checksum of the whole data file";
    return DataFileCheck::NOT_CHECKED;
}

bool Abr::RestoreCore::remove()
{
    close();

    // The index goes first, as in deleteBackup(): what is left when the data stays behind is not listed as a backup
    std::string fullPath = join_backup_path(m_path, m_name) + Abr::INDEX_FILE_EXT;

    if (!deleteFile(fullPath)) {
        std::cerr << "Failed to delete index file " << fullPath << std::endl;
        return false;
    }

    fullPath = join_backup_path(m_path, m_name) + Abr::DATA_FILE_EXT;

    if (!deleteFile(fullPath)) {
        std::cerr << "Failed to delete data file " << fullPath << std::endl;
        return false;
    }

    return true;
}

bool Abr::RestoreCore::close()
{
    if (m_hDataFile) {
        closeFile(m_hDataFile);
        m_hDataFile = nullptr;
    }
    return true;
}
