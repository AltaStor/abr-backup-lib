// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor S3 backup and restore file definitions
//

#pragma once

#include "abr_backup.h"
#include "abr_backup_format.h"

#include <optional>

typedef void* Handle;

// Joins a repository sub-path and a backup name into "path/name", or into just
// "name" when the sub-path is empty.
std::string join_backup_path(const std::string &path, const std::string &name);

namespace Abr
{
    //
    // A backup is only complete once finalizeBackup() has written the index; until
    // then everything saveDataRange() has written is partial data that must never
    // outlive the run that wrote it. Every path that gives up on a backup - a
    // failed create(), a failed or aborted finalizeBackup(), or simply dropping
    // the object - goes through discardPartialBackup(), which removes what has
    // been written so far.
    //
    class BackupCore : public Abr::IBackup
    {
    public:
        BackupCore(std::shared_ptr<IBackupManager> pManager)
            : m_pManager(pManager)
        {}

        virtual ~BackupCore();

        virtual bool create(const std::string &path, const std::string &name,
             const Abr::BackupInfo& info, const std::string encryptionKey = "");

        const BackupInfo& getInfo() override {
            return m_info;
        }

        bool saveDataRange(void *pDataBuf, uint32_t dataLength, uint64_t origOffset) override;

        bool finalizeBackup(bool abort = false) override;

    protected:
        // Removes everything this backup has put into the repository and leaves
        // the object in the state it had before create(), so that a discarded
        // backup can neither be finalized nor discarded twice. Does nothing once
        // finalizeBackup() has committed the backup.
        //
        // Derived classes must call this from their destructor: the base
        // destructor cannot, because the virtual file operations it needs are
        // already gone by then.
        bool discardPartialBackup();

        virtual Handle createFile(const std::string &fullName, bool partialWrite) = 0;

        virtual bool writeFile(Handle hFile, void *pDataBuf, uint64_t dataLength) = 0;

        virtual bool closeFile(Handle hFile, bool bDelete = false) = 0;

        // Removes an already closed file. A file that is not there counts as
        // removed, so discarding a backup that never got as far as creating both
        // files is not an error.
        virtual bool deleteFile(const std::string &fullName) = 0;

        // Fills the buffer from the random source of OpenSSL. False when it has none to give, which leaves the buffer
        // unset, so nothing may be encrypted with it.
        virtual bool randomBytes(uint8_t *buf, size_t length);

        uint32_t findEmptyBlockLength(uint8_t *buf, uint32_t length, uint32_t blockSize);
        uint32_t findNonEmptyBlockLength(uint8_t *buf, uint32_t length, uint32_t blockSize);

        int encryptData(const void *input, int inlen, void *output, int outlen, uint64_t offset);

    private:
        // Makes the data buffer hold m_maxWriteSize. Called only while the buffer is empty.
        bool reserveDataBuffer();

        // Writes what the data buffer holds to the data file
        bool flushDataBuffer();

    protected:
        std::shared_ptr<IBackupManager> m_pManager;
        BackupInfo m_info;

        // The data file is written in pieces of m_minWriteSize to m_maxWriteSize, or chunk by chunk when they are 0.
        // writeFile() may change them for the piece that follows.
        uint64_t m_minWriteSize = 0;
        uint64_t m_maxWriteSize = 0;

        std::string m_path;
        std::string m_name;

        std::vector<Abr::IndexRecord> m_indexRecords;
        uint32_t m_maxIndexRecords = Abr::INDEX_FILE_MAX_RECORDS; // a backup that needs more of them fails

        std::unique_ptr<char[]> m_dataBuf; // buffer for data chunks, at least m_maxWriteSize in size
        uint64_t m_dataBufSize = 0;
        uint64_t m_dataBufLength = 0;

        Handle m_hIndexFile = nullptr; // handle of the index file
    
        Handle m_hDataFile = nullptr; // handle of the data file
        uint64_t m_dataFileLength = 0; // current length of the data file

        // Set once create() has put the file into the repository, cleared when the
        // backup is committed or discarded. Tells discardPartialBackup() which
        // files it has to remove after their handles have been closed.
        bool m_indexFileCreated = false;
        bool m_dataFileCreated = false;

        uint8_t m_encryptedKey[32]; // data encryption key wrapped with user provided encryption key
        uint8_t m_encryptedKeyTag[16]; // authentication tag of the wrapped key

        uint8_t m_cryptoKey[32]; // data encryption key for AES-256-GCM
        uint8_t m_cryptoIV[16];
    };

    //
    // What a storage tells about a file without a read of its data
    //
    struct StoredFileState
    {
        // False when the storage says that it has no such file, and the rest is not set then
        bool exists = true;

        uint64_t size = 0;

        // The CRC32C the storage keeps with the file, if any
        std::optional<uint32_t> crc32c;

        // The storage says that the checksum is the one of the whole file. Without that it may be one of its parts'
        // checksums, so a value that differs proves nothing.
        bool crcOfWholeFile = false;
    };

    class RestoreCore : public Abr::IRestore
    {
    public:
        RestoreCore(std::shared_ptr<IBackupManager> pManager)
            : m_pManager(pManager)
        {}

        virtual ~RestoreCore();

        virtual bool open(const std::string &path, const std::string &name, const std::string decryptionKey = "");

        // Reads and checks the index header alone, which is all getInfo() needs. The index records stay unread, so
        // the object serves no other call.
        bool readInfo(const std::string &path, const std::string &name);

        // Whether open() or readInfo() failed because the index is one of format version 2, which is read elsewhere.
        // Nothing was reported then.
        bool isVersion2() const { return m_isVersion2; }

        // Takes the digest of an index file without a look at what it holds
        bool readIndexDigest(const std::string &path, const std::string &name, std::string &digest);

        const BackupInfo& getInfo() override {
            return m_info;
        }

        // Records the immutability the storage found on the backup's own files.
        // The index header keeps no retention of its own -- it is the storage
        // that holds a backup immutable -- so the manager that opened the backup
        // fills this in from what the storage reports.
        void setImmutability(ImmutabilityMode mode, int days, int64_t until = 0) {
            m_info.m_immutabilityMode = mode;
            m_info.m_immutabilityDays = days;
            m_info.m_immutabilityUntil = until;
        }

        bool getDataRanges(std::vector<Range> &ranges) override;

        bool loadDataRange(uint32_t rangeIndex, void *pDataBuf, uint32_t length, uint32_t offset) override;

        bool checkDataRange(uint32_t rangeIndex, std::vector<char> &tempBuf) override;

        bool getStoredRanges(std::vector<Range> &ranges) override;

        bool readStored(uint64_t offset, uint32_t length, void *pBuf, std::string &error,
                        const std::atomic<bool> &stop) override;

        bool decodeStored(uint32_t rangeIndex, const void *pStored, void *pDataBuf) override;

        bool checkStored(uint32_t rangeIndex, const void *pStored) override;

        DataFileCheck checkDataFile(std::string &reason) override;

        KeyCheck keyCheck() override {
            return m_keyCheck;
        }

        bool close() override;
        
        bool remove() override;

    protected:
        virtual Handle openFile(const std::string &fullName) = 0;

        // Reads the whole length or fails. What went wrong is told in error, for the caller to report.
        // With pStop, storage that may take long gives the read up once another thread sets it.
        virtual bool readFile(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength,
                              std::string &error, const std::atomic<bool> *pStop) = 0;

        // Asks the storage about an open file. A file that is gone is an answer and not a failure.
        // What went wrong is told in error.
        virtual bool fileState(Handle hFile, StoredFileState &state, std::string &error) = 0;

        virtual bool closeFile(Handle hFile) = 0;

        virtual bool deleteFile(const std::string &fullName) = 0;

        int decryptData(const void *input, int inlen, void *output, int outlen, uint64_t offset);

    private:
        // Reads the header of an open index file, checks it and takes what getInfo() reports from it
        bool readHeader(Handle hIndexFile, const std::string &indexPath, Abr::IndexHeader &indexHeader);

        // Reads the records of an open index file, checks them and takes the digest of the whole index
        bool readRecords(Handle hIndexFile, const std::string &indexPath, const Abr::IndexHeader &indexHeader);

        void freeRecords();

        // Refuses records that do not describe one data file of the image, as a changed index may hold with checksums
        // that match
        bool checkRecords(const std::string &indexPath, const Abr::IndexHeader &indexHeader) const;

        // Refuses records that give a part of the image twice
        bool checkOverlaps(const std::string &indexPath) const;

        // readFile() with its failure reported
        bool readOrReport(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength);

        // Decrypts and decompresses a chunk whose checksum was checked, and copies length bytes at offset out of it
        bool decodeChunk(uint32_t rangeIndex, const char *pStored, void *pDataBuf, uint32_t length, uint32_t offset);

        // Reports a chunk that does not match its checksum
        bool checkChunk(uint32_t rangeIndex, const void *pStored);

        // Refuses a key that the header already refused, so that it is not tried on every chunk
        bool checkKeyMatches(uint32_t rangeIndex) const;

    protected:
        std::shared_ptr<IBackupManager> m_pManager;
        BackupInfo m_info = {};

        std::string m_path;
        std::string m_name;

        Abr::IndexRecord *m_pIndexRecords = nullptr;
        uint32_t m_numIndexRecords = 0;
        uint32_t m_recordsPerRead = 0x200000; // the records are read in pieces of up to 64 MiB

        Handle m_hDataFile = nullptr; // handle of the data file

        uint8_t m_cryptoKey[32];
        uint8_t m_cryptoIV[16];

        KeyCheck m_keyCheck = KeyCheck::NOT_CHECKED;

        bool m_isVersion2 = false;
    };    
}
