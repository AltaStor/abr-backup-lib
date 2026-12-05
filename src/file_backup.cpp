// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor file backup implementation
//

#include <cerrno>
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <system_error>
#include <filesystem>
namespace fs = std::filesystem;

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <fcntl.h>
#include <unistd.h>
#endif

#include "file_backup.h"
#include "abr_backup_format.h"
#include "backup_core.h"

namespace Abr
{
    //
    // File backup implementation
    //
    class FileBackup : public Abr::BackupCore
    {
    public:
        FileBackup(std::shared_ptr<Abr::IBackupManager> pManager)
            : Abr::BackupCore(pManager)
        {
        }

        ~FileBackup() override
        {
            // Removes the files of a backup that was never finalized, for example
            // because the caller gave up on it without calling finalizeBackup().
            discardPartialBackup();
        }

    protected:
        Handle createFile(const std::string &fullName, bool partialWrite) override;

        bool writeFile(Handle hFile, void *pDataBuf, uint32_t dataLength) override;

        bool closeFile(Handle hFile, bool bDelete = false) override;

        bool deleteFile(const std::string &fullName) override;
    };

    //
    // File restore from backup implementation
    //
    // Reads go to an offset of their own, with no file position shared between them, so that ChainDecoder's threads
    // can load chunks of one backup at the same time.
    //
    class FileRestore : public Abr::RestoreCore
    {
    public:
        FileRestore(std::shared_ptr<Abr::IBackupManager> pManager)
            : Abr::RestoreCore(pManager)
        {
        }

        ~FileRestore() override
        {
            if (m_hDataFile != nullptr) {
                close();
            }
        }
        
    protected:   
        Handle openFile(const std::string &fullName) override;

        bool readFile(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength) override;

        bool closeFile(Handle hFile) override;

        bool deleteFile(const std::string &fullName) override;
    };
}

////////////

namespace
{
    // The modes below are POSIX ones. On Windows std::filesystem can only turn them
    // into the read-only attribute -- which they leave off, since the owner may
    // write -- and who can read a repository there is down to its ACL instead.

    // rwxr-x--- : full access for the owner, traverse/read for the group, nothing for others.
    constexpr fs::perms BACKUP_FOLDER_PERMS =
        fs::perms::owner_all | fs::perms::group_read | fs::perms::group_exec;

    // rw-r----- : the data files need no exec bit, and must never be readable by others
    constexpr fs::perms BACKUP_FILE_PERMS =
        fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read;

    // What errno says about a failed stream operation. The C++ streams do not promise errno, but the C library
    // under them sets it on the call that failed.
    std::string errnoText(int error)
    {
        return error ? std::generic_category().message(error) : std::string("unknown error");
    }

    std::string permsToOctal(fs::perms perms)
    {
        std::ostringstream os;
        os << std::oct << std::setfill('0') << std::setw(3)
           << (static_cast<unsigned>(perms) & static_cast<unsigned>(fs::perms::all));
        return os.str();
    }

    //
    // Removes a file from the repository. A file that is not there counts as
    // removed: deleting a partially written backup must not fail over the half of
    // it that was never created.
    //
    bool removeRepositoryFile(const fs::path &filePath)
    {
        std::error_code ec;

        if (fs::remove(filePath, ec) || !ec) {
            return true;
        }

        std::cerr << "Failed to delete '" << filePath.string() << "': " << ec.message() << std::endl;
        return false;
    }

    //
    // Creates dirPath together with every missing parent, each of them with BACKUP_FOLDER_PERMS.
    // create_directories() cannot be used directly because it applies the process umask
    // and reports only the deepest created directory.
    //
    bool createProtectedDirectories(const fs::path &dirPath, std::error_code &ec)
    {
        ec.clear();

        std::vector<fs::path> missing;
        std::error_code existsEc;
        for (fs::path path = dirPath; !path.empty() && !fs::exists(path, existsEc); path = path.parent_path()) {
            missing.push_back(path);
            if (path.parent_path() == path) {
                break;
            }
        }

        // Create the shallowest level first, so every new directory gets the restrictive mode
        for (auto it = missing.rbegin(); it != missing.rend(); ++it) {
            if (!fs::create_directory(*it, ec) && ec) {
                return false;
            }

            fs::permissions(*it, BACKUP_FOLDER_PERMS, fs::perm_options::replace, ec);
            if (ec) {
                return false;
            }
        }

        return true;
    }
}

Abr::FileBackupManager::~FileBackupManager()
{
}

bool Abr::FileBackupManager::initialize(const Abr::BackupManagerParams& params)
{
    if(params.m_folder.empty()) {
        std::cerr << "Folder name is empty" << std::endl;
        return false;
    }

    fs::path dirPath = params.m_folder;
    std::error_code ec;

    if (!fs::exists(dirPath, ec)) {
        if (!params.m_createFolderIfMissing) {
            std::cerr << "Directory does not exist '" << params.m_folder << "'!" << std::endl;
            return false;
        }

        if (!createProtectedDirectories(dirPath, ec)) {
            std::cerr << "Failed to create directory '" << params.m_folder << "' with "
                      << permsToOctal(BACKUP_FOLDER_PERMS) << " permissions: " << ec.message() << std::endl;
            return false;
        }
    } else if (!fs::is_directory(dirPath, ec)) {
        std::cerr << "'" << params.m_folder << "' is not a directory!" << std::endl;
        return false;
    } else {
#ifdef _WIN32
        // Nothing to check: Windows has no mode bits, and std::filesystem makes
        // them up from the read-only attribute, so every writable folder reads
        // as 0777 and none could pass the check below. The folder's ACL, which
        // it inherits from where it was created, decides who can read it.
#else
        // An existing folder is only used when it is not more permissive than 0750,
        // otherwise the backup content would be readable/writable by unrelated users
        fs::perms perms = fs::status(dirPath, ec).permissions();
        if (ec) {
            std::cerr << "Failed to read permissions of '" << params.m_folder << "': " << ec.message() << std::endl;
            return false;
        }

        fs::perms extra = perms & fs::perms::all & ~BACKUP_FOLDER_PERMS;
        if (extra != fs::perms::none) {
            if (!params.m_createFolderIfMissing) {
                std::cerr << "Directory '" << params.m_folder << "' has permissions " << permsToOctal(perms)
                          << ", expected " << permsToOctal(BACKUP_FOLDER_PERMS) << " or stricter!" << std::endl;
                return false;
            }

            // The caller asked us to set the folder up, so drop the extra bits instead of
            // refusing to use it. Only the excess is removed, a stricter mode is kept as is.
            fs::permissions(dirPath, extra, fs::perm_options::remove, ec);
            if (ec) {
                std::cerr << "Failed to change permissions of '" << params.m_folder << "' from "
                          << permsToOctal(perms) << " to " << permsToOctal(perms & ~extra) << ": "
                          << ec.message() << std::endl;
                return false;
            }

            std::cerr << "Changed permissions of '" << params.m_folder << "' from " << permsToOctal(perms)
                      << " to " << permsToOctal(perms & ~extra) << "." << std::endl;
        }
#endif
    }

    m_folder = params.m_folder;
    
    return true;
}

bool Abr::FileBackupManager::listBackups(const std::string &path, std::vector<std::string> &backups)
{
    std::string fullPath = m_folder + "/" + path;
    fs::path dir_path = fullPath;

    try {
        if (fs::exists(dir_path) && fs::is_directory(dir_path)) {
            for (const auto& entry : fs::directory_iterator(dir_path)) {
                if (fs::is_regular_file(entry.status())) {
                    // .string() rather than a conversion: a path converts to its native
                    // string, which is std::wstring on Windows.
                    std::string ext = entry.path().extension().string();
                    if(ext == Abr::INDEX_FILE_EXT) {
                        std::string name = entry.path().filename().string();
                        name.erase(name.length() - ext.length());
                        if (!name.empty()) {
                            backups.push_back(name);
                        }
                    }
                }
            }
        }
    } catch (const fs::filesystem_error& e) {
        std::cerr << "Error: " << e.what() << "\n";
    }

    return true;
}

bool Abr::FileBackupManager::createBackup(const std::string &path, const std::string &name,
    const BackupInfo& info, std::shared_ptr<IBackup> &pBackup, const std::string encryptionKey)
{
    std::shared_ptr<FileBackupManager> self = shared_from_this();
    auto backup = std::make_shared<FileBackup>(self);

    if (!backup->create(path, name, info, encryptionKey)) {
        std::cerr << "Failed to create backup " << name << " in " << path << std::endl;
        return false;
    }

    pBackup = backup;

    return true;
}

bool Abr::FileBackupManager::openBackup(const std::string &path, const std::string &name,
     std::shared_ptr<IRestore> &pRestore, const std::string decryptionKey)
{
    std::shared_ptr<FileBackupManager> self = shared_from_this();
    auto backup = std::make_shared<FileRestore>(self);

    if (!backup->open(path, name, decryptionKey)) {
        std::cerr << "Failed to open backup " << name << " in " << path << std::endl;
        return false;
    }

    pRestore = backup;

    return true;
}

bool Abr::FileBackupManager::loadMetaData(const std::string &path, const std::string &name, std::ostream &metaData)
{
    std::string filePath = getFolder() + "/" + (!path.empty() ? path + "/" : "") + name + Abr::META_FILE_EXT;

    auto file = std::make_shared<std::ifstream>(filePath, std::ios::in | std::ios::binary);

    if (!file || file->fail()) {
        std::cerr << "Failed to open file '" << filePath << "'!" << std::endl;
        return false;
    }

    metaData << file->rdbuf();

    // Inserting a streambuf raises failbit when it transfers zero characters,
    // which is exactly what empty metadata does; only badbit signals a real
    // read/write error.
    if (metaData.bad() || file->bad()) {
        std::cerr << "Failed to write metadata from '" << filePath << "' to output stream!" << std::endl;
        return false;
    }

    return true;
}

bool Abr::FileBackupManager::saveMetaData(const std::string &path, const std::string &name, std::istream &metaData)
{
    std::string filePath = getFolder() + "/" + (!path.empty() ? path + "/" : "") + name + Abr::META_FILE_EXT;

    std::filesystem::path parentPath = std::filesystem::path(filePath).parent_path();
    if (!parentPath.empty() && !std::filesystem::exists(parentPath)) {
        std::error_code ec;
        if (!std::filesystem::create_directories(parentPath, ec) && ec) {
            std::cerr << "Failed to create directories for '" << parentPath.string() << "': " << ec.message() << std::endl;
            return false;
        }
    }

    auto file = std::make_shared<std::ofstream>(filePath, std::ios::out | std::ios::binary);

    if (!file || file->fail()) {
        std::cerr << "Failed to open file '" << filePath << "'!" << std::endl;
        return false;
    }

    (*file) << metaData.rdbuf();
    file->flush();

    // Inserting a streambuf raises failbit when it transfers zero characters,
    // which is exactly what empty metadata does; only badbit signals a real
    // write error. Treating the empty case as a failure used to report an error
    // after the open had already truncated any previously stored metadata.
    // Closing can fail too, when a network share could not take what the kernel
    // still held for the file.
    const bool written = !file->bad();
    file->clear();
    file->close();
    if (!written || file->fail()) {
        std::cerr << "Failed to write metadata to '" << filePath << "'!" << std::endl;
        return false;
    }

    return true;
}

bool Abr::FileBackupManager::deleteBackup(const std::string &path, const std::string &name)
{
    // The files are removed by name instead of through FileRestore::open(). What
    // a run that died before finalizeBackup() leaves behind has no readable index,
    // and opening it first made exactly those leftovers impossible to delete.
    const std::string basePath = getFolder() + "/" + join_backup_path(path, name);

    bool found = false;
    bool ok = true;

    for (const char *ext : { Abr::DATA_FILE_EXT, Abr::INDEX_FILE_EXT, Abr::META_FILE_EXT }) {
        fs::path filePath = basePath + ext;

        std::error_code ec;
        if (!fs::exists(filePath, ec)) {
            continue;
        }

        found = true;
        ok = removeRepositoryFile(filePath) && ok;
    }

    if (!found) {
        std::cerr << "Backup " << name << " not found in " << path << std::endl;
        return false;
    }

    if (!ok) {
        std::cerr << "Failed to remove backup " << name << " in " << path << std::endl;
    }

    return ok;
}

//////

class WriteFileHandle : public std::ofstream
{
public:
    WriteFileHandle(const std::string &filename)
        : std::ofstream(filename, std::ios::out | std::ios::binary )
        , m_filename(filename)
    {}

    std::string m_filename;
};

Handle Abr::FileBackup::createFile(const std::string &fullName, bool partialWrite)
{
    std::string path = m_pManager->getFolder() + "/" + fullName;

    if (!partialWrite && std::filesystem::exists(path)) {
        std::cerr << "Error: File '" << path << "' already exists!\n";
        return nullptr;
    }

    std::error_code ec;

    std::filesystem::path parentPath = std::filesystem::path(path).parent_path();
    if (!parentPath.empty() && !std::filesystem::exists(parentPath)) {
        if (!createProtectedDirectories(parentPath, ec)) {
            std::cerr << "Failed to create directories for '" << parentPath.string() << "': " << ec.message() << std::endl;
            return nullptr;
        }
    }

    errno = 0;
    WriteFileHandle *pFile = new WriteFileHandle(path);

    if (!pFile || pFile->fail()) {
        std::cerr << "Error: failed to create file '" << path << "': " << errnoText(errno) << std::endl;
        if (pFile) {
            delete pFile;
        }
        return nullptr;
    }

    // ofstream creates the file with 0666 & ~umask, tighten it to the backup mode
    std::filesystem::permissions(path, BACKUP_FILE_PERMS, std::filesystem::perm_options::replace, ec);
    if (ec) {
        std::cerr << "Failed to set " << permsToOctal(BACKUP_FILE_PERMS) << " permissions on '"
                  << path << "': " << ec.message() << std::endl;
        pFile->close();
        delete pFile;
        std::error_code removeEc;
        std::filesystem::remove(path, removeEc);
        return nullptr;
    }

    return pFile;
}

bool Abr::FileBackup::writeFile(Handle hFile, void *pDataBuf, uint32_t dataLength)
{
    WriteFileHandle *pFile = static_cast<WriteFileHandle*>(hFile);

    if (pFile->fail()) {
        return false;
    }

    // A failed write leaves the stream without a position, so its state tells, and errno why. The stream may also
    // fail here on data an earlier call left in its buffer.
    errno = 0;
    pFile->write(static_cast<const char *>(pDataBuf), dataLength);

    if (!*pFile) {
        std::cerr << "Error: writing " << dataLength << " bytes to '" << pFile->m_filename << "' failed: "
                  << errnoText(errno) << std::endl;
        return false;
    }

    return true;
}

bool Abr::FileBackup::closeFile(Handle hFile, bool bDelete)
{
    WriteFileHandle *pFile = static_cast<WriteFileHandle*>(hFile);

    if (!pFile) {
        return true;
    }

    // Closing writes back what the kernel still holds for the file. On a network share that write can fail after
    // every write() succeeded, and only the close reports it, so a failed close loses data.
    pFile->close();
    const bool closed = !pFile->fail();
    const int closeError = errno;

    std::filesystem::path filePath = pFile->m_filename;

    delete pFile;

    // Report a failed delete: the caller is discarding a partial backup and has to
    // know that something of it is still in the repository.
    if (bDelete) {
        return removeRepositoryFile(filePath);
    }
    if (!closed) {
        std::cerr << "Error: writing '" << filePath.string() << "' failed when it was closed: "
                  << errnoText(closeError) << std::endl;
    }
    return closed;
}

bool Abr::FileBackup::deleteFile(const std::string &fullName)
{
    return removeRepositoryFile(m_pManager->getFolder() + "/" + fullName);
}

namespace
{
    // An open file of a backup that is being read.
    struct RestoreFile {
        std::string path;
#ifdef _WIN32
        HANDLE handle = INVALID_HANDLE_VALUE;
#else
        int fd = -1;
#endif
    };

#ifdef _WIN32
    std::string lastErrorText(DWORD error)
    {
        return error ? std::system_category().message(static_cast<int>(error)) : std::string("unknown error");
    }
#endif
}

Handle Abr::FileRestore::openFile(const std::string &fullName)
{
    auto *pFile = new RestoreFile;
    pFile->path = m_pManager->getFolder() + "/" + fullName;

#ifdef _WIN32
    // The narrow path is UTF-8 under the tools' manifest, as it is for the streams the backup side writes with.
    // The share modes are the ones the C library gives a stream.
    pFile->handle = CreateFileA(pFile->path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr,
                                OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (pFile->handle == INVALID_HANDLE_VALUE) {
        std::cerr << "Failed to open file '" << pFile->path << "': " << lastErrorText(GetLastError()) << "\n";
        delete pFile;
        return nullptr;
    }
#else
    pFile->fd = ::open(pFile->path.c_str(), O_RDONLY | O_CLOEXEC);
    if (pFile->fd < 0) {
        std::cerr << "Failed to open file '" << pFile->path << "': " << errnoText(errno) << "\n";
        delete pFile;
        return nullptr;
    }
#endif

    return pFile;
}

bool Abr::FileRestore::readFile(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength)
{
    auto *pFile = static_cast<RestoreFile*>(hFile);
    auto *pOut = static_cast<char*>(pDataBuf);
    uint32_t done = 0;

    while (done < dataLength) {
        const uint64_t at = offset + done;
        uint32_t count = 0;

#ifdef _WIN32
        OVERLAPPED overlapped = {};
        overlapped.Offset = static_cast<DWORD>(at);
        overlapped.OffsetHigh = static_cast<DWORD>(at >> 32);

        DWORD read = 0;
        if (!ReadFile(pFile->handle, pOut + done, dataLength - done, &read, &overlapped)) {
            const DWORD error = GetLastError();
            if (error != ERROR_HANDLE_EOF) {
                std::cerr << "Error: reading " << dataLength << " bytes at " << offset << " of '" << pFile->path
                          << "' failed, after " << done << " bytes: " << lastErrorText(error) << std::endl;
                return false;
            }
        }
        count = read;
#else
        const ssize_t read = ::pread(pFile->fd, pOut + done, dataLength - done, static_cast<off_t>(at));
        if (read < 0) {
            if (errno == EINTR) {
                continue;
            }
            std::cerr << "Error: reading " << dataLength << " bytes at " << offset << " of '" << pFile->path
                      << "' failed, after " << done << " bytes: " << errnoText(errno) << std::endl;
            return false;
        }
        count = static_cast<uint32_t>(read);
#endif

        if (count == 0) {
            std::cerr << "Error: reading " << dataLength << " bytes at " << offset << " of '" << pFile->path
                      << "' failed, after " << done << " bytes: the file ends there" << std::endl;
            return false;
        }
        done += count;
    }

    return true;
}

bool Abr::FileRestore::closeFile(Handle hFile)
{
    auto *pFile = static_cast<RestoreFile*>(hFile);

#ifdef _WIN32
    CloseHandle(pFile->handle);
#else
    ::close(pFile->fd);
#endif
    delete pFile;

    return true;
}

bool Abr::FileRestore::deleteFile(const std::string &fullName)
{
    std::string path = m_pManager->getFolder() + "/" + fullName;

    std::filesystem::path filePath = path;
    bool ret = false;
    
    try {
        if (std::filesystem::remove(filePath)) {
           ret = true;
        }
    } catch (const std::filesystem::filesystem_error& e) {
        std::cerr << "Error: " << e.what() << "\n";
    }

    return ret;
}

