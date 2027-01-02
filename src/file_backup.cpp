// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor file backup implementation
//

#include <algorithm>
#include <cerrno>
#include <iostream>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <vector>
#include <map>
#include <random>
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
#include <sys/stat.h>
#include <unistd.h>
#endif

#include "file_backup.h"
#include "abr_backup_format.h"
#include "backup_core.h"
#include "block_backup.h"
#include "block_chain.h"
#include "block_collector.h"
#include "block_restore.h"
#include "file_block_store.h"
#include "file_util.h"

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

        bool writeFile(Handle hFile, void *pDataBuf, uint64_t dataLength) override;

        bool closeFile(Handle hFile, bool bDelete = false) override;

        bool deleteFile(const std::string &fullName) override;

    private:
        // The files this backup writes under a temporary name, each with whether it has got its own name yet.
        // Until it has, a file of that name is not this backup's to delete.
        std::map<std::string, bool> m_inPlace;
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

        bool readFile(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength,
                      std::string &error, const std::atomic<bool> *pStop) override;

        bool fileState(Handle hFile, StoredFileState &state, std::string &error) override;

        bool closeFile(Handle hFile) override;

        bool deleteFile(const std::string &fullName) override;
    };
}

////////////

// What the file backend does to folders and files of a repository. The block store on files does the same,
// see file_util.h for what it takes from here.
namespace Abr::FileUtil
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

    // A name for the temporary file a metadata blob is written to before it takes the place of the old one.
    // It does not end in a backup extension, so a listing never shows it.
    std::string temporaryMetaDataPath(const std::string &filePath)
    {
        std::random_device device;
        std::ostringstream os;
        os << filePath << ".tmp-" << std::hex << device() << device();
        return os.str();
    }

#ifndef _WIN32
    // Flushes a folder, so a file renamed into it stays there after a crash. A file system that cannot flush
    // folders says so with EINVAL, which leaves nothing to do.
    bool flushFolder(const fs::path &folder, std::string &error)
    {
        const int fd = ::open(folder.c_str(), O_RDONLY | O_CLOEXEC | O_DIRECTORY);
        if (fd < 0) {
            error = errnoText(errno);
            return false;
        }
        const bool flushed = ::fsync(fd) == 0 || errno == EINVAL;
        const int flushError = errno;
        ::close(fd);
        if (!flushed) {
            error = errnoText(flushError);
        }
        return flushed;
    }

    // Writes all of metaData to a new file and flushes it to stable storage
    bool writeFlushedFile(const std::string &path, std::istream &metaData, std::string &error)
    {
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd < 0) {
            error = "cannot create it: " + errnoText(errno);
            return false;
        }

        std::vector<char> buffer(1 << 16);
        bool ok = true;
        while (ok) {
            metaData.read(buffer.data(), static_cast<std::streamsize>(buffer.size()));
            const std::streamsize count = metaData.gcount();
            for (std::streamsize done = 0; done < count;) {
                const ssize_t written = ::write(fd, buffer.data() + done, static_cast<size_t>(count - done));
                if (written < 0) {
                    if (errno == EINTR) {
                        continue;
                    }
                    error = "writing failed: " + errnoText(errno);
                    ok = false;
                    break;
                }
                done += written;
            }
            if (!metaData) {
                break;
            }
        }
        if (ok && metaData.bad()) {
            error = "the metadata could not be read";
            ok = false;
        }
        if (ok && ::fsync(fd) != 0) {
            error = "flushing failed: " + errnoText(errno);
            ok = false;
        }
        // A share reports a failed write back when the file is closed
        if (::close(fd) != 0 && ok) {
            error = "closing failed: " + errnoText(errno);
            ok = false;
        }
        return ok;
    }
#endif

    // The ending of the name an index is written under until it is complete.
    // It is no backup extension, so a listing never shows such a file.
    // Every run of one backup uses the same name, so a second run finds the file of the first and stops.
    const char *const UNFINISHED_EXT = ".tmp";

#ifdef _WIN32
    std::string lastErrorText(DWORD error)
    {
        return error ? std::system_category().message(static_cast<int>(error)) : std::string("unknown error");
    }
#endif

    // Creates an empty file that must not be there yet, and tells a file that is there from any other failure
    bool createNewFile(const std::string &path, bool &exists, std::string &error)
    {
        exists = false;
#ifdef _WIN32
        const HANDLE handle = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                                          nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD code = GetLastError();
            exists = code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS;
            error = lastErrorText(code);
            return false;
        }
        CloseHandle(handle);
#else
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd < 0) {
            exists = errno == EEXIST;
            error = errnoText(errno);
            return false;
        }
        ::close(fd);
#endif
        return true;
    }

    // Flushes what a file holds to stable storage.
    // The file is opened again for it, since the stream that wrote it has no handle to flush.
    bool flushFile(const std::string &path, std::string &error)
    {
#ifdef _WIN32
        const HANDLE handle = CreateFileA(path.c_str(), GENERIC_WRITE,
                                          FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                                          OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            error = lastErrorText(GetLastError());
            return false;
        }
        const bool flushed = FlushFileBuffers(handle) != 0;
        const DWORD code = GetLastError();
        CloseHandle(handle);
        if (!flushed) {
            error = lastErrorText(code);
        }
        return flushed;
#else
        const int fd = ::open(path.c_str(), O_WRONLY | O_CLOEXEC);
        if (fd < 0) {
            error = errnoText(errno);
            return false;
        }
        // A file system that cannot flush says so with EINVAL, which leaves nothing to do
        const bool flushed = ::fsync(fd) == 0 || errno == EINVAL;
        const int flushError = errno;
        const bool closed = ::close(fd) == 0;
        const int closeError = errno;
        if (!flushed) {
            error = errnoText(flushError);
        } else if (!closed) {
            error = errnoText(closeError);
        }
        return flushed && closed;
#endif
    }

    // Gives a finished file its own name, and with flush makes the name last through a crash.
    // A name that is taken is left alone: inPlace tells whether the file got its name, also when the flush after
    // it failed.
    bool putInPlace(const std::string &writtenPath, const std::string &filePath, bool &inPlace, std::string &error,
                    bool flush)
    {
        inPlace = false;
#ifdef _WIN32
        if (!MoveFileExA(writtenPath.c_str(), filePath.c_str(), flush ? MOVEFILE_WRITE_THROUGH : 0)) {
            error = lastErrorText(GetLastError());
            return false;
        }
        inPlace = true;
#else
        int renamed = -1;
        errno = ENOSYS;
#ifdef RENAME_NOREPLACE
        renamed = ::renameat2(AT_FDCWD, writtenPath.c_str(), AT_FDCWD, filePath.c_str(), RENAME_NOREPLACE);
#endif
        // A file system that cannot rename without replacing says so, and the name is looked up first there
        if (renamed != 0 && (errno == EINVAL || errno == ENOSYS || errno == ENOTSUP)) {
            std::error_code ec;
            if (fs::exists(filePath, ec)) {
                errno = EEXIST;
            } else {
                renamed = ::rename(writtenPath.c_str(), filePath.c_str());
            }
        }
        if (renamed != 0) {
            error = errnoText(errno);
            return false;
        }
        inPlace = true;

        if (flush && !flushFolder(fs::path(filePath).parent_path(), error)) {
            error = "its folder could not be flushed: " + error;
            return false;
        }
#endif
        return true;
    }
}

using namespace Abr::FileUtil;

Abr::FileBackupManager::FileBackupManager() = default;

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
        // otherwise the backup content would be readable/writable by unrelated users.
        // A caller may let the group write, for a folder shared with the hosts that write into it.
        fs::perms perms = fs::status(dirPath, ec).permissions();
        if (ec) {
            std::cerr << "Failed to read permissions of '" << params.m_folder << "': " << ec.message() << std::endl;
            return false;
        }

        const fs::perms allowed =
            params.m_groupMayWrite ? BACKUP_FOLDER_PERMS | fs::perms::group_write : BACKUP_FOLDER_PERMS;
        fs::perms extra = perms & fs::perms::all & ~allowed;
        if (extra != fs::perms::none) {
            if (!params.m_createFolderIfMissing) {
                std::cerr << "Directory '" << params.m_folder << "' has permissions " << permsToOctal(perms)
                          << ", expected " << permsToOctal(allowed) << " or stricter!" << std::endl;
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
    m_io = std::make_unique<FileRepositoryIo>(m_folder);
    m_stores = std::make_unique<OpenStores>();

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
    if (info.formatVersion == INDEX_FILE_VERSION_2) {
        auto blocks = std::make_shared<BlockBackup>(self, *m_io, *m_stores);
        if (!blocks->create(path, name, info, encryptionKey)) {
            return false;
        }
        pBackup = blocks;
        return true;
    }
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
        if (backup->isVersion2()) {
            auto blocks = std::make_shared<BlockRestore>(self, *m_io, *m_stores);
            if (blocks->open(path, name, decryptionKey)) {
                pRestore = blocks;
                return true;
            }
        }
        std::cerr << "Failed to open backup " << name << " in " << path << std::endl;
        return false;
    }

    pRestore = backup;

    return true;
}

bool Abr::FileBackupManager::readBackupInfo(const std::string &path, const std::string &name, BackupInfo &info)
{
    FileRestore backup(shared_from_this());

    if (!backup.readInfo(path, name)) {
        BlockRestore blocks(shared_from_this(), *m_io, *m_stores);
        if (!backup.isVersion2() || !blocks.readInfo(path, name)) {
            return false;
        }
        info = blocks.getInfo();
        return true;
    }

    info = backup.getInfo();
    return true;
}

bool Abr::FileBackupManager::readIndexDigest(const std::string &path, const std::string &name, std::string &digest)
{
    return FileRestore(shared_from_this()).readIndexDigest(path, name, digest);
}

bool Abr::FileBackupManager::loadMetaData(const std::string &path, const std::string &name, std::ostream &metaData)
{
    std::string filePath = getFolder() + "/" + (!path.empty() ? path + "/" : "") + name + Abr::META_FILE_EXT;

    errno = 0;
    auto file = std::make_shared<std::ifstream>(filePath, std::ios::in | std::ios::binary);

    if (!file || file->fail()) {
        // The reason goes first among the errors, so a caller that reports only one names it
        std::cerr << "Error: failed to open file '" << filePath << "': " << errnoText(errno) << std::endl;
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
        if (!createProtectedDirectories(parentPath, ec)) {
            std::cerr << "Failed to create directories for '" << parentPath.string() << "' with "
                      << permsToOctal(BACKUP_FOLDER_PERMS) << " permissions: " << ec.message() << std::endl;
            return false;
        }
    }

    // The blob goes to a temporary file first and takes the place of the old one only once all of it is on
    // stable storage, so a crash or a failed write leaves the previous blob, or none, never a partial one.
    const std::string temporaryPath = temporaryMetaDataPath(filePath);

#ifdef _WIN32
    {
        std::ofstream file(temporaryPath, std::ios::out | std::ios::binary | std::ios::trunc);
        if (!file) {
            std::cerr << "Failed to open file '" << temporaryPath << "'!" << std::endl;
            return false;
        }

        // Inserting a streambuf raises failbit when it transfers zero characters, which is exactly what empty
        // metadata does; only badbit signals a real write error.
        file << metaData.rdbuf();
        const bool written = !file.bad();
        file.clear();
        file.close();
        if (!written || file.fail()) {
            std::cerr << "Failed to write metadata to '" << temporaryPath << "'!" << std::endl;
            removeRepositoryFile(temporaryPath);
            return false;
        }
    }

    if (!MoveFileExA(temporaryPath.c_str(), filePath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
        std::cerr << "Failed to put the metadata in place as '" << filePath << "': "
                  << std::system_category().message(static_cast<int>(GetLastError())) << std::endl;
        removeRepositoryFile(temporaryPath);
        return false;
    }
#else
    std::string error;
    if (!writeFlushedFile(temporaryPath, metaData, error)) {
        std::cerr << "Failed to write metadata to '" << temporaryPath << "': " << error << std::endl;
        removeRepositoryFile(temporaryPath);
        return false;
    }

    if (::rename(temporaryPath.c_str(), filePath.c_str()) != 0) {
        std::cerr << "Failed to put the metadata in place as '" << filePath << "': " << errnoText(errno) << std::endl;
        removeRepositoryFile(temporaryPath);
        return false;
    }

    if (!flushFolder(std::filesystem::path(filePath).parent_path(), error)) {
        std::cerr << "Failed to flush the folder of '" << filePath << "': " << error << std::endl;
        return false;
    }
#endif

    return true;
}

bool Abr::FileBackupManager::listNames(const std::string &path, bool recursive, std::vector<StoredName> &names)
{
    const fs::path base = fs::path(getFolder()) / path;
    std::error_code ec;

    if (!fs::exists(base, ec)) {
        if (ec) {
            std::cerr << "Error: cannot read '" << base.string() << "': " << ec.message() << std::endl;
            return false;
        }
        return true;
    }

    std::map<std::string, StoredName> found;

    // Notes one file under its name, when its extension is that of an index or of a metadata blob
    auto note = [&](const fs::directory_entry &entry) {
        std::error_code typeEc;
        if (!entry.is_regular_file(typeEc)) {
            return;
        }
        const std::string ext = entry.path().extension().string();
        const bool index = ext == Abr::INDEX_FILE_EXT;
        const bool meta = ext == Abr::META_FILE_EXT;
        if (!index && !meta) {
            return;
        }
        fs::path relative = entry.path().lexically_relative(base);
        relative.replace_extension();
        const std::string name = relative.generic_string();
        if (name.empty() || name == ".") {
            return;
        }
        StoredName &stored = found[name];
        stored.name = name;
        stored.backup = stored.backup || index;
        stored.metadata = stored.metadata || meta;
    };

    // A folder that cannot be read fails the listing: leaving it out would report its backups as missing.
    // The iterator does not say which folder it could not open, which is the last entry it gave.
    fs::path failed = base;
    if (recursive) {
        fs::recursive_directory_iterator it(base, fs::directory_options::none, ec);
        for (; !ec && it != fs::recursive_directory_iterator(); it.increment(ec)) {
            // A block store may hold millions of files, and none of them is a name to list
            if (it->path().filename() == Abr::BLOCKS_FOLDER) {
                it.disable_recursion_pending();
                continue;
            }
            note(*it);
            failed = it->path();
        }
    } else {
        fs::directory_iterator it(base, ec);
        for (; !ec && it != fs::directory_iterator(); it.increment(ec)) {
            note(*it);
        }
    }
    if (ec) {
        std::cerr << "Error: cannot list '" << failed.string() << "': " << ec.message() << std::endl;
        return false;
    }

    for (auto &item : found) {
        names.push_back(item.second);
    }
    return true;
}

Abr::MetaDataPresence Abr::FileBackupManager::metaDataPresence(const std::string &path, const std::string &name)
{
    const fs::path filePath = getFolder() + "/" + (!path.empty() ? path + "/" : "") + name + Abr::META_FILE_EXT;
    std::error_code ec;
    const fs::file_status status = fs::status(filePath, ec);

    if (fs::is_regular_file(status)) {
        return MetaDataPresence::PRESENT;
    }
    // Only a lookup that ran through all folders on the way tells that the blob is not there
    if (status.type() == fs::file_type::not_found &&
        (!ec || ec == std::errc::no_such_file_or_directory || ec == std::errc::not_a_directory)) {
        return MetaDataPresence::ABSENT;
    }
    return MetaDataPresence::UNKNOWN;
}

bool Abr::FileBackupManager::deleteBackup(const std::string &path, const std::string &name)
{
    // The files are removed by name instead of through FileRestore::open(). What
    // a run that died before finalizeBackup() leaves behind has no readable index,
    // and opening it first made exactly those leftovers impossible to delete.
    const std::string basePath = getFolder() + "/" + join_backup_path(path, name);

    bool found = false;
    bool ok = true;

    // The index goes first, and the rest only after it: without its index a backup is no longer listed, so a removal
    // that stops halfway never leaves one that opens and fails at its first read.
    // The index a run left unfinished goes too, or its name could not be written again.
    const std::string indexPath = basePath + Abr::INDEX_FILE_EXT;

    for (const std::string &file : { indexPath, indexPath + UNFINISHED_EXT, basePath + Abr::DATA_FILE_EXT,
                                     basePath + Abr::META_FILE_EXT }) {
        fs::path filePath = file;

        std::error_code ec;
        if (!fs::exists(filePath, ec)) {
            continue;
        }

        found = true;
        ok = removeRepositoryFile(filePath) && ok;

        if (!ok && file == indexPath) {
            break;
        }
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

namespace
{
    // A file of a backup that is being written.
    //
    // Linux keeps what is written to a file in memory, and may send most of it to the storage only when the file is
    // closed. On a slow share that takes minutes in which nothing seems to happen, and it cannot be interrupted.
    // The file is therefore sent while it grows: no more than two steps of it are ever left to send.
    class WriteFileHandle
    {
    public:
        WriteFileHandle(const std::string &filename, const std::string &finalName)
            : m_filename(filename)
            , m_finalName(finalName)
        {}

        ~WriteFileHandle()
        {
            std::string error;
            close(error);
        }

        WriteFileHandle(const WriteFileHandle &) = delete;
        WriteFileHandle &operator=(const WriteFileHandle &) = delete;

        bool open(std::string &error);

        // After a failed write the file is of no use, and every further call fails
        bool write(const char *pData, uint64_t length, std::string &error);

        bool close(std::string &error);

        // Where the bytes go
        const std::string m_filename;
        // The name the file takes when it is closed, for one that is written under a temporary name; empty otherwise
        const std::string m_finalName;

    private:
        bool m_failed = false;
#ifdef _WIN32
        std::ofstream m_stream;
#else
        bool sendWritten(std::string &error);

        static constexpr uint64_t SEND_STEP = 32ull << 20;

        int m_fd = -1;
        bool m_sendAhead = true;
        uint64_t m_written = 0;
        uint64_t m_sending = 0; // Up to here the kernel was told to send the file
        uint64_t m_sent = 0;    // Up to here it was waited for
#endif
    };

#ifdef _WIN32
    bool WriteFileHandle::open(std::string &error)
    {
        errno = 0;
        m_stream.open(m_filename, std::ios::out | std::ios::binary);
        error = errnoText(errno);
        return m_stream.is_open();
    }

    bool WriteFileHandle::write(const char *pData, uint64_t length, std::string &error)
    {
        if (m_failed) {
            return false;
        }
        // The stream may also fail here on data an earlier call left in its buffer
        errno = 0;
        m_failed = !m_stream.write(pData, static_cast<std::streamsize>(length));
        error = errnoText(errno);
        return !m_failed;
    }

    bool WriteFileHandle::close(std::string &error)
    {
        if (m_stream.is_open()) {
            errno = 0;
            m_stream.close();
            m_failed = m_failed || m_stream.fail();
            error = errnoText(errno);
        }
        return !m_failed;
    }
#else
    bool WriteFileHandle::open(std::string &error)
    {
        m_fd = ::open(m_filename.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0640);
        error = errnoText(errno);
        return m_fd >= 0;
    }

    bool WriteFileHandle::write(const char *pData, uint64_t length, std::string &error)
    {
        while (!m_failed && length > 0) {
            const ssize_t written = ::write(m_fd, pData, static_cast<size_t>(std::min<uint64_t>(length, SEND_STEP)));
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                error = errnoText(errno);
                m_failed = true;
                break;
            }
            pData += written;
            length -= static_cast<uint64_t>(written);
            m_written += static_cast<uint64_t>(written);
            m_failed = !sendWritten(error);
        }
        return !m_failed;
    }

    // Has the kernel send what is new, once that is a step, and waits for the step before it.
    // A share that refused data says so here, and only once, so the error must not be passed over.
    bool WriteFileHandle::sendWritten(std::string &error)
    {
#ifdef __linux__
        if (!m_sendAhead || m_written - m_sending < SEND_STEP) {
            return true;
        }
        const bool waited = m_sending == m_sent ||
            ::sync_file_range(m_fd, static_cast<off64_t>(m_sent), static_cast<off64_t>(m_sending - m_sent),
                              SYNC_FILE_RANGE_WAIT_BEFORE | SYNC_FILE_RANGE_WRITE | SYNC_FILE_RANGE_WAIT_AFTER) == 0;
        if (waited && ::sync_file_range(m_fd, static_cast<off64_t>(m_sending),
                                        static_cast<off64_t>(m_written - m_sending), SYNC_FILE_RANGE_WRITE) == 0) {
            m_sent = m_sending;
            m_sending = m_written;
            return true;
        }
        switch (errno) {
        case EINTR:
            return true;
        case EINVAL:
        case ENOSYS:
        case EPERM:
        case ESPIPE:
            // Not offered here, for example in a container: closing the file sends it all
            m_sendAhead = false;
            return true;
        default:
            error = errnoText(errno);
            return false;
        }
#else
        (void)error;
        return true;
#endif
    }

    // Closing writes back what the kernel still holds for the file. On a network share that write can fail after
    // every write() succeeded, and only the close reports it, so a failed close loses data.
    bool WriteFileHandle::close(std::string &error)
    {
        if (m_fd >= 0) {
            const int fd = m_fd;
            m_fd = -1;
            if (::close(fd) != 0) {
                error = errnoText(errno);
                m_failed = true;
            }
        }
        return !m_failed;
    }
#endif
}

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

    // A file that has to be whole when it appears is written under a temporary name and takes its own when it is
    // closed. Until then no listing shows it, and a run that dies leaves nothing that passes for a backup.
    const std::string writtenPath = partialWrite ? path : path + UNFINISHED_EXT;

    if (!partialWrite) {
        bool exists = false;
        std::string error;
        if (!createNewFile(writtenPath, exists, error)) {
            if (exists) {
                std::cerr << "Error: '" << writtenPath << "' exists: another run is writing this backup, or one that "
                          << "did not finish left it. Remove the backup before it is written again.\n";
            } else {
                std::cerr << "Error: failed to create file '" << writtenPath << "': " << error << std::endl;
            }
            return nullptr;
        }
    }

    if (!partialWrite) {
        m_inPlace[path] = false;
    }

    std::string openError;
    auto pFile = std::make_unique<WriteFileHandle>(writtenPath, partialWrite ? std::string() : path);

    if (!pFile->open(openError)) {
        std::cerr << "Error: failed to create file '" << writtenPath << "': " << openError << std::endl;
        if (!partialWrite) {
            removeRepositoryFile(writtenPath);
        }
        return nullptr;
    }

    // The file is created with a mode the umask may have changed, set it to the backup mode
    std::filesystem::permissions(writtenPath, BACKUP_FILE_PERMS, std::filesystem::perm_options::replace, ec);
    if (ec) {
        std::cerr << "Failed to set " << permsToOctal(BACKUP_FILE_PERMS) << " permissions on '"
                  << writtenPath << "': " << ec.message() << std::endl;
        pFile.reset();
        std::error_code removeEc;
        std::filesystem::remove(writtenPath, removeEc);
        return nullptr;
    }

    return pFile.release();
}

bool Abr::FileBackup::writeFile(Handle hFile, void *pDataBuf, uint64_t dataLength)
{
    WriteFileHandle *pFile = static_cast<WriteFileHandle*>(hFile);

    std::string error;
    if (!pFile->write(static_cast<const char *>(pDataBuf), dataLength, error)) {
        // Only the first write that fails knows why
        if (!error.empty()) {
            std::cerr << "Error: writing " << dataLength << " bytes to '" << pFile->m_filename << "' failed: " << error
                      << std::endl;
        }
        return false;
    }

    return true;
}

bool Abr::FileBackup::closeFile(Handle hFile, bool bDelete)
{
    const std::unique_ptr<WriteFileHandle> pFile(static_cast<WriteFileHandle *>(hFile));

    if (!pFile) {
        return true;
    }

    std::string error;
    const bool closed = pFile->close(error);
    const std::string &filePath = pFile->m_filename;
    const std::string &finalPath = pFile->m_finalName;

    // Report a failed delete: the caller is discarding a partial backup and has to
    // know that something of it is still in the repository.
    if (bDelete) {
        return removeRepositoryFile(filePath);
    }

    // The caller takes a closed file for written, so it is flushed to stable storage here.
    // A file under a temporary name gets its own name only after that, so the name never stands for a part of it.
    bool ok = closed;

    if (!closed) {
        std::cerr << "Error: writing '" << filePath << "' failed when it was closed"
                  << (error.empty() ? "" : ": " + error) << std::endl;
    } else if (!flushFile(filePath, error)) {
        std::cerr << "Error: flushing '" << filePath << "' to stable storage failed: " << error << std::endl;
        ok = false;
    } else if (!finalPath.empty()) {
        bool inPlace = false;
        ok = putInPlace(filePath, finalPath, inPlace, error);
        m_inPlace[finalPath] = inPlace;
        if (!ok) {
            std::cerr << "Error: giving '" << filePath << "' its name '" << finalPath << "' failed: " << error
                      << std::endl;
        }
    }

    // The temporary file of a failed close is of no use, and would stop the next run of this backup
    if (!ok && !finalPath.empty()) {
        removeRepositoryFile(filePath);
    }
    return ok;
}

bool Abr::FileBackup::deleteFile(const std::string &fullName)
{
    const std::string path = m_pManager->getFolder() + "/" + fullName;

    // A file under this name that the backup did not put there is the file of someone else
    const auto written = m_inPlace.find(path);
    if (written != m_inPlace.end() && !written->second) {
        return true;
    }
    return removeRepositoryFile(path);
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

bool Abr::FileRestore::readFile(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength,
                                std::string &error, const std::atomic<bool> *)
{
    auto *pFile = static_cast<RestoreFile*>(hFile);
    auto *pOut = static_cast<char*>(pDataBuf);
    uint32_t done = 0;

    const auto fail = [&](const std::string &reason) {
        error = "Error: reading " + std::to_string(dataLength) + " bytes at " + std::to_string(offset) + " of '"
            + pFile->path + "' failed, after " + std::to_string(done) + " bytes: " + reason;
        return false;
    };

    while (done < dataLength) {
        const uint64_t at = offset + done;
        uint32_t count = 0;

#ifdef _WIN32
        OVERLAPPED overlapped = {};
        overlapped.Offset = static_cast<DWORD>(at);
        overlapped.OffsetHigh = static_cast<DWORD>(at >> 32);

        DWORD read = 0;
        if (!ReadFile(pFile->handle, pOut + done, dataLength - done, &read, &overlapped)) {
            const DWORD code = GetLastError();
            if (code != ERROR_HANDLE_EOF) {
                return fail(lastErrorText(code));
            }
        }
        count = read;
#else
        const ssize_t read = ::pread(pFile->fd, pOut + done, dataLength - done, static_cast<off_t>(at));
        if (read < 0) {
            if (errno == EINTR) {
                continue;
            }
            return fail(errnoText(errno));
        }
        count = static_cast<uint32_t>(read);
#endif

        if (count == 0) {
            return fail("the file ends there");
        }
        done += count;
    }

    return true;
}

// A folder keeps no checksum of its files, so the size is all there is to tell
bool Abr::FileRestore::fileState(Handle hFile, StoredFileState &state, std::string &error)
{
    auto *pFile = static_cast<RestoreFile*>(hFile);

#ifdef _WIN32
    LARGE_INTEGER size;
    if (!GetFileSizeEx(pFile->handle, &size)) {
        error = "the size of '" + pFile->path + "' cannot be read: " + lastErrorText(GetLastError());
        return false;
    }
    state.size = static_cast<uint64_t>(size.QuadPart);
#else
    struct stat info;
    if (::fstat(pFile->fd, &info) != 0) {
        error = "the size of '" + pFile->path + "' cannot be read: " + errnoText(errno);
        return false;
    }
    state.size = static_cast<uint64_t>(info.st_size);
#endif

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

bool Abr::FileBackupManager::createBlockStore(const BlockStoreParams &params, const std::string &key,
                                              std::string &store)
{
    std::string error;
    if (!makeBlockStore(*m_io, params, key, store, error)) {
        std::cerr << "Error: the block store cannot be made: " << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::FileBackupManager::acceptBlocks(const std::string &store, const std::string &session,
                                          const std::string &key, uint32_t threads, AcceptedBlocks &result)
{
    std::string error;
    if (!acceptSessionBlocks(*m_io, *m_stores, store, session, key, threads, result, error)) {
        std::cerr << "Error: the blocks of '" << session << "' cannot be taken into the block store '" << store
                  << "': " << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::FileBackupManager::runStoreTask(const StoreTaskParams &params, const std::string &key, StoreReport &report)
{
    std::string error;
    if (!Abr::runStoreTask(shared_from_this(), *m_io, *m_stores, params, key, report, error)) {
        std::cerr << "Error: the block store '" << params.store << "': " << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::FileBackupManager::mergeBackups(const std::string &path, const std::string &newest, const std::string &name,
                                          const std::string &key, BackupInfo &info)
{
    std::string error;
    if (!writeMergedFull(shared_from_this(), *m_io, *m_stores, join_backup_path(path, newest),
                         join_backup_path(path, name), key, info, error)) {
        std::cerr << "Error: '" << newest << "' cannot be merged into a full backup: " << error << std::endl;
        return false;
    }
    return true;
}
