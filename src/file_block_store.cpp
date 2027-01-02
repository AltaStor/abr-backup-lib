// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in a file repository
//

#include "file_block_store.h"
#include "block_crypto.h"
#include "file_util.h"
#include "parallel.h"
#include "store_description.h"

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <chrono>
#include <cstdio>
#include <cstring>
#include <system_error>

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
#ifdef __linux__
#include <sys/vfs.h>
#endif
#endif

namespace fs = std::filesystem;

namespace
{
    // The ending of the name a file has until it is whole. A block is taken by a name of 64 hex digits, so a file
    // with this ending is never taken for one.
    const char *const UNFINISHED_EXT = ".tmp";

    std::string errnoText(int error)
    {
        return error ? std::generic_category().message(error) : std::string("unknown error");
    }

    // The folder a path inside of a repository stands for, or an empty path for one that may not stand there
    fs::path folderIn(const std::string &repository, const std::string &inside)
    {
        if (!Abr::isRepositoryPath(inside)) {
            return fs::path();
        }
#ifdef _WIN32
        // A colon names a drive or a stream of a file there
        if (inside.find(':') != std::string::npos) {
            return fs::path();
        }
#endif
        return fs::path(repository) / fs::path(inside);
    }

    // Writes a whole file that must not be there yet. exists tells a name that is taken from any other failure.
    // A file that could not be written whole is removed again. With flush it is on stable storage at the end.
    bool writeNewFile(const fs::path &filePath, const void *data, size_t length, bool flush, bool &exists,
                      bool &noFolder, std::string &error)
    {
        exists = false;
        noFolder = false;
        const std::string path = filePath.string();
        const char *bytes = static_cast<const char *>(data);
        bool ok = true;

#ifdef _WIN32
        const HANDLE handle = CreateFileA(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                                          nullptr);
        if (handle == INVALID_HANDLE_VALUE) {
            const DWORD code = GetLastError();
            exists = code == ERROR_FILE_EXISTS || code == ERROR_ALREADY_EXISTS;
            noFolder = code == ERROR_PATH_NOT_FOUND;
            error = std::system_category().message(static_cast<int>(code));
            return false;
        }
        for (size_t done = 0; ok && done < length;) {
            DWORD written = 0;
            const DWORD step = static_cast<DWORD>(std::min<size_t>(length - done, 1u << 30));
            if (!WriteFile(handle, bytes + done, step, &written, nullptr)) {
                error = std::system_category().message(static_cast<int>(GetLastError()));
                ok = false;
            }
            done += written;
        }
        if (ok && flush && !FlushFileBuffers(handle)) {
            error = std::system_category().message(static_cast<int>(GetLastError()));
            ok = false;
        }
        if (!CloseHandle(handle) && ok) {
            error = std::system_category().message(static_cast<int>(GetLastError()));
            ok = false;
        }
#else
        const int fd = ::open(path.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0640);
        if (fd < 0) {
            exists = errno == EEXIST;
            noFolder = errno == ENOENT;
            error = errnoText(errno);
            return false;
        }
        for (size_t done = 0; ok && done < length;) {
            const ssize_t written = ::write(fd, bytes + done, length - done);
            if (written < 0) {
                if (errno == EINTR) {
                    continue;
                }
                error = errnoText(errno);
                ok = false;
                break;
            }
            done += static_cast<size_t>(written);
        }
        // A file system that cannot flush says so with EINVAL, which leaves nothing to do
        if (ok && flush && ::fsync(fd) != 0 && errno != EINVAL) {
            error = errnoText(errno);
            ok = false;
        }
        // A share reports a failed write back when the file is closed
        if (::close(fd) != 0 && ok) {
            error = errnoText(errno);
            ok = false;
        }
#endif
        if (!ok) {
            std::error_code ec;
            fs::remove(filePath, ec);
        }
        return ok;
    }

    // Reads a whole file of up to maxLength bytes. found is false for a file that is not there, which is no failure.
    bool readWholeFile(const fs::path &filePath, size_t maxLength, std::vector<uint8_t> &content, bool &found,
                       std::string &error)
    {
        found = false;
        errno = 0;
        FILE *file = fopen(filePath.string().c_str(), "rb");
        if (!file) {
            if (errno == ENOENT || errno == ENOTDIR) {
                return true;
            }
            error = errnoText(errno);
            return false;
        }

        // One byte more than a file may have tells a longer one
        content.resize(maxLength + 1);
        size_t length = 0;
        while (length < content.size()) {
            const size_t got = fread(content.data() + length, 1, content.size() - length, file);
            if (got == 0) {
                break;
            }
            length += got;
        }
        const bool failed = ferror(file) != 0;
        const int readError = errno;
        fclose(file);

        if (failed) {
            error = errnoText(readError);
            return false;
        }
        if (length > maxLength) {
            error = "it is longer than " + std::to_string(maxLength) + " bytes";
            return false;
        }
        content.resize(length);
        found = true;
        return true;
    }

    // A part of a temporary name that no other store object of any process has: a random start and a counter
    std::string uniqueTag()
    {
        static std::atomic<uint64_t> counter{0};
        static const std::string start = [] {
            uint8_t bytes[8] = {};
            Abr::Crypto::randomBytes(bytes, sizeof(bytes));
            return Abr::Crypto::hex(bytes, sizeof(bytes));
        }();
        return start + "-" + std::to_string(counter++);
    }

#ifndef _WIN32
    // Whether one flush of the file system serves every file of a folder, as on the local file systems a repository
    // is kept on, by the numbers the kernel has for them
    bool flushesAsOne([[maybe_unused]] int folder)
    {
#ifdef __linux__
        struct statfs info = {};
        if (::fstatfs(folder, &info) == 0) {
            switch (static_cast<uint32_t>(info.f_type)) {
            case 0x0000EF53: // ext4
            case 0x58465342: // XFS
            case 0x9123683E: // Btrfs
            case 0x2FC12FC1: // ZFS
            case 0x01021994: // tmpfs, which keeps nothing through a crash in any case
                return true;
            default:
                break;
            }
        }
#endif
        return false;
    }
#endif
}

bool Abr::createFileBlockStore(const std::string &repository, const std::string &store,
                               const StoreDescription &description, std::string &error)
{
    const fs::path folder = folderIn(repository, store);
    if (folder.empty()) {
        error = "'" + store + "' is no path of a store in a repository";
        return false;
    }

    StoreInfo info;
    std::string problem;
    if (!readStoreDescription(description, info, problem)) {
        error = "the description of the store is not valid: " + problem;
        return false;
    }
    // The folder of a store has the ID of the store as its name, so an index finds the store it names
    if (folder.filename().string() != info.id) {
        error = "the folder of the store is '" + folder.filename().string() + "', and the ID of the store is "
            + info.id;
        return false;
    }

    std::error_code ec;
    if (!FileUtil::createProtectedDirectories(folder, ec)) {
        error = "failed to create the folder '" + folder.string() + "': " + ec.message();
        return false;
    }

    const fs::path place = folder / STORE_FILE_NAME;
    const fs::path written = folder / (std::string(STORE_FILE_NAME) + "." + uniqueTag() + UNFINISHED_EXT);
    bool exists = false;
    bool noFolder = false;
    if (!writeNewFile(written, &description, sizeof(description), false, exists, noFolder, problem)) {
        error = "failed to write '" + written.string() + "': " + problem;
        return false;
    }

    // The description is what every block of the store depends on, so it is on stable storage before it has its name
    bool inPlace = false;
    const bool placed = FileUtil::flushFile(written.string(), problem)
        && FileUtil::putInPlace(written.string(), place.string(), inPlace, problem);
    if (!inPlace) {
        std::error_code existsEc;
        const bool taken = fs::exists(place, existsEc);
        fs::remove(written, ec);
        error = taken ? "a store is there already: '" + place.string() + "'"
                      : "failed to write '" + place.string() + "': " + problem;
        return false;
    }
    if (!placed) {
        error = "failed to flush '" + place.string() + "': " + problem;
        return false;
    }
    return true;
}

Abr::FileBlockStore::FileBlockStore(const FileBlockStoreParams &params)
    : m_repository(params.repository)
    , m_store(folderIn(params.repository, params.store))
    , m_neverBatch(params.flushEach)
{
    if (m_store.empty()) {
        m_problem = "'" + params.store + "' is no path of a store in a repository";
    } else if (!params.session.empty()) {
        const fs::path session = folderIn(params.repository, params.session);
        if (session.empty()) {
            m_problem = "'" + params.session + "' is no path of a session in a repository";
        } else {
            m_sessionBlocks = session / BLOCKS_FOLDER;
        }
    }
}

Abr::FileBlockStore::~FileBlockStore()
{
    std::error_code ec;
    for (const auto &each : m_pending) {
        fs::remove(each.second.written, ec);
    }
#ifndef _WIN32
    if (m_syncFd >= 0) {
        ::close(m_syncFd);
    }
#endif
}

bool Abr::FileBlockStore::prepareFlush([[maybe_unused]] std::string &error)
{
#ifndef _WIN32
    std::lock_guard<std::mutex> lock(m_foldersLock);
    if (m_syncFd >= 0) {
        return true;
    }
    const fs::path base = m_sessionBlocks.empty() ? m_store : m_sessionBlocks.parent_path();
    std::error_code ec;
    FileUtil::createProtectedDirectories(base, ec);
    const int fd = ::open(base.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) {
        error = "failed to open the folder '" + base.string() + "': " + errnoText(errno);
        return false;
    }
    if (flushesAsOne(fd)) {
        m_flushEach = m_neverBatch;
    }
    m_syncFd = fd;
#endif
    return true;
}

bool Abr::FileBlockStore::syncStorage([[maybe_unused]] std::string &error)
{
#ifdef __linux__
    if (!m_flushEach && ::syncfs(m_syncFd) != 0) {
        error = "flushing the storage of '" + m_store.string() + "' failed: " + errnoText(errno);
        return false;
    }
#endif
    return true;
}

bool Abr::FileBlockStore::settle(std::string &error)
{
    std::lock_guard<std::mutex> oneAtATime(m_settleLock);

    std::vector<std::pair<BlockName, Pending>> batch;
    {
        std::lock_guard<std::mutex> lock(m_pendingLock);
        batch.assign(m_pending.begin(), m_pending.end());
    }
    if (batch.empty()) {
        return true;
    }
    if (!syncStorage(error)) {
        return false;
    }

    for (const auto &each : batch) {
        const fs::path place = placesOf(each.first)[0];
        bool inPlace = false;
        std::string problem;
        FileUtil::putInPlace(each.second.written.string(), place.string(), inPlace, problem, false);
        if (!inPlace) {
            // Another writer stored the block in the meantime, and its block is as good as this one
            std::error_code ec;
            const bool taken = fs::exists(place, ec);
            if (!taken) {
                error = "failed to give the block '" + place.string() + "' its name: " + problem;
                return false;
            }
            fs::remove(each.second.written, ec);
        }
        std::lock_guard<std::mutex> lock(m_pendingLock);
        m_pendingBytes -= each.second.size;
        m_pending.erase(each.first);
    }
    return true;
}

bool Abr::FileBlockStore::flush(std::string &error)
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    // Once for the blocks, and once more for the names they got. Where each block was flushed, the names follow with
    // the index: it is flushed after them, and a file system keeps the order of such changes.
    return settle(error) && (m_syncFd < 0 || syncStorage(error));
}

std::vector<fs::path> Abr::FileBlockStore::placesOf(const BlockName &name) const
{
    const std::string text = blockNameText(name);
    std::vector<fs::path> places = {m_store / text.substr(0, 2) / text.substr(2, 2) / text};
    if (!m_sessionBlocks.empty()) {
        places.push_back(m_sessionBlocks / text.substr(0, 2) / text);
        places.push_back(m_sessionBlocks / text.substr(0, 2) / text.substr(2, 2) / text);
    }
    return places;
}

bool Abr::FileBlockStore::haveFolder(const fs::path &folder, std::string &error)
{
    {
        std::lock_guard<std::mutex> lock(m_foldersLock);
        if (m_folders.count(folder)) {
            return true;
        }
    }
    std::error_code ec;
    if (!FileUtil::createProtectedDirectories(folder, ec)) {
        error = "failed to create the folder '" + folder.string() + "': " + ec.message();
        return false;
    }
    std::lock_guard<std::mutex> lock(m_foldersLock);
    m_folders.insert(folder);
    return true;
}

bool Abr::FileBlockStore::readDescription(StoreDescription &description, std::string &error)
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    const fs::path place = m_store / STORE_FILE_NAME;
    std::vector<uint8_t> content;
    bool found = false;
    std::string problem;
    if (!readWholeFile(place, sizeof(description), content, found, problem)) {
        error = "failed to read '" + place.string() + "': " + problem;
        return false;
    }
    if (!found) {
        error = "there is no block store at '" + m_store.string() + "': it has no " + STORE_FILE_NAME;
        return false;
    }
    if (content.size() != sizeof(description)) {
        error = "'" + place.string() + "' has " + std::to_string(content.size())
            + " bytes, and a store description has " + std::to_string(sizeof(description));
        return false;
    }
    memcpy(&description, content.data(), sizeof(description));
    return true;
}

bool Abr::FileBlockStore::readCounter(uint64_t &counter, std::string &error)
{
    counter = 0;
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    const fs::path place = m_store / STORE_COUNTER_NAME;
    std::vector<uint8_t> content;
    bool found = false;
    std::string problem;
    // The largest counter has 20 digits
    if (!readWholeFile(place, 32, content, found, problem)) {
        error = "failed to read '" + place.string() + "': " + problem;
        return false;
    }
    if (!found) {
        return true;
    }
    if (!parseStoreCounter(content.data(), content.size(), counter)) {
        error = "'" + place.string() + "' does not hold a counter";
        return false;
    }
    return true;
}

bool Abr::FileBlockStore::ask(const BlockName &name, BlockState &state, std::string &error)
{
    state = BlockState();
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    {
        std::lock_guard<std::mutex> lock(m_pendingLock);
        const auto waiting = m_pending.find(name);
        if (waiting != m_pending.end()) {
            state.stored = true;
            state.size = waiting->second.size;
            return true;
        }
    }
    for (const fs::path &place : placesOf(name)) {
        std::error_code ec;
        const uintmax_t size = fs::file_size(place, ec);
        if (!ec) {
            state.stored = true;
            state.size = size;
            return true;
        }
        if (ec != std::errc::no_such_file_or_directory && ec != std::errc::not_a_directory) {
            error = "failed to look for '" + place.string() + "': " + ec.message();
            return false;
        }
    }
    return true;
}

bool Abr::FileBlockStore::put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                              std::string &error)
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }

    // A writer that owns the store writes into it. Another one leaves its blocks beside its index, for the owner.
    const std::vector<fs::path> places = placesOf(name);
    const bool owner = m_sessionBlocks.empty();
    const fs::path place = owner ? places[0] : places[1];

    if (owner) {
        BlockState state;
        if (!ask(name, state, error)) {
            return false;
        }
        if (state.stored) {
            written = BlockWrite::ALREADY_STORED;
            return true;
        }
    }
    if (!prepareFlush(error)) {
        return false;
    }

    const fs::path folder = place.parent_path();
    const fs::path unfinished = folder / (place.filename().string() + "." + uniqueTag() + UNFINISHED_EXT);

    std::string problem;
    bool exists = false;
    bool noFolder = false;
    const auto write = [&] {
        return haveFolder(folder, error)
            && writeNewFile(unfinished, object, length, m_flushEach, exists, noFolder, problem);
    };
    bool wrote = write();
    if (!wrote && noFolder) {
        // The folder was there once and is gone, as the folder of a session is once its blocks were moved
        {
            std::lock_guard<std::mutex> lock(m_foldersLock);
            m_folders.erase(folder);
        }
        wrote = write();
    }
    if (!wrote) {
        if (error.empty()) {
            error = "failed to write '" + unfinished.string() + "': " + problem;
        }
        return false;
    }

    if (owner && !m_flushEach) {
        // The block waits for its name until it is on stable storage, together with others
        bool enough = false;
        {
            std::lock_guard<std::mutex> lock(m_pendingLock);
            if (!m_pending.emplace(name, Pending{unfinished, length}).second) {
                std::error_code ec;
                fs::remove(unfinished, ec);
                written = BlockWrite::ALREADY_STORED;
                return true;
            }
            m_pendingBytes += length;
            enough = m_pendingBytes >= BATCH_BYTES || m_pending.size() >= BATCH_BLOCKS;
        }
        written = BlockWrite::WRITTEN;
        return !enough || settle(error);
    }

    // A block that was flushed, and one the owner of the store will look at, gets its name now, if the name is free
    bool inPlace = false;
    FileUtil::putInPlace(unfinished.string(), place.string(), inPlace, problem, false);
    if (inPlace) {
        written = BlockWrite::WRITTEN;
        return true;
    }

    std::error_code ec;
    const bool taken = fs::exists(place, ec);
    fs::remove(unfinished, ec);
    if (!taken) {
        error = "failed to give the block '" + place.string() + "' its name: " + problem;
        return false;
    }
    written = BlockWrite::ALREADY_STORED;
    return true;
}

bool Abr::FileBlockStore::get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                              std::string &error)
{
    found = false;
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    std::vector<fs::path> places = placesOf(name);
    {
        // A block that waits for its name is read where it is. It may get the name meanwhile, and is found there then.
        std::lock_guard<std::mutex> lock(m_pendingLock);
        const auto waiting = m_pending.find(name);
        if (waiting != m_pending.end()) {
            places.insert(places.begin(), waiting->second.written);
        }
    }
    for (const fs::path &place : places) {
        std::string problem;
        if (!readWholeFile(place, maxLength, object, found, problem)) {
            error = "failed to read the block '" + place.string() + "': " + problem;
            return false;
        }
        if (found) {
            return true;
        }
    }
    object.clear();
    return true;
}

namespace
{
    // The moment a file was written last, in seconds since 1970
    int64_t writeTime(const fs::directory_entry &entry, std::error_code &ec)
    {
        const fs::file_time_type time = entry.last_write_time(ec);
        return std::chrono::duration_cast<std::chrono::seconds>(
                   std::chrono::file_clock::to_sys(time).time_since_epoch())
            .count();
    }

    bool isLevelName(const std::string &name)
    {
        return name.size() == 2 && name.find_first_not_of("0123456789abcdef") == std::string::npos;
    }

    bool isUnfinished(const std::string &name)
    {
        const size_t length = strlen(UNFINISHED_EXT);
        return name.size() > length && name.compare(name.size() - length, length, UNFINISHED_EXT) == 0;
    }

    // Takes a file of a pass with its name and the two folder levels it lies in.
    // A pass ends early when it returns false.
    using FileVisitor = std::function<bool(const fs::directory_entry &, const std::string &, const std::string &)>;

    // Visits every file in the two folder levels below a folder.
    // A folder that is not there holds nothing. A file that goes away during the pass is left out.
    bool walkLevels(const fs::path &top, const FileVisitor &visit, std::string &error)
    {
        std::error_code ec;
        const auto failed = [&](const fs::path &folder) {
            if (!ec || ec == std::errc::no_such_file_or_directory) {
                return false;
            }
            error = "failed to read the folder '" + folder.string() + "': " + ec.message();
            return true;
        };

        for (fs::directory_iterator first(top, ec), end; !ec && first != end; first.increment(ec)) {
            const std::string firstName = first->path().filename().string();
            if (!isLevelName(firstName)) {
                continue;
            }
            std::error_code inner;
            for (fs::directory_iterator second(first->path(), inner); !inner && second != end;
                 second.increment(inner)) {
                const std::string secondName = second->path().filename().string();
                if (!isLevelName(secondName)) {
                    continue;
                }
                std::error_code innermost;
                for (fs::directory_iterator file(second->path(), innermost); !innermost && file != end;
                     file.increment(innermost)) {
                    if (!visit(*file, file->path().filename().string(), firstName + secondName)) {
                        return true;
                    }
                }
                ec = innermost;
                if (failed(second->path())) {
                    return false;
                }
            }
            ec = inner;
            if (failed(first->path())) {
                return false;
            }
            ec.clear();
        }
        return !failed(top);
    }

    // Visits the blocks below a folder: the files that have the name of a block and lie in the levels of that name
    bool walkBlocks(const fs::path &top, const Abr::BlockVisitor &visit, std::string &error)
    {
        std::string problem;
        const bool walked = walkLevels(top, [&](const fs::directory_entry &file, const std::string &name,
                                                 const std::string &levels) {
            Abr::BlockEntry entry;
            if (!Abr::parseBlockName(name, entry.name) || name.compare(0, 4, levels) != 0) {
                return true;
            }
            std::error_code ec;
            const uintmax_t size = file.file_size(ec);
            const int64_t time = ec ? 0 : writeTime(file, ec);
            if (ec == std::errc::no_such_file_or_directory) {
                return true;
            }
            if (ec) {
                problem = "failed to look at '" + file.path().string() + "': " + ec.message();
                return false;
            }
            entry.size = size;
            entry.time = time;
            return visit(entry);
        }, error);
        if (walked && !problem.empty()) {
            error = problem;
            return false;
        }
        return walked;
    }
}

fs::path Abr::FileBlockStore::sidePlace(const char *folder, const BlockName &name) const
{
    const std::string text = blockNameText(name);
    return m_store / folder / text.substr(0, 2) / text.substr(2, 2) / text;
}

bool Abr::FileBlockStore::ownsStore(std::string &error) const
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    return m_sessionBlocks.empty() || notForThisStore(error);
}

bool Abr::FileBlockStore::listBlocks(const BlockVisitor &visit, std::string &error)
{
    return ownsStore(error) && walkBlocks(m_store, visit, error);
}

bool Abr::FileBlockStore::listHidden(const BlockVisitor &visit, std::string &error)
{
    return ownsStore(error) && walkBlocks(m_store / STORE_TRASH_FOLDER, visit, error);
}

bool Abr::FileBlockStore::listDamaged(const std::function<bool(const BlockName &)> &visit, std::string &error)
{
    const BlockVisitor byName = [&](const BlockEntry &entry) { return visit(entry.name); };
    return ownsStore(error) && walkBlocks(m_store / STORE_DAMAGED_FOLDER, byName, error);
}

bool Abr::FileBlockStore::hide(const BlockName &name, std::string &error)
{
    if (!ownsStore(error)) {
        return false;
    }
    const fs::path place = placesOf(name)[0];
    const fs::path hidden = sidePlace(STORE_TRASH_FOLDER, name);
    if (!haveFolder(hidden.parent_path(), error)) {
        return false;
    }
    std::error_code ec;
    fs::rename(place, hidden, ec);
    if (ec == std::errc::no_such_file_or_directory) {
        return true;
    }
    if (ec) {
        error = "failed to hide the block '" + place.string() + "': " + ec.message();
        return false;
    }
    // The file tells when it was hidden, and no longer when it was stored
    fs::last_write_time(hidden, fs::file_time_type::clock::now(), ec);
    if (ec) {
        error = "failed to note when the block '" + hidden.string() + "' was hidden: " + ec.message();
        return false;
    }
    return true;
}

bool Abr::FileBlockStore::putBack(const BlockName &name, bool &back, std::string &error)
{
    back = false;
    if (!ownsStore(error)) {
        return false;
    }
    const fs::path place = placesOf(name)[0];
    const fs::path hidden = sidePlace(STORE_TRASH_FOLDER, name);
    std::error_code ec;
    if (!fs::exists(hidden, ec)) {
        return true;
    }
    if (!haveFolder(place.parent_path(), error)) {
        return false;
    }
    std::string problem;
    FileUtil::putInPlace(hidden.string(), place.string(), back, problem, false);
    if (back) {
        return true;
    }
    // A writer stored the block again meanwhile, and the hidden one is of no use
    if (fs::exists(place, ec)) {
        fs::remove(hidden, ec);
        return true;
    }
    error = "failed to put the block '" + place.string() + "' back: " + problem;
    return false;
}

bool Abr::FileBlockStore::purge(const BlockName &name, bool &gone, bool &held, std::string &error)
{
    gone = false;
    held = false;
    if (!ownsStore(error)) {
        return false;
    }
    const fs::path hidden = sidePlace(STORE_TRASH_FOLDER, name);
    std::error_code ec;
    gone = fs::remove(hidden, ec);
    if (ec) {
        error = "failed to delete the hidden block '" + hidden.string() + "': " + ec.message();
        return false;
    }
    return true;
}

bool Abr::FileBlockStore::noteDamaged(const BlockName &name, bool damaged, std::string &error)
{
    if (!ownsStore(error)) {
        return false;
    }
    const fs::path note = sidePlace(STORE_DAMAGED_FOLDER, name);
    std::error_code ec;
    if (!damaged) {
        fs::remove(note, ec);
        if (ec) {
            error = "failed to remove '" + note.string() + "': " + ec.message();
            return false;
        }
        return true;
    }
    if (!haveFolder(note.parent_path(), error)) {
        return false;
    }
    bool exists = false;
    bool noFolder = false;
    std::string problem;
    if (!writeNewFile(note, "", 0, false, exists, noFolder, problem) && !exists) {
        error = "failed to write '" + note.string() + "': " + problem;
        return false;
    }
    return true;
}

bool Abr::FileBlockStore::raiseCounter(uint64_t &counter, std::string &error)
{
    if (!ownsStore(error) || !readCounter(counter, error)) {
        return false;
    }
    ++counter;
    const std::string text = std::to_string(counter) + "\n";
    const fs::path place = m_store / STORE_COUNTER_NAME;
    const fs::path written = m_store / (std::string(STORE_COUNTER_NAME) + "." + uniqueTag() + UNFINISHED_EXT);

    // Writers go by the counter, so a new value is on stable storage before it takes the place of the old one
    bool exists = false;
    bool noFolder = false;
    std::string problem;
    std::error_code ec;
    if (!writeNewFile(written, text.data(), text.size(), true, exists, noFolder, problem)) {
        error = "failed to write '" + written.string() + "': " + problem;
        return false;
    }
    fs::rename(written, place, ec);
    if (ec) {
        error = "failed to write '" + place.string() + "': " + ec.message();
        fs::remove(written, ec);
        return false;
    }
    return true;
}

bool Abr::FileBlockStore::removeLeftovers(int64_t before, uint64_t &removed, std::string &error)
{
    removed = 0;
    if (!ownsStore(error)) {
        return false;
    }
    const auto removeOld = [&](const fs::directory_entry &file) {
        std::error_code ec;
        if (isUnfinished(file.path().filename().string()) && writeTime(file, ec) < before && !ec
            && fs::remove(file.path(), ec)) {
            ++removed;
        }
    };

    // Beside the blocks, where writers leave them, and at the top of the store, where the counter is written
    const auto inLevels = [&](const fs::directory_entry &file, const std::string &, const std::string &) {
        removeOld(file);
        return true;
    };
    if (!walkLevels(m_store, inLevels, error) || !walkLevels(m_store / STORE_TRASH_FOLDER, inLevels, error)) {
        return false;
    }
    std::error_code ec;
    for (fs::directory_iterator file(m_store, ec), end; !ec && file != end; file.increment(ec)) {
        std::error_code kind;
        if (file->is_regular_file(kind)) {
            removeOld(*file);
        }
    }
    if (ec) {
        error = "failed to read the folder '" + m_store.string() + "': " + ec.message();
        return false;
    }
    return true;
}

namespace
{
    // Removes the folders below a folder that hold nothing any more, and the folder itself
    void removeEmptyFolders(const fs::path &top)
    {
        std::error_code ec;
        std::vector<fs::path> folders;
        for (fs::recursive_directory_iterator entry(top, ec), end; !ec && entry != end; entry.increment(ec)) {
            if (entry->is_directory(ec)) {
                folders.push_back(entry->path());
            }
        }
        for (auto folder = folders.rbegin(); folder != folders.rend(); ++folder) {
            fs::remove(*folder, ec);
        }
        fs::remove(top, ec);
    }
}

bool Abr::FileBlockStore::acceptFrom(const std::string &session, size_t maxLength, uint32_t threads,
                                     const BlockCheck &check, AcceptedBlocks &result, std::string &error)
{
    result = AcceptedBlocks();
    if (!ownsStore(error)) {
        return false;
    }
    const fs::path sessionFolder = folderIn(m_repository, session);
    if (sessionFolder.empty()) {
        error = "'" + session + "' is no path of a session in a repository";
        return false;
    }
    const fs::path top = sessionFolder / BLOCKS_FOLDER;

    // What the writer left: blocks by their names, wherever they lie below the folder, and files it did not finish
    struct Found
    {
        fs::path file;
        BlockName name;
        uint64_t size = 0;
    };
    std::vector<Found> found;
    std::error_code ec;
    for (fs::recursive_directory_iterator entry(top, ec), end; !ec && entry != end; entry.increment(ec)) {
        std::error_code kind;
        if (!entry->is_regular_file(kind)) {
            continue;
        }
        const std::string fileName = entry->path().filename().string();
        Found block;
        block.file = entry->path();
        if (isUnfinished(fileName)) {
            if (fs::remove(entry->path(), kind)) {
                ++result.leftovers;
            }
        } else if (parseBlockName(fileName, block.name)) {
            block.size = entry->file_size(kind);
            found.push_back(block);
        } else {
            result.refused.push_back(fs::relative(entry->path(), top, kind).generic_string()
                                     + ": it has no name of a block");
        }
    }
    if (ec && ec != std::errc::no_such_file_or_directory) {
        error = "failed to read the folder '" + top.string() + "': " + ec.message();
        return false;
    }

    // Every block is read and compared with its name before any of them is relied on
    std::mutex lock;
    if (!forEach(found.size(), threads, nullptr, [&](size_t i, std::string &problem) {
            std::vector<uint8_t> object;
            bool there = false;
            std::string reason;
            if (!readWholeFile(found[i].file, maxLength, object, there, reason)) {
                // A file of a size that no block has is refused as any other that is no block
                if (reason.find("longer than") == std::string::npos) {
                    problem = "failed to read '" + found[i].file.string() + "': " + reason;
                    return false;
                }
            } else if (!there) {
                problem = "'" + found[i].file.string() + "' went away while it was checked";
                return false;
            } else if (check(found[i].name, object, reason)) {
                return true;
            }
            std::lock_guard<std::mutex> oneAtATime(lock);
            result.refused.push_back(blockNameText(found[i].name) + ": " + reason);
            return true;
        }, error)) {
        return false;
    }
    if (!result.refused.empty()) {
        std::sort(result.refused.begin(), result.refused.end());
        return true;
    }
    if (found.empty()) {
        removeEmptyFolders(top);
        return true;
    }

    // A block gets its name in the store only once it is on stable storage: with one flush for all of them where
    // that works, and with a flush of each elsewhere
    bool asOne = false;
#ifndef _WIN32
    const int folder = ::open(top.c_str(), O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (folder < 0) {
        error = "failed to open the folder '" + top.string() + "': " + errnoText(errno);
        return false;
    }
    asOne = flushesAsOne(folder);
#ifdef __linux__
    const bool flushed = !asOne || ::syncfs(folder) == 0;
    const int flushError = errno;
    ::close(folder);
    if (!flushed) {
        error = "flushing the storage of '" + top.string() + "' failed: " + errnoText(flushError);
        return false;
    }
#else
    ::close(folder);
    asOne = false;
#endif
#endif
    if (!asOne && !forEach(found.size(), threads, nullptr, [&](size_t i, std::string &problem) {
            std::string reason;
            if (!FileUtil::flushFile(found[i].file.string(), reason)) {
                problem = "flushing '" + found[i].file.string() + "' failed: " + reason;
                return false;
            }
            return true;
        }, error)) {
        return false;
    }

    if (!forEach(found.size(), threads, nullptr, [&](size_t i, std::string &problem) {
            const fs::path place = placesOf(found[i].name)[0];
            if (!haveFolder(place.parent_path(), problem)) {
                return false;
            }
            bool inPlace = false;
            std::string reason;
            FileUtil::putInPlace(found[i].file.string(), place.string(), inPlace, reason, false);
            std::error_code gone;
            if (!inPlace) {
                // The store has the block, from another session or from an earlier try at this one
                if (!fs::exists(place, gone)) {
                    problem = "failed to move the block '" + found[i].file.string() + "' into the store: " + reason;
                    return false;
                }
                fs::remove(found[i].file, gone);
            }
            std::lock_guard<std::mutex> oneAtATime(lock);
            if (inPlace) {
                ++result.movedBlocks;
                result.movedBytes += found[i].size;
            } else {
                ++result.storedBlocks;
            }
            return true;
        }, error)) {
        return false;
    }

    // The names last through a crash as well, where the file system has one flush for all
    removeEmptyFolders(top);
    return prepareFlush(error) && syncStorage(error);
}

bool Abr::FileRepositoryIo::readPiece(const std::string &name, uint64_t offset, size_t length, void *buffer,
                                      size_t &got, bool &found, std::string &error)
{
    got = 0;
    found = false;
    const fs::path place = folderIn(m_repository, name);
    if (place.empty()) {
        error = "'" + name + "' is no path of a file in a repository";
        return false;
    }

    errno = 0;
    FILE *file = fopen(place.string().c_str(), "rb");
    if (!file) {
        if (errno == ENOENT || errno == ENOTDIR) {
            return true;
        }
        error = "failed to open '" + place.string() + "': " + errnoText(errno);
        return false;
    }
    found = true;

#ifdef _WIN32
    const bool placed = _fseeki64(file, static_cast<long long>(offset), SEEK_SET) == 0;
#else
    const bool placed = fseeko(file, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
    while (placed && got < length) {
        const size_t more = fread(static_cast<char *>(buffer) + got, 1, length - got, file);
        if (more == 0) {
            break;
        }
        got += more;
    }
    const bool failed = !placed || ferror(file) != 0;
    const int readError = errno;
    fclose(file);

    if (failed) {
        error = "failed to read '" + place.string() + "': " + errnoText(readError);
        return false;
    }
    return true;
}

bool Abr::FileRepositoryIo::writeNew(const std::string &name, const void *data, size_t length, bool &exists,
                                     std::string &error)
{
    exists = false;
    const fs::path place = folderIn(m_repository, name);
    if (place.empty()) {
        error = "'" + name + "' is no path of a file in a repository";
        return false;
    }

    std::error_code ec;
    if (fs::exists(place, ec)) {
        exists = true;
        error = "'" + place.string() + "' exists";
        return false;
    }
    if (!FileUtil::createProtectedDirectories(place.parent_path(), ec)) {
        error = "failed to create the folder '" + place.parent_path().string() + "': " + ec.message();
        return false;
    }

    // Every run writes the file under the same name, so a second run finds the file of the first and stops
    const fs::path written = place.string() + UNFINISHED_EXT;
    std::string problem;
    bool noFolder = false;
    if (!writeNewFile(written, data, length, false, exists, noFolder, problem)) {
        error = exists ? "'" + written.string() + "' exists: another run is writing this file, or one that did not "
                             + "finish left it"
                       : "failed to write '" + written.string() + "': " + problem;
        return false;
    }

    bool inPlace = false;
    const bool placed = FileUtil::flushFile(written.string(), problem)
        && FileUtil::putInPlace(written.string(), place.string(), inPlace, problem);
    if (!inPlace) {
        exists = fs::exists(place, ec);
        fs::remove(written, ec);
        error = exists ? "'" + place.string() + "' exists" : "failed to write '" + place.string() + "': " + problem;
        return false;
    }
    if (!placed) {
        error = "failed to flush '" + place.string() + "': " + problem;
        return false;
    }
    return true;
}

bool Abr::FileRepositoryIo::remove(const std::string &name, std::string &error)
{
    const fs::path place = folderIn(m_repository, name);
    if (place.empty()) {
        error = "'" + name + "' is no path of a file in a repository";
        return false;
    }
    std::error_code ec;
    fs::remove(place, ec);
    if (ec) {
        error = "failed to delete '" + place.string() + "': " + ec.message();
        return false;
    }
    return true;
}

std::shared_ptr<Abr::IBlockStore> Abr::FileRepositoryIo::openBlockStore(const std::string &store,
                                                                       const std::string &session)
{
    FileBlockStoreParams params;
    params.repository = m_repository;
    params.store = store;
    params.session = session;
    return std::make_shared<FileBlockStore>(params);
}

bool Abr::FileRepositoryIo::createBlockStore(const std::string &store, const StoreDescription &description,
                                             std::string &error)
{
    return createFileBlockStore(m_repository, store, description, error);
}
