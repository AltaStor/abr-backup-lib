// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What the file backend does to the folders and files of a repository, for the other code that stores files there.
// The functions are defined in file_backup.cpp.
//
#pragma once

#include <filesystem>
#include <string>
#include <system_error>

namespace Abr::FileUtil
{
    // Creates a folder together with every missing parent, each of them with the mode of a repository folder,
    // which lets the owner in, the group read and nobody else anything
    bool createProtectedDirectories(const std::filesystem::path &dirPath, std::error_code &ec);

    // Gives a finished file its own name, and with flush makes the name last through a crash.
    // A name that is taken is left alone: inPlace tells whether the file got its name, also when the flush after
    // it failed.
    bool putInPlace(const std::string &writtenPath, const std::string &filePath, bool &inPlace, std::string &error,
                    bool flush = true);

    // Flushes what a file holds to stable storage
    bool flushFile(const std::string &path, std::string &error);

    // Removes a file. A file that is not there counts as removed. A failure is reported on std::cerr.
    bool removeRepositoryFile(const std::filesystem::path &filePath);
}
