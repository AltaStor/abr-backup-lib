// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in an S3 bucket
//

#include "s3_block_store.h"
#include "block_crypto.h"
#include "s3_util.h"

#include <algorithm>
#include <cstring>
#include <map>

#include <aws/core/http/URI.h>
#include <aws/core/utils/HashingUtils.h>
#include <aws/core/utils/stream/PreallocatedStreamBuf.h>
#include <aws/s3/model/CopyObjectRequest.h>
#include <aws/s3/model/DeleteObjectRequest.h>
#include <aws/s3/model/GetBucketVersioningRequest.h>
#include <aws/s3/model/GetObjectRequest.h>
#include <aws/s3/model/HeadObjectRequest.h>
#include <aws/s3/model/ListObjectVersionsRequest.h>
#include <aws/s3/model/ListObjectsV2Request.h>
#include <aws/s3/model/PutObjectRequest.h>
#include <aws/s3/model/PutObjectRetentionRequest.h>

namespace
{
    // The metadata a block is stored with, which repeats two fields of its header, so that one HEAD request tells
    // them together with the checksum
    const char *const kLevelName = "abr-level";
    const char *const kEncodingName = "abr-encoding";

    // The SDK tells which errors are temporary
    template<typename OutcomeT>
    Abr::AttemptResult attemptResult(const OutcomeT &outcome)
    {
        if (outcome.IsSuccess()) {
            return Abr::AttemptResult::Done;
        }
        return outcome.GetError().ShouldRetry() ? Abr::AttemptResult::Busy : Abr::AttemptResult::Failed;
    }

    template<typename ErrorT>
    bool isStatus(const ErrorT &failure, Aws::Http::HttpResponseCode status)
    {
        return failure.GetResponseCode() == status;
    }

    // A whole decimal number, with nothing before or after it
    bool parseNumber(const Aws::String &text, long long lowest, long long highest, long long &number)
    {
        if (text.empty() || text.size() > 12) {
            return false;
        }
        size_t at = text[0] == '-' ? 1 : 0;
        if (at == text.size()) {
            return false;
        }
        long long value = 0;
        for (; at < text.size(); ++at) {
            if (text[at] < '0' || text[at] > '9') {
                return false;
            }
            value = value * 10 + (text[at] - '0');
        }
        number = text[0] == '-' ? -value : value;
        return number >= lowest && number <= highest;
    }

    Aws::String base64Sha256(const void *data, size_t length)
    {
        uint8_t digest[Abr::Crypto::DIGEST_SIZE] = {};
        Abr::Crypto::sha256({{data, length}}, digest);
        return Aws::Utils::HashingUtils::Base64Encode(Aws::Utils::ByteBuffer(digest, sizeof(digest)));
    }
}

Abr::S3BlockStore::S3BlockStore(const S3BlockStoreParams &params)
    : m_params(params)
{
    if (!params.client || !params.retry || params.bucket.empty()) {
        m_problem = "the block store has no bucket to work with";
    } else if (!isRepositoryPath(params.store)) {
        m_problem = "'" + params.store + "' is no path of a store in a bucket";
    }
}

std::string Abr::S3BlockStore::keyOf(const BlockName &name) const
{
    return m_params.store + "/" + blockPath(name);
}

Abr::S3BlockStore::Sent Abr::S3BlockStore::send(const std::string &key, const void *object, size_t length,
                                                bool onlyIfAbsent, bool withEncoding, std::string &error)
{
    Aws::S3::Model::PutObjectRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(key);
    request.SetContentLength(static_cast<long long>(length));
    if (onlyIfAbsent) {
        request.SetIfNoneMatch("*");
    }
    // The storage checks what arrives against the checksum and keeps it, for the writers that ask about the block
    request.SetChecksumAlgorithm(Aws::S3::Model::ChecksumAlgorithm::SHA256);
    request.SetChecksumSHA256(base64Sha256(object, length));
    if (withEncoding) {
        BlockHeader header;
        memcpy(&header, object, sizeof(header));
        request.AddMetadata(kLevelName, std::to_string(header.level).c_str());
        request.AddMetadata(kEncodingName, std::to_string(header.encoding).c_str());
    }
    S3BackupManager::applyRetention(m_params.retention, request);

    Aws::S3::Model::PutObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    bool taken = false;
    const AttemptResult result = m_params.retry->run([&] {
        // Each attempt reads the object from its start
        Aws::Utils::Stream::PreallocatedStreamBuf body(
            const_cast<unsigned char *>(static_cast<const unsigned char *>(object)), length);
        auto attempt = request;
        attempt.SetBody(Aws::MakeShared<Aws::IOStream>("BlockObject", &body));
        outcome = m_params.client->PutObject(attempt);
        if (!outcome.IsSuccess()) {
            // The name is stored: an answer, and nothing to try again
            if (onlyIfAbsent && isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::PRECONDITION_FAILED)) {
                taken = true;
                return AttemptResult::Done;
            }
            // Two writers of one name at the same moment: the storage asks the later one to come again
            if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::CONFLICT)) {
                return AttemptResult::Busy;
            }
        }
        return attemptResult(outcome);
    }, nullptr, &waited);

    if (result != AttemptResult::Done) {
        error = "failed to store '" + key + "': " + std::string(outcome.GetError().GetMessage().c_str())
            + S3Util::triedFor(waited);
        return Sent::FAILED;
    }
    return taken ? Sent::NAME_TAKEN : Sent::STORED;
}

bool Abr::S3BlockStore::read(const std::string &key, size_t maxLength, std::vector<uint8_t> &content, bool &found,
                             std::string &error, const std::string &versionId)
{
    found = false;

    Aws::S3::Model::GetObjectRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(key);
    if (!versionId.empty()) {
        request.SetVersionId(versionId);
    }

    // One byte more than the object may have tells a longer one, and no more than that is asked for: an object of
    // any size then fits the buffer, and is told by its length and not by a failed read.
    // Each attempt gets a stream of its own, and so writes from the start of the buffer.
    request.SetRange("bytes=0-" + std::to_string(maxLength));
    content.resize(maxLength + 1);
    void *const buffer = content.data();
    const size_t room = content.size();
    request.SetResponseStreamFactory([buffer, room] { return S3Util::newReadStream(buffer, room); });

    Aws::S3::Model::GetObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    const AttemptResult result = m_params.retry->run([&] {
        outcome = m_params.client->GetObject(request);
        return attemptResult(outcome);
    }, nullptr, &waited);

    if (result != AttemptResult::Done) {
        if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::NOT_FOUND)) {
            content.clear();
            return true;
        }
        // An object without a byte has no first byte to give
        if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::REQUESTED_RANGE_NOT_SATISFIABLE)) {
            content.clear();
            found = true;
            return true;
        }
        error = "failed to read '" + key + "': " + std::string(outcome.GetError().GetMessage().c_str())
            + S3Util::triedFor(waited);
        return false;
    }

    const auto received = static_cast<std::streamoff>(outcome.GetResult().GetBody().tellp());
    const long long announced = outcome.GetResult().GetContentLength();
    if (received < 0 || static_cast<size_t>(received) > maxLength) {
        error = "'" + key + "' is longer than " + std::to_string(maxLength) + " bytes";
        return false;
    }
    // A storage that names no length leaves nothing to compare, and the block is checked against its name anyway
    if (announced > 0 && announced != static_cast<long long>(received)) {
        error = "the storage sent " + std::to_string(received) + " bytes of '" + key + "' in place of "
            + std::to_string(announced);
        return false;
    }
    content.resize(static_cast<size_t>(received));
    found = true;
    return true;
}

bool Abr::createS3BlockStore(const S3BlockStoreParams &params, const StoreDescription &description,
                             std::string &error)
{
    S3BlockStore store(params);
    if (!store.m_problem.empty()) {
        error = store.m_problem;
        return false;
    }

    StoreInfo info;
    std::string problem;
    if (!readStoreDescription(description, info, problem)) {
        error = "the description of the store is not valid: " + problem;
        return false;
    }
    // The folder of a store has the ID of the store as its name, so an index finds the store it names
    const std::string folder = params.store.substr(params.store.rfind('/') + 1);
    if (folder != info.id) {
        error = "the folder of the store is '" + folder + "', and the ID of the store is " + info.id;
        return false;
    }

    const std::string key = params.store + "/" + STORE_FILE_NAME;
    switch (store.send(key, &description, sizeof(description), true, false, error)) {
    case S3BlockStore::Sent::STORED:
        return true;
    case S3BlockStore::Sent::NAME_TAKEN:
        error = "a store is there already: '" + key + "'";
        return false;
    default:
        return false;
    }
}

bool Abr::S3BlockStore::readDescription(StoreDescription &description, std::string &error)
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    const std::string key = m_params.store + "/" + STORE_FILE_NAME;
    std::vector<uint8_t> content;
    bool found = false;
    if (!read(key, sizeof(description), content, found, error)) {
        return false;
    }
    if (!found) {
        error = "there is no block store at '" + m_params.store + "': it has no " + STORE_FILE_NAME;
        return false;
    }
    if (content.size() != sizeof(description)) {
        error = "'" + key + "' has " + std::to_string(content.size()) + " bytes, and a store description has "
            + std::to_string(sizeof(description));
        return false;
    }
    memcpy(&description, content.data(), sizeof(description));
    return true;
}

bool Abr::S3BlockStore::readCounter(uint64_t &counter, std::string &error)
{
    counter = 0;
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    const std::string key = m_params.store + "/" + STORE_COUNTER_NAME;
    std::vector<uint8_t> content;
    bool found = false;
    // The largest counter has 20 digits
    if (!read(key, 32, content, found, error)) {
        return false;
    }
    if (found && !parseStoreCounter(content.data(), content.size(), counter)) {
        error = "'" + key + "' does not hold a counter";
        return false;
    }
    return true;
}

bool Abr::S3BlockStore::ask(const BlockName &name, BlockState &state, std::string &error)
{
    state = BlockState();
    return ready(error) && askKey(keyOf(name), state, error);
}

bool Abr::S3BlockStore::askKey(const std::string &key, BlockState &state, std::string &error)
{
    state = BlockState();

    Aws::S3::Model::HeadObjectRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(key);
    request.SetChecksumMode(Aws::S3::Model::ChecksumMode::ENABLED);

    Aws::S3::Model::HeadObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    const AttemptResult result = m_params.retry->run([&] {
        outcome = m_params.client->HeadObject(request);
        return attemptResult(outcome);
    }, nullptr, &waited);

    if (result != AttemptResult::Done) {
        // A name that is not stored, and one that is hidden behind a delete marker
        if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::NOT_FOUND)) {
            return true;
        }
        error = "the storage did not tell about '" + key + "': "
            + std::string(outcome.GetError().GetMessage().c_str()) + S3Util::triedFor(waited);
        return false;
    }

    const auto &answer = outcome.GetResult();
    state.stored = true;
    state.size = static_cast<uint64_t>(answer.GetContentLength());

    // The hold of the object, which the storage tells a key that may read it
    if (answer.GetObjectLockMode() != Aws::S3::Model::ObjectLockMode::NOT_SET) {
        state.hold.mode = answer.GetObjectLockMode() == Aws::S3::Model::ObjectLockMode::COMPLIANCE
                              ? ImmutabilityMode::COMPLIANCE
                              : ImmutabilityMode::GOVERNANCE;
        state.hold.until = answer.GetObjectLockRetainUntilDate().Millis() / 1000;
    }

    // The checksum is 32 bytes in 44 characters of Base64. A storage that keeps none, or one of the parts of an
    // upload, tells nothing a block can be compared with.
    const Aws::String &checksum = answer.GetChecksumSHA256();
    if (checksum.size() == 44) {
        const Aws::Utils::ByteBuffer bytes = Aws::Utils::HashingUtils::Base64Decode(checksum);
        if (bytes.GetLength() == sizeof(state.checksum)) {
            memcpy(state.checksum, bytes.GetUnderlyingData(), sizeof(state.checksum));
            state.hasChecksum = true;
        }
    }

    const auto &metadata = answer.GetMetadata();
    const auto level = metadata.find(kLevelName);
    const auto encoding = metadata.find(kEncodingName);
    long long levelValue = 0;
    long long encodingValue = 0;
    if (level != metadata.end() && encoding != metadata.end()
        && parseNumber(level->second, BLOCK_LEVEL_MIN, BLOCK_LEVEL_MAX, levelValue)
        && parseNumber(encoding->second, 0, UINT32_MAX, encodingValue)) {
        state.hasEncoding = true;
        state.level = static_cast<int>(levelValue);
        state.encoding = static_cast<uint32_t>(encodingValue);
    }
    return true;
}

bool Abr::S3BlockStore::put(const BlockName &name, const void *object, size_t length, BlockWrite &written,
                            std::string &error)
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    if (length <= BLOCK_HEADER_SIZE) {
        error = "an object of " + std::to_string(length) + " bytes is no block";
        return false;
    }
    switch (send(keyOf(name), object, length, true, true, error)) {
    case Sent::STORED:
        written = BlockWrite::WRITTEN;
        return true;
    case Sent::NAME_TAKEN:
        written = BlockWrite::ALREADY_STORED;
        return true;
    default:
        return false;
    }
}

bool Abr::S3BlockStore::putOver(const BlockName &name, const void *object, size_t length, std::string &error)
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    if (length <= BLOCK_HEADER_SIZE) {
        error = "an object of " + std::to_string(length) + " bytes is no block";
        return false;
    }
    return send(keyOf(name), object, length, false, true, error) == Sent::STORED;
}

bool Abr::S3BlockStore::get(const BlockName &name, size_t maxLength, std::vector<uint8_t> &object, bool &found,
                            std::string &error)
{
    found = false;
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    return read(keyOf(name), maxLength, object, found, error);
}

namespace
{
    // The block that a key below a folder of the store stands for: its name in the two levels of that name
    bool blockOfKey(const std::string &folder, const Aws::String &key, Abr::BlockName &name)
    {
        const size_t nameLength = 2 * Abr::BLOCK_NAME_SIZE;
        if (key.size() != folder.size() + 6 + nameLength || key.compare(0, folder.size(), folder.c_str()) != 0) {
            return false;
        }
        const std::string text(key.c_str() + key.size() - nameLength, nameLength);
        return Abr::parseBlockName(text, name) && folder + Abr::blockPath(name) == key.c_str();
    }
}

bool Abr::S3BlockStore::ready(std::string &error) const
{
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    return true;
}

std::string Abr::S3BlockStore::sideKey(const char *folder, const BlockName &name) const
{
    return m_params.store + "/" + folder + "/" + blockPath(name);
}

bool Abr::S3BlockStore::keepsVersions(bool &versions, std::string &error)
{
    std::lock_guard<std::mutex> lock(m_versionsLock);
    if (m_versions < 0) {
        Aws::S3::Model::GetBucketVersioningRequest request;
        request.SetBucket(m_params.bucket);
        Aws::S3::Model::GetBucketVersioningOutcome outcome;
        std::chrono::milliseconds waited{0};
        const AttemptResult result = m_params.retry->run([&] {
            outcome = m_params.client->GetBucketVersioning(request);
            return attemptResult(outcome);
        }, nullptr, &waited);

        if (result == AttemptResult::Done) {
            m_versions = outcome.GetResult().GetStatus() == Aws::S3::Model::BucketVersioningStatus::Enabled ? 1 : 0;
        } else if (outcome.GetError().ShouldRetry()) {
            error = "the storage did not tell whether the bucket keeps versions: "
                + std::string(outcome.GetError().GetMessage().c_str()) + S3Util::triedFor(waited);
            return false;
        } else {
            // A storage that does not answer the question is taken for one without versions. A block is then copied
            // aside before it is deleted, which loses nothing where the bucket keeps versions after all.
            m_versions = 0;
        }
    }
    versions = m_versions == 1;
    return true;
}

bool Abr::S3BlockStore::listKeys(const std::string &folder, const std::string &after, const BlockVisitor &visit,
                                 std::string &error)
{
    Aws::S3::Model::ListObjectsV2Request request;
    request.SetBucket(m_params.bucket);
    request.SetPrefix(folder);
    if (!after.empty()) {
        request.SetStartAfter(after);
    }
    while (true) {
        Aws::S3::Model::ListObjectsV2Outcome outcome;
        std::chrono::milliseconds waited{0};
        const AttemptResult result = m_params.retry->run([&] {
            outcome = m_params.client->ListObjectsV2(request);
            return attemptResult(outcome);
        }, nullptr, &waited);
        if (result != AttemptResult::Done) {
            error = "failed to list '" + folder + "': " + std::string(outcome.GetError().GetMessage().c_str())
                + S3Util::triedFor(waited);
            return false;
        }
        for (const auto &object : outcome.GetResult().GetContents()) {
            BlockEntry entry;
            if (!blockOfKey(folder, object.GetKey(), entry.name)) {
                continue;
            }
            entry.size = static_cast<uint64_t>(object.GetSize());
            entry.time = object.GetLastModified().Millis() / 1000;
            if (!visit(entry)) {
                return true;
            }
        }
        if (!outcome.GetResult().GetIsTruncated()) {
            return true;
        }
        request.SetContinuationToken(outcome.GetResult().GetNextContinuationToken());
    }
}

bool Abr::S3BlockStore::listVersions(const std::string &prefix, const std::string &after,
                                     const std::function<bool(const KeyVersion &)> &visit, std::string &error,
                                     const std::function<bool()> &pageDone)
{
    Aws::S3::Model::ListObjectVersionsRequest request;
    request.SetBucket(m_params.bucket);
    request.SetPrefix(prefix);
    if (!after.empty()) {
        request.SetKeyMarker(after);
    }
    while (true) {
        Aws::S3::Model::ListObjectVersionsOutcome outcome;
        std::chrono::milliseconds waited{0};
        const AttemptResult result = m_params.retry->run([&] {
            outcome = m_params.client->ListObjectVersions(request);
            return attemptResult(outcome);
        }, nullptr, &waited);
        if (result != AttemptResult::Done) {
            error = "failed to list the versions below '" + prefix + "': "
                + std::string(outcome.GetError().GetMessage().c_str()) + S3Util::triedFor(waited);
            return false;
        }
        const auto &page = outcome.GetResult();
        for (const auto &version : page.GetVersions()) {
            const KeyVersion entry{version.GetKey().c_str(), version.GetVersionId().c_str(), false,
                                   version.GetIsLatest(), version.GetLastModified().Millis() / 1000,
                                   static_cast<uint64_t>(version.GetSize())};
            if (!visit(entry)) {
                return true;
            }
        }
        for (const auto &marker : page.GetDeleteMarkers()) {
            const KeyVersion entry{marker.GetKey().c_str(), marker.GetVersionId().c_str(), true, marker.GetIsLatest(),
                                   marker.GetLastModified().Millis() / 1000, 0};
            if (!visit(entry)) {
                return true;
            }
        }
        if ((pageDone && !pageDone()) || !page.GetIsTruncated()) {
            return true;
        }
        request.SetKeyMarker(page.GetNextKeyMarker());
        request.SetVersionIdMarker(page.GetNextVersionIdMarker());
    }
}

bool Abr::S3BlockStore::versionsOf(const std::string &key, std::vector<KeyVersion> &versions, std::string &error)
{
    versions.clear();
    return listVersions(key, "", [&](const KeyVersion &version) {
        if (version.key == key) {
            versions.push_back(version);
        }
        return true;
    }, error);
}

bool Abr::S3BlockStore::deleteKey(const std::string &key, const std::string &versionId, bool &refused,
                                  std::string &error)
{
    refused = false;
    Aws::S3::Model::DeleteObjectRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(key);
    if (!versionId.empty()) {
        request.SetVersionId(versionId);
    }
    Aws::S3::Model::DeleteObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    const AttemptResult result = m_params.retry->run([&] {
        outcome = m_params.client->DeleteObject(request);
        return attemptResult(outcome);
    }, nullptr, &waited);
    if (result == AttemptResult::Done || isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::NOT_FOUND)) {
        return true;
    }
    // A version under a lock that has not ended
    if (!versionId.empty() && isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::FORBIDDEN)) {
        refused = true;
        return true;
    }
    error = "failed to delete '" + key + "': " + std::string(outcome.GetError().GetMessage().c_str())
        + S3Util::triedFor(waited);
    return false;
}

bool Abr::S3BlockStore::copyKey(const std::string &from, const std::string &to, bool &found, std::string &error)
{
    found = false;
    Aws::S3::Model::CopyObjectRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(to);
    request.SetCopySource(Aws::Http::URI::URLEncodePath((m_params.bucket + "/" + from).c_str()));
    Aws::S3::Model::CopyObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    const AttemptResult result = m_params.retry->run([&] {
        outcome = m_params.client->CopyObject(request);
        return attemptResult(outcome);
    }, nullptr, &waited);
    if (result != AttemptResult::Done) {
        if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::NOT_FOUND)) {
            return true;
        }
        error = "failed to copy '" + from + "' to '" + to + "': "
            + std::string(outcome.GetError().GetMessage().c_str()) + S3Util::triedFor(waited);
        return false;
    }
    found = true;
    return true;
}

bool Abr::S3BlockStore::listBlocks(const BlockVisitor &visit, std::string &error)
{
    // The keys of the blocks come after every other key of the store, whose names start with a dot
    return ready(error) && listKeys(m_params.store + "/", m_params.store + "/0", visit, error);
}

bool Abr::S3BlockStore::listHidden(const BlockVisitor &visit, std::string &error)
{
    bool versions = false;
    bool goOn = true;
    const BlockVisitor counted = [&](const BlockEntry &entry) { return goOn = visit(entry); };
    // Blocks that were copied aside are looked for in every bucket: it may have got its versions later
    if (!ready(error) || !keepsVersions(versions, error)
        || !listKeys(m_params.store + "/" + STORE_TRASH_FOLDER + "/", "", counted, error)) {
        return false;
    }
    if (!versions || !goOn) {
        return true;
    }

    // A block is hidden where the newest version of its key is a delete marker. Its size is that of the newest
    // version below the marker, which a listing gives in the same answer unless the answer ends between the two.
    const std::string folder = m_params.store + "/";
    std::map<std::string, uint64_t> sizes;
    std::vector<KeyVersion> markers;
    return listVersions(folder, folder + "0", [&](const KeyVersion &version) {
        if (version.marker && version.latest) {
            markers.push_back(version);
        } else if (!version.marker) {
            sizes.emplace(version.key, version.size);
        }
        return true;
    }, error, [&] {
        for (const KeyVersion &marker : markers) {
            BlockEntry entry;
            if (!blockOfKey(folder, marker.key.c_str(), entry.name)) {
                continue;
            }
            const auto size = sizes.find(marker.key);
            entry.size = size == sizes.end() ? 0 : size->second;
            entry.time = marker.time;
            if (!visit(entry)) {
                return false;
            }
        }
        markers.clear();
        sizes.clear();
        return true;
    });
}

bool Abr::S3BlockStore::hide(const BlockName &name, std::string &error)
{
    bool versions = false;
    if (!ready(error) || !keepsVersions(versions, error)) {
        return false;
    }
    const std::string key = keyOf(name);
    bool refused = false;
    if (!versions) {
        // The copy tells the time the block was hidden at, and keeps what the storage knows of the object
        bool found = false;
        if (!copyKey(key, sideKey(STORE_TRASH_FOLDER, name), found, error)) {
            return false;
        }
        if (!found) {
            return true;
        }
    }
    // Where the bucket keeps versions this leaves a delete marker, and every version stays
    return deleteKey(key, "", refused, error);
}

bool Abr::S3BlockStore::putBack(const BlockName &name, bool &back, std::string &error)
{
    back = false;
    bool versions = false;
    BlockState stored;
    if (!ready(error) || !keepsVersions(versions, error) || !ask(name, stored, error)) {
        return false;
    }
    const std::string key = keyOf(name);
    const std::string aside = sideKey(STORE_TRASH_FOLDER, name);
    bool refused = false;

    // A copy that was set aside goes back unless a writer stored the block again, and is removed either way
    bool found = false;
    if (stored.stored) {
        return deleteKey(aside, "", refused, error);
    }
    if (!copyKey(aside, key, found, error)) {
        return false;
    }
    if (found) {
        back = true;
        return deleteKey(aside, "", refused, error);
    }
    if (!versions) {
        return true;
    }

    // The block is there again once no delete marker lies on its versions
    std::vector<KeyVersion> entries;
    if (!versionsOf(key, entries, error)) {
        return false;
    }
    const bool hasData = std::any_of(entries.begin(), entries.end(), [](const KeyVersion &e) { return !e.marker; });
    if (!hasData) {
        return true;
    }
    for (const KeyVersion &entry : entries) {
        if (entry.marker && !deleteKey(key, entry.id, refused, error)) {
            return false;
        }
        back = back || entry.marker;
    }
    return true;
}

bool Abr::S3BlockStore::purge(const BlockName &name, bool &gone, bool &held, std::string &error)
{
    gone = false;
    held = false;
    bool versions = false;
    if (!ready(error) || !keepsVersions(versions, error)) {
        return false;
    }
    const std::string key = keyOf(name);
    const std::string aside = sideKey(STORE_TRASH_FOLDER, name);
    bool refused = false;

    // The copy that was set aside, where there is one
    BlockState copy;
    if (!askKey(aside, copy, error)) {
        return false;
    }
    if (copy.stored) {
        if (!removeWithVersions(aside, versions, error)) {
            return false;
        }
        gone = true;
    }
    if (!versions) {
        return true;
    }

    std::vector<KeyVersion> entries;
    if (!versionsOf(key, entries, error)) {
        return false;
    }
    // A key whose newest version is data was stored again, and is no hidden block
    const bool hidden = std::any_of(entries.begin(), entries.end(),
                                    [](const KeyVersion &e) { return e.marker && e.latest; });
    if (!hidden) {
        return true;
    }
    // The data goes first: if a version is held, the markers stay, and the block stays hidden
    for (const KeyVersion &entry : entries) {
        if (entry.marker) {
            continue;
        }
        if (!deleteKey(key, entry.id, refused, error)) {
            return false;
        }
        if (refused) {
            held = true;
            gone = false;
            return true;
        }
    }
    for (const KeyVersion &entry : entries) {
        if (entry.marker && !deleteKey(key, entry.id, refused, error)) {
            return false;
        }
    }
    gone = true;
    return true;
}

bool Abr::S3BlockStore::removeWithVersions(const std::string &key, bool versions, std::string &error)
{
    bool refused = false;
    if (!versions) {
        return deleteKey(key, "", refused, error);
    }
    std::vector<KeyVersion> entries;
    if (!versionsOf(key, entries, error)) {
        return false;
    }
    for (const KeyVersion &entry : entries) {
        if (!deleteKey(key, entry.id, refused, error)) {
            return false;
        }
    }
    return true;
}

bool Abr::S3BlockStore::noteDamaged(const BlockName &name, bool damaged, std::string &error)
{
    bool versions = false;
    if (!ready(error) || !keepsVersions(versions, error)) {
        return false;
    }
    const std::string key = sideKey(STORE_DAMAGED_FOLDER, name);
    if (!damaged) {
        return removeWithVersions(key, versions, error);
    }
    return send(key, "", 0, false, false, error) != Sent::FAILED;
}

bool Abr::S3BlockStore::listDamaged(const std::function<bool(const BlockName &)> &visit, std::string &error)
{
    return ready(error)
        && listKeys(m_params.store + "/" + STORE_DAMAGED_FOLDER + "/", "",
                    [&](const BlockEntry &entry) { return visit(entry.name); }, error);
}

bool Abr::S3BlockStore::getOlder(const BlockName &name, size_t maxLength,
                                 const std::function<bool(const std::vector<uint8_t> &)> &take, bool &found,
                                 std::string &error)
{
    found = false;
    bool versions = false;
    if (!ready(error) || !keepsVersions(versions, error)) {
        return false;
    }
    if (!versions) {
        return true;
    }
    const std::string key = keyOf(name);
    std::vector<KeyVersion> entries;
    if (!versionsOf(key, entries, error)) {
        return false;
    }
    // The storage lists the versions of a key from the newest on. The newest one is what a plain read gives.
    for (const KeyVersion &entry : entries) {
        if (entry.marker || entry.latest) {
            continue;
        }
        std::vector<uint8_t> object;
        bool there = false;
        std::string problem;
        // A version that cannot be read, or is longer than any block, is passed over as one that is no block
        if (read(key, maxLength, object, there, problem, entry.id) && there && take(object)) {
            found = true;
            return true;
        }
    }
    return true;
}

bool Abr::S3BlockStore::restoreOlder(const BlockName &name, size_t maxLength,
                                     const std::function<bool(const std::vector<uint8_t> &)> &check, bool &restored,
                                     bool &held, std::string &error)
{
    restored = false;
    held = false;
    bool versions = false;
    if (!ready(error) || !keepsVersions(versions, error)) {
        return false;
    }
    if (!versions) {
        return true;
    }
    const std::string key = keyOf(name);
    std::vector<KeyVersion> entries;
    if (!versionsOf(key, entries, error)) {
        return false;
    }

    // The versions come from the newest on. The first one below the newest that is the block stays, and everything
    // that was put on the name after it goes: the versions before it in the list, and the marks of its time or later.
    std::vector<const KeyVersion *> newer;
    const KeyVersion *right = nullptr;
    for (const KeyVersion &entry : entries) {
        if (entry.marker) {
            continue;
        }
        std::vector<uint8_t> object;
        bool there = false;
        std::string problem;
        if (!entry.latest && read(key, maxLength, object, there, problem, entry.id) && there && check(object)) {
            right = &entry;
            break;
        }
        newer.push_back(&entry);
    }
    if (!right) {
        return true;
    }
    for (const KeyVersion &entry : entries) {
        if (entry.marker && entry.time >= right->time) {
            newer.push_back(&entry);
        }
    }
    for (const KeyVersion *entry : newer) {
        bool refused = false;
        if (!deleteKey(key, entry->id, refused, error)) {
            return false;
        }
        if (refused) {
            held = true;
            return true;
        }
    }
    restored = true;
    return true;
}

bool Abr::S3BlockStore::holdNewBlocks(const BlockHold &hold, std::string &error)
{
    if (!ready(error)) {
        return false;
    }
    m_params.retention.m_mode = hold.mode;
    m_params.retention.m_retainUntil = Aws::Utils::DateTime(hold.until * 1000);
    return true;
}

bool Abr::S3BlockStore::holdBlock(const BlockName &name, const BlockHold &hold, std::string &error)
{
    if (!ready(error)) {
        return false;
    }
    const std::string key = keyOf(name);
    BlockState state;
    if (!askKey(key, state, error)) {
        return false;
    }
    if (!state.stored) {
        error = "'" + key + "' is not stored, and cannot be held";
        return false;
    }
    if (!hold.wanted() || state.hold.covers(hold)) {
        return true;
    }

    // Never back: the later of the two moments, and the stricter of the two modes
    Aws::S3::Model::ObjectLockRetention retention;
    retention.SetMode(std::max(hold.mode, state.hold.mode) == ImmutabilityMode::COMPLIANCE
                          ? Aws::S3::Model::ObjectLockRetentionMode::COMPLIANCE
                          : Aws::S3::Model::ObjectLockRetentionMode::GOVERNANCE);
    retention.SetRetainUntilDate(Aws::Utils::DateTime(std::max(hold.until, state.hold.until) * 1000));

    Aws::S3::Model::PutObjectRetentionRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(key);
    request.SetRetention(retention);

    Aws::S3::Model::PutObjectRetentionOutcome outcome;
    std::chrono::milliseconds waited{0};
    const AttemptResult result = m_params.retry->run([&] {
        outcome = m_params.client->PutObjectRetention(request);
        return attemptResult(outcome);
    }, nullptr, &waited);
    if (result != AttemptResult::Done) {
        error = "failed to hold '" + key + "': " + std::string(outcome.GetError().GetMessage().c_str())
            + S3Util::triedFor(waited);
        return false;
    }
    return true;
}

bool Abr::S3BlockStore::raiseCounter(uint64_t &counter, std::string &error)
{
    bool versions = false;
    if (!ready(error) || !keepsVersions(versions, error) || !readCounter(counter, error)) {
        return false;
    }
    ++counter;
    const std::string text = std::to_string(counter) + "\n";
    const std::string key = m_params.store + "/" + STORE_COUNTER_NAME;
    if (send(key, text.data(), text.size(), false, false, error) == Sent::FAILED) {
        return false;
    }
    if (!versions) {
        return true;
    }
    // The values before this one are of no use to anyone
    std::vector<KeyVersion> entries;
    if (!versionsOf(key, entries, error)) {
        return false;
    }
    bool refused = false;
    for (const KeyVersion &entry : entries) {
        if (!entry.latest && !deleteKey(key, entry.id, refused, error)) {
            return false;
        }
    }
    return true;
}

Abr::S3BlockStoreParams Abr::S3RepositoryIo::paramsFor(const std::string &store)
{
    S3BlockStoreParams params;
    params.client = m_manager.getS3Client();
    params.retry = &m_manager.getRetry();
    params.bucket = m_manager.getFolder();
    params.store = store;
    return params;
}

bool Abr::S3RepositoryIo::readPiece(const std::string &name, uint64_t offset, size_t length, void *buffer,
                                    size_t &got, bool &found, std::string &error)
{
    got = 0;
    found = false;
    if (!isRepositoryPath(name) || length == 0) {
        error = "'" + name + "' cannot be read from a bucket: it is no path of a file, or no bytes are asked for";
        return false;
    }

    Aws::S3::Model::GetObjectRequest request;
    request.SetBucket(m_manager.getFolder());
    request.SetKey(name);
    request.SetRange("bytes=" + std::to_string(offset) + "-" + std::to_string(offset + length - 1));
    // Each attempt gets a stream of its own, and so writes from the start of the buffer
    request.SetResponseStreamFactory([buffer, length] { return S3Util::newReadStream(buffer, length); });

    Aws::S3::Model::GetObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    const AttemptResult result = m_manager.getRetry().run([&] {
        outcome = m_manager.getS3Client()->GetObject(request);
        return attemptResult(outcome);
    }, nullptr, &waited);

    if (result != AttemptResult::Done) {
        if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::NOT_FOUND)) {
            return true;
        }
        found = true;
        // A piece that starts at the end of the object, or after it
        if (isStatus(outcome.GetError(), Aws::Http::HttpResponseCode::REQUESTED_RANGE_NOT_SATISFIABLE)) {
            return true;
        }
        error = "failed to read '" + name + "': " + std::string(outcome.GetError().GetMessage().c_str())
            + S3Util::triedFor(waited);
        return false;
    }

    found = true;
    const auto received = static_cast<std::streamoff>(outcome.GetResult().GetBody().tellp());
    if (received < 0 || static_cast<size_t>(received) > length) {
        error = "the storage sent more of '" + name + "' than the " + std::to_string(length) + " bytes asked for";
        return false;
    }
    got = static_cast<size_t>(received);
    return true;
}

bool Abr::S3RepositoryIo::writeNew(const std::string &name, const void *data, size_t length, bool &exists,
                                   std::string &error)
{
    return writeNewHeld(name, data, length, BlockHold(), exists, error);
}

bool Abr::S3RepositoryIo::writeNewHeld(const std::string &name, const void *data, size_t length,
                                       const BlockHold &hold, bool &exists, std::string &error)
{
    exists = false;
    if (!isRepositoryPath(name)) {
        error = "'" + name + "' is no path of a file in a bucket";
        return false;
    }

    // Asked first, since not every storage refuses a write to a stored name. Only a storage that says there is no
    // such object makes the name free.
    Aws::S3::Model::HeadObjectRequest head;
    head.SetBucket(m_manager.getFolder());
    head.SetKey(name);
    Aws::S3::Model::HeadObjectOutcome known;
    std::chrono::milliseconds waited{0};
    m_manager.getRetry().run([&] {
        known = m_manager.getS3Client()->HeadObject(head);
        return attemptResult(known);
    }, nullptr, &waited);
    if (known.IsSuccess()) {
        exists = true;
        error = "'" + name + "' exists";
        return false;
    }
    if (!isStatus(known.GetError(), Aws::Http::HttpResponseCode::NOT_FOUND)) {
        error = "the storage did not tell whether '" + name + "' exists: "
            + std::string(known.GetError().GetMessage().c_str()) + S3Util::triedFor(waited);
        return false;
    }

    S3BlockStore sender(paramsFor(name));
    if (hold.wanted() && !sender.holdNewBlocks(hold, error)) {
        return false;
    }
    switch (sender.send(name, data, length, true, false, error)) {
    case S3BlockStore::Sent::STORED:
        return true;
    case S3BlockStore::Sent::NAME_TAKEN:
        exists = true;
        error = "'" + name + "' exists";
        return false;
    default:
        return false;
    }
}

bool Abr::S3RepositoryIo::remove(const std::string &name, std::string &error)
{
    if (!isRepositoryPath(name)) {
        error = "'" + name + "' is no path of a file in a bucket";
        return false;
    }
    if (!m_manager.deleteFile(name)) {
        error = "failed to delete '" + name + "'";
        return false;
    }
    return true;
}

std::shared_ptr<Abr::IBlockStore> Abr::S3RepositoryIo::openBlockStore(const std::string &store, const std::string &)
{
    return std::make_shared<S3BlockStore>(paramsFor(store));
}

bool Abr::S3RepositoryIo::createBlockStore(const std::string &store, const StoreDescription &description,
                                           std::string &error)
{
    return createS3BlockStore(paramsFor(store), description, error);
}
