// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// A block store of backup format version 2 in an S3 bucket
//

#include "s3_block_store.h"
#include "block_crypto.h"
#include "s3_util.h"

#include <cstring>

#include <aws/core/utils/HashingUtils.h>
#include <aws/core/utils/stream/PreallocatedStreamBuf.h>
#include <aws/s3/model/GetObjectRequest.h>
#include <aws/s3/model/HeadObjectRequest.h>
#include <aws/s3/model/PutObjectRequest.h>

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
                             std::string &error)
{
    found = false;

    Aws::S3::Model::GetObjectRequest request;
    request.SetBucket(m_params.bucket);
    request.SetKey(key);

    // One byte more than the object may have tells a longer one.
    // Each attempt gets a stream of its own, and so writes from the start of the buffer.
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
    if (!m_problem.empty()) {
        error = m_problem;
        return false;
    }
    const std::string key = keyOf(name);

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
