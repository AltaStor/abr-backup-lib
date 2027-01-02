// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// AltaStor S3 backup implementation
//

#include "s3_backup.h"
#include "abr_backup_format.h"
#include "backup_core.h"
#include "s3_part_plan.h"

#include <algorithm>
#include <chrono>
#include <iostream>
#include <iterator>
#include <map>
#include <streambuf>
#include <string>

#include <aws/core/auth/AWSCredentialsProviderChain.h>
#include <aws/core/auth/AWSCredentialsProvider.h>
#include <aws/core/http/HttpResponse.h>
#include <aws/core/http/HttpTypes.h>
#include <aws/s3/model/GetObjectRequest.h>
#include <aws/s3/model/HeadObjectRequest.h>
#include <aws/s3/model/ListObjectsV2Request.h>
#include <aws/s3/model/PutObjectRequest.h>
#include <aws/s3/model/DeleteObjectRequest.h>
#include <aws/s3/model/CreateMultipartUploadRequest.h>
#include <aws/s3/model/HeadBucketRequest.h>
#include <aws/s3/model/CreateBucketRequest.h>
#include <aws/s3/model/BucketLocationConstraint.h>
#include <aws/s3/model/GetObjectAttributesRequest.h>
#include <aws/s3/model/GetObjectLockConfigurationRequest.h>
#include <aws/s3/model/GetObjectRetentionRequest.h>
#include <aws/s3/model/PutObjectRetentionRequest.h>
#include <aws/s3/model/UploadPartRequest.h>
#include <aws/s3/model/CompleteMultipartUploadRequest.h>
#include <aws/s3/model/AbortMultipartUploadRequest.h>
#include <aws/s3/model/ListMultipartUploadsRequest.h>
#include <aws/core/utils/HashingUtils.h>
#include <aws/core/utils/stream/PreallocatedStreamBuf.h>

#include <openssl/evp.h>

#include "crc32c/crc32c.h"

#include "block_backup.h"
#include "block_chain.h"
#include "block_collector.h"
#include "parallel.h"
#include "block_restore.h"
#include "s3_block_store.h"
#include "s3_util.h"

// What the S3 backend needs around its requests. The block store on S3 takes some of it, see s3_util.h.
namespace Abr::S3Util
{
    // Long enough for TCP to send a lost SYN again after 1 and 3 s. With the SDK's three attempts, an endpoint that
    // does not answer still fails within the 30 s callers give a listing.
    constexpr long kS3ConnectTimeoutMs = 5000;
    // How long a request may go without data before it is tried again.
    constexpr long kS3RequestTimeoutMs = 30000;

    // The most bytes of neighbouring chunks read with one request. Each reading thread holds as much in memory, and
    // has to get it again when a request fails.
    constexpr uint32_t kS3MergedReadSize = 4 * 1024 * 1024;

    //
    // Takes the answer to a read into the buffer of the caller, without a copy in between.
    //
    // A storage that refuses a read answers with a text, which may be longer than the data asked for. The SDK has to
    // get that text whole to see that the error is a temporary one and ask again, so what the buffer has no room for
    // is kept apart. Only what was written can be read back, as anything the buffer held before would spoil the text.
    //
    class ReadBuffer : public std::streambuf
    {
    public:
        ReadBuffer(void *pData, size_t size)
            : m_pData(static_cast<char*>(pData))
            , m_size(size)
        {
        }

    protected:
        std::streamsize xsputn(const char *pSource, std::streamsize count) override
        {
            const size_t length = static_cast<size_t>(count);
            const size_t direct = std::min(length, m_size - m_direct);

            if (length - direct > kMaxRest - m_rest.size()) {
                return 0;
            }

            std::copy_n(pSource, direct, m_pData + m_direct);
            m_direct += direct;
            m_rest.append(pSource + direct, length - direct);
            return count;
        }

        int_type overflow(int_type symbol) override
        {
            if (traits_type::eq_int_type(symbol, traits_type::eof())) {
                return traits_type::not_eof(symbol);
            }
            const char byte = traits_type::to_char_type(symbol);
            return xsputn(&byte, 1) == 1 ? symbol : traits_type::eof();
        }

        // Only the text of an error is read back, so a copy of it costs nothing
        int_type underflow() override
        {
            const size_t position = gptr() - eback();
            if (position == m_direct + m_rest.size()) {
                return traits_type::eof();
            }

            m_text.assign(m_pData, m_direct);
            m_text += m_rest;
            setg(m_text.data(), m_text.data() + position, m_text.data() + m_text.size());
            return traits_type::to_int_type(*gptr());
        }

        // Tells how much was written or read, which is all the SDK asks for
        pos_type seekoff(off_type offset, std::ios_base::seekdir from, std::ios_base::openmode which) override
        {
            if (offset != 0 || from != std::ios_base::cur) {
                return pos_type(off_type(-1));
            }
            return pos_type(which == std::ios_base::out ? static_cast<off_type>(m_direct + m_rest.size())
                                                        : static_cast<off_type>(gptr() - eback()));
        }

        // Reads from the start again
        pos_type seekpos(pos_type position, std::ios_base::openmode which) override
        {
            if (position != pos_type(0) || which != std::ios_base::in) {
                return pos_type(off_type(-1));
            }
            setg(eback(), eback(), egptr());
            return position;
        }

    private:
        // More than any error text. An answer longer than this is not one, and fails the read.
        static constexpr size_t kMaxRest = 64 * 1024;

        char *m_pData;
        size_t m_size;
        size_t m_direct = 0;    // written to the buffer of the caller
        std::string m_rest;     // written after that
        std::string m_text;     // both, once they are read back
    };

    class ReadStream : public Aws::IOStream
    {
    public:
        ReadStream(void *pData, size_t size)
            : Aws::IOStream(nullptr)
            , m_buffer(pData, size)
        {
            rdbuf(&m_buffer);
        }

    private:
        ReadBuffer m_buffer;
    };

    // The SDK tells which errors are temporary. It also says so of a request that its limit on retries, shared by all
    // requests of a client, kept from being tried again.
    template<typename OutcomeT>
    Abr::AttemptResult attemptResult(const OutcomeT &outcome)
    {
        if (outcome.IsSuccess()) {
            return Abr::AttemptResult::Done;
        }
        return outcome.GetError().ShouldRetry() ? Abr::AttemptResult::Busy : Abr::AttemptResult::Failed;
    }

    // What to add to the error of a request that was tried for longer than the SDK does
    std::string triedFor(std::chrono::milliseconds waited)
    {
        const auto seconds = std::chrono::duration_cast<std::chrono::seconds>(waited).count();
        return seconds < 10 ? "" : " (tried for " + std::to_string(seconds) + " s)";
    }

    Aws::IOStream *newReadStream(void *pData, size_t size)
    {
        return Aws::New<ReadStream>("ReadStream", pData, size);
    }
}

using namespace Abr::S3Util;

namespace Abr
{
    //
    // S3 backup implementation
    //
    class S3Backup : public Abr::BackupCore
    {
    public:
        S3Backup(std::shared_ptr<Abr::IBackupManager> pManager, const ObjectLockRetention &retention)
            : Abr::BackupCore(pManager)
            , m_retention(retention)
        {
            setPartSize(1);
        }

        ~S3Backup() override
        {
            // Removes what a backup that was never finalized has uploaded, for
            // example because the caller gave up on it without calling
            // finalizeBackup().
            discardPartialBackup();
        }

        bool create(const std::string &path, const std::string &name,
             const Abr::BackupInfo &info, const std::string encryptionKey = "") override;

    protected:
        Handle createFile(const std::string &fullName, bool partialWrite) override;

        bool writeFile(Handle hFile, void *pDataBuf, uint64_t dataLength) override;

        bool closeFile(Handle hFile, bool bDelete = false) override;

        bool deleteFile(const std::string &fullName) override;

    private:
        // Has the core collect as much data as the part with this number takes
        void setPartSize(int number)
        {
            m_minWriteSize = m_partPlan.size(number);
            m_maxWriteSize = m_minWriteSize + S3PartPlan::kPartRoom;
        }

        // How large each part of the data file is, made from the disk's size when the backup is created
        S3PartPlan m_partPlan;

        // The Object Lock retention every object of this backup is written
        // with, as S3BackupManager::createBackup() resolved it. Empty when the
        // backup asked for no immutability of its own.
        ObjectLockRetention m_retention;
    };

    //
    // S3 restore from backup implementation
    //
    class S3Restore : public Abr::RestoreCore
    {
    public:
        S3Restore(std::shared_ptr<Abr::IBackupManager> pManager)
            : Abr::RestoreCore(pManager)
        {
        }

        ~S3Restore() override
        {
            if (m_hDataFile != nullptr) {
                close();
            }
        }

        // Every request costs the latency of the endpoint, which a chunk of some 50 KiB is not worth
        uint32_t maxMergedRead() const override
        {
            return kS3MergedReadSize;
        }

        bool storageIsDown() override;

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

Abr::S3BackupManager::S3BackupManager()    : 
    m_s3_client(nullptr)
{
    // AWS SDK init/shutdown is owned by Abr::AwsSdkGuard at main() scope, not by
    // this manager — see the note on AwsSdkGuard in s3_backup.h.
}

Abr::S3BackupManager::~S3BackupManager()
{
    if (m_s3_client) {
        delete m_s3_client;
        m_s3_client = nullptr;
    }
}

//
// AWS SDK global lifecycle guard. The SDK options are kept in a single
// file-local instance so InitAPI and ShutdownAPI operate on the same object.
//
namespace
{
    Aws::SDKOptions g_awsSdkOptions;
}

Abr::AwsSdkGuard::AwsSdkGuard()
{
    // options.loggingOptions.logLevel = Aws::Utils::Logging::LogLevel::Trace;
    Aws::InitAPI(g_awsSdkOptions);
}

Abr::AwsSdkGuard::~AwsSdkGuard()
{
    Aws::ShutdownAPI(g_awsSdkOptions);
}

//
// Initialize the s3 client
//
// We can set AWS_PROFILE env variable before starting the program
// for example, export AWS_PROFILE=garage
//
bool Abr::S3BackupManager::initialize(const Abr::BackupManagerParams& params)
{
    if(params.m_folder.empty()) {
        std::cerr << "Bucket name is empty" << std::endl;
        return false;
    }
    
    m_params = reinterpret_cast<const S3BackupManagerParams &>(params);
    m_retry = std::make_unique<RequestRetry>(m_params.m_retryTimes, m_params.m_stopRequested);

    // A default configuration asks the EC2 instance metadata service for the region.
    // Only an EC2 instance has that service. Anywhere else the question waits for a connection to time out,
    // on Windows for 21 s in every run. So it is not asked when the caller names the region or an endpoint of its own.
    Aws::Client::ClientConfigurationInitValues initValues;
    initValues.shouldDisableIMDS = !m_params.m_region.empty() || !m_params.m_serverUrl.empty();
    Aws::Client::ClientConfiguration config(initValues);

    if (!m_params.m_region.empty()) {
        config.region = m_params.m_region;
    }

    if (!m_params.m_serverUrl.empty()) {
        config.endpointOverride = m_params.m_serverUrl;
    }

    config.verifySSL = m_params.m_verifyTls;

    // The SDK gives up on a connection after 1 s, before TCP sends a lost SYN again, so one dropped packet failed
    // an attempt, and a stall of a few seconds failed all three the SDK makes.
    config.connectTimeoutMs = kS3ConnectTimeoutMs;
    config.requestTimeoutMs = kS3RequestTimeoutMs;

    std::shared_ptr<Aws::Auth::AWSCredentialsProvider> credentialsProvider;

    if (!m_params.m_accessKey.empty() && !m_params.m_secretKey.empty()) {
        credentialsProvider = Aws::MakeShared<Aws::Auth::SimpleAWSCredentialsProvider>(
            "S3Provider",
            m_params.m_accessKey.c_str(),
            m_params.m_secretKey.c_str()
        );
    } else if (!m_params.m_profile.empty()) {
        credentialsProvider = Aws::MakeShared<Aws::Auth::ProfileConfigFileAWSCredentialsProvider>(
            "S3Provider",
            m_params.m_profile.c_str()
        );
    } else {
        credentialsProvider = Aws::MakeShared<Aws::Auth::DefaultAWSCredentialsProviderChain>("S3Provider");
    }

    m_s3_client = new Aws::S3::S3Client(
        credentialsProvider,
        config,
        Aws::Client::AWSAuthV4Signer::PayloadSigningPolicy::Never,
        !m_params.m_pathStyle
    );
    if (!m_s3_client) {
        std::cerr << "Failed to create S3 client" << std::endl;
        return false;
    }

    m_folder = params.m_folder;
    m_io = std::make_unique<S3RepositoryIo>(*this);
    m_stores = std::make_unique<OpenStores>();

    if (!ensureBucket()) {
        return false;
    }

    if (!checkImmutability()) {
        return false;
    }

    return true;
}

namespace
{
    Abr::ImmutabilityMode toImmutabilityMode(Aws::S3::Model::ObjectLockRetentionMode mode)
    {
        switch (mode) {
        case Aws::S3::Model::ObjectLockRetentionMode::GOVERNANCE:
            return Abr::ImmutabilityMode::GOVERNANCE;
        case Aws::S3::Model::ObjectLockRetentionMode::COMPLIANCE:
            return Abr::ImmutabilityMode::COMPLIANCE;
        default:
            return Abr::ImmutabilityMode::NONE;
        }
    }

    // Retention periods only ever appear in days here, so a period reads the
    // same way wherever it is reported.
    std::string retentionPeriodName(int days)
    {
        return std::to_string(days) + " day(s)";
    }

    // Whether the bucket can hold an object in the mode at all, which both kinds of retention ask first.
    bool supportsRetentionMode(const Abr::BackupFolderInfo &effective, Abr::ImmutabilityMode mode,
                               std::string &reason)
    {
        if (effective.m_immutabilitySupported < mode) {
            reason = std::string("does not support ") + Abr::immutabilityModeName(mode)
                + " immutability";
            return false;
        }
        return true;
    }
}

const char *Abr::immutabilityModeName(ImmutabilityMode mode)
{
    switch (mode) {
    case ImmutabilityMode::GOVERNANCE:
        return "governance";
    case ImmutabilityMode::COMPLIANCE:
        return "compliance";
    default:
        return "none";
    }
}

//
// What new backups written to this bucket really get.
//
void Abr::S3BackupManager::resolveImmutability(const ObjectLockSettings &settings, BackupFolderInfo &effective)
{
    effective.m_immutabilitySupported = ImmutabilityMode::NONE;
    effective.m_immutabilityCurrent = ImmutabilityMode::NONE;
    effective.m_immutabilityDays = 0;

    if (!settings.m_enabled) {
        return;
    }

    // Object Lock is a bucket wide switch. Once on, an object may be
    // retained in either mode, and compliance is the stronger of the two.
    effective.m_immutabilitySupported = ImmutabilityMode::COMPLIANCE;

    // Backups are uploaded without per object retention headers, so what they
    // actually get is the default retention rule.
    effective.m_immutabilityCurrent = settings.m_defaultMode;
    effective.m_immutabilityDays = settings.m_days;

    // Neither half of the rule is worth anything without the other: a mode with
    // no period retains nothing, and a period with no mode is not enforced. A
    // bucket with Object Lock on but no usable rule keeps its backups
    // deletable, and has to say so.
    if (effective.m_immutabilityCurrent == ImmutabilityMode::NONE || effective.m_immutabilityDays <= 0) {
        effective.m_immutabilityCurrent = ImmutabilityMode::NONE;
        effective.m_immutabilityDays = 0;
    }
}

//
// Whether that is enough for what was asked for.
//
bool Abr::S3BackupManager::honoursImmutabilityRequest(const BackupFolderInfo &effective,
                                                      const ImmutabilityRequest &request,
                                                      std::string &reason)
{
    reason.clear();

    if (request.m_mode == ImmutabilityMode::NONE) {
        // Nothing was asked for, so whatever the bucket does is acceptable.
        return true;
    }

    if (effective.m_immutabilitySupported < request.m_mode) {
        reason = std::string("does not support ") + immutabilityModeName(request.m_mode) + " immutability";
        return false;
    }

    // Immutability being available is too high.
    if (effective.m_immutabilityCurrent > request.m_mode) {
        reason = effective.m_immutabilityCurrent == ImmutabilityMode::NONE
            ? std::string("applies no immutability to new backups")
            : std::string("applies ") + immutabilityModeName(effective.m_immutabilityCurrent)
                  + " immutability to new backups";

        reason += std::string(", while ") + immutabilityModeName(request.m_mode) + " was requested";
        return false;
    }

    if (effective.m_immutabilityDays > request.m_days) {
        reason = "retains new backups for " + retentionPeriodName(effective.m_immutabilityDays)
            + ", longer than the requested " + retentionPeriodName(request.m_days);
        return false;
    }

    return true;
}

//
// What one backup asked for, turned into the retention its objects carry.
//
bool Abr::S3BackupManager::resolveBackupRetention(const BackupFolderInfo &effective, const BackupInfo &info,
                                                  ObjectLockRetention &retention, std::string &reason)
{
    if (info.m_immutabilityUntil != 0) {
        return resolveRetentionUntil(effective, info.m_immutabilityMode,
                                     Aws::Utils::DateTime(info.m_immutabilityUntil * 1000),
                                     Aws::Utils::DateTime::Now(), retention, reason);
    }
    return resolveRetention(effective, info.m_immutabilityMode, info.m_immutabilityDays, retention, reason);
}

bool Abr::S3BackupManager::resolveRetention(const BackupFolderInfo &effective, ImmutabilityMode mode, int days,
                                            ObjectLockRetention &retention, std::string &reason)
{
    retention = ObjectLockRetention();
    reason.clear();

    if (mode == ImmutabilityMode::NONE) {
        // Nothing was asked for, so the objects are written without retention
        // of their own and fall to the bucket's default rule.
        return true;
    }

    if (!supportsRetentionMode(effective, mode, reason)) {
        return false;
    }

    // A mode without a period retains nothing, so a backup that names the one
    // without the other has not said how long it wants to be kept.
    if (days <= 0) {
        reason = std::string("cannot hold a backup in ") + immutabilityModeName(mode)
            + " mode for " + retentionPeriodName(days);
        return false;
    }

    retention.m_mode = mode;
    retention.m_retainUntil = Aws::Utils::DateTime::Now()
        + std::chrono::milliseconds(static_cast<int64_t>(days) * 24 * 60 * 60 * 1000);

    return true;
}

bool Abr::S3BackupManager::resolveRetentionUntil(const BackupFolderInfo &effective, ImmutabilityMode mode,
                                                 const Aws::Utils::DateTime &retainUntil,
                                                 const Aws::Utils::DateTime &now,
                                                 ObjectLockRetention &retention, std::string &reason)
{
    retention = ObjectLockRetention();
    reason.clear();

    if (mode == ImmutabilityMode::NONE) {
        return true;
    }

    if (!supportsRetentionMode(effective, mode, reason)) {
        return false;
    }

    // A moment already reached holds the backup for no time at all, the same as a mode without a period.
    if (retainUntil.Millis() <= now.Millis()) {
        reason = std::string("cannot hold a backup in ") + immutabilityModeName(mode)
            + " mode until " + retainUntil.ToGmtString(Aws::Utils::DateFormat::ISO_8601).c_str()
            + ", which has already passed";
        return false;
    }

    retention.m_mode = mode;
    retention.m_retainUntil = retainUntil;

    return true;
}

//
// How much of a retention is left, in days.
//
int Abr::S3BackupManager::retentionDaysLeft(const Aws::Utils::DateTime &retainUntil,
                                            const Aws::Utils::DateTime &now)
{
    const int64_t millis = retainUntil.Millis() - now.Millis();

    if (millis <= 0) {
        // The date has passed, so the object is not held any more. A retention
        // that ran out is reported the same way as none at all.
        return 0;
    }

    // An object stays retained until the very moment its date is reached, so
    // the part of a day that is left still counts as a day.
    const int64_t millisPerDay = static_cast<int64_t>(24) * 60 * 60 * 1000;

    return static_cast<int>((millis + millisPerDay - 1) / millisPerDay);
}

//
// What the storage really holds one object under.
//
bool Abr::S3BackupManager::readBackupRetention(const std::string &key, ImmutabilityMode &mode, int &days,
                                               int64_t *pUntil)
{
    mode = ImmutabilityMode::NONE;
    days = 0;
    if (pUntil) {
        *pUntil = 0;
    }

    Aws::S3::Model::GetObjectRetentionRequest request;
    request.SetBucket(m_folder);
    request.SetKey(key);

    auto outcome = m_s3_client->GetObjectRetention(request);

    if (!outcome.IsSuccess()) {
        // Retention is optional at every level: an object written without one
        // answers NoSuchObjectLockConfiguration, a bucket without Object Lock
        // InvalidRequest, and S3 compatible targets that do not implement the
        // API at all NotImplemented or MethodNotAllowed. None of them says
        // anything is wrong with the backup, so opening it is not failed over
        // this; the backup is simply not held immutable.
        return false;
    }

    const auto &retention = outcome.GetResult().GetRetention();

    mode = toImmutabilityMode(retention.GetMode());
    days = retentionDaysLeft(retention.GetRetainUntilDate(), Aws::Utils::DateTime::Now());

    // Neither half means anything without the other, the same way a bucket's
    // default rule is read: a mode whose date has passed no longer retains
    // anything, and a date without a mode is not enforced.
    if (mode == ImmutabilityMode::NONE || days <= 0) {
        mode = ImmutabilityMode::NONE;
        days = 0;
    } else if (pUntil) {
        *pUntil = retention.GetRetainUntilDate().Millis() / 1000;
    }

    return true;
}

//
// Find out whether the bucket can hold immutable backups at all, and in which
// mode and for how long new backups would be retained.
//
bool Abr::S3BackupManager::checkImmutability()
{
    // What the caller asked for. The probe below replaces the fields with what
    // the bucket really applies, so the request is kept aside for validation.
    ObjectLockSettings settings;
    ImmutabilityRequest request;

    request.m_mode = m_params.m_immutabilityMode;
    request.m_days = m_params.m_immutabilityDays;

    Aws::S3::Model::GetObjectLockConfigurationRequest lockRequest;
    lockRequest.SetBucket(m_folder);

    auto outcome = m_s3_client->GetObjectLockConfiguration(lockRequest);

    if (outcome.IsSuccess()) {
        const auto &lockConfig = outcome.GetResult().GetObjectLockConfiguration();
        const auto &retention = lockConfig.GetRule().GetDefaultRetention();

        settings.m_enabled = lockConfig.GetObjectLockEnabled() == Aws::S3::Model::ObjectLockEnabled::Enabled;
        settings.m_defaultMode = toImmutabilityMode(retention.GetMode());

        // A rule states its period in days or in calendar years, never in both,
        // and everything past this point counts in days. A year is taken as 365
        // of them, which is enough to order two periods; the exact retain until
        // date is still the bucket's to compute.
        settings.m_days = retention.GetYears() > 0 ? retention.GetYears() * 365 : retention.GetDays();
    } else {
        // Object Lock is optional: a bucket created without it answers
        // ObjectLockConfigurationNotFoundError, and S3 compatible targets that
        // do not implement the API at all answer NotImplemented or MethodNotAllowed.
        // Neither is a reason to fail a backup that does not need immutability,
        // so it is only reported when one was requested.
        if (request.m_mode != ImmutabilityMode::NONE) {
            const auto &err = outcome.GetError();
            std::cerr << "Failed to read the Object Lock configuration of S3 bucket '" << m_folder << "'"
                      << (m_params.m_serverUrl.empty() ? "" : (" at endpoint " + m_params.m_serverUrl))
                      << ": " << err.GetExceptionName() << " " << err.GetMessage() << std::endl;
            return false;
        }
    }

    std::string reason;

    resolveImmutability(settings, m_folderInfo);

    if (!honoursImmutabilityRequest(m_folderInfo, request, reason)) {
        std::cerr << "S3 bucket '" << m_folder << "' " << reason << "." << std::endl;

        // What can still be done about it depends on where it fell short: the
        // switch itself is out of reach after the bucket was created, the rule
        // written on top of it is not.
        std::cerr << (m_folderInfo.m_immutabilitySupported == ImmutabilityMode::NONE
                          ? "Object Lock has to be enabled when the bucket is created."
                          : "Adjust the default retention rule of the bucket.")
                  << std::endl;
        return false;
    }

    return true;
}

//
// Make sure the target bucket exists before any object operation is attempted.
//
bool Abr::S3BackupManager::ensureBucket()
{
    Aws::S3::Model::HeadBucketRequest headRequest;
    headRequest.SetBucket(m_folder);

    auto headOutcome = m_s3_client->HeadBucket(headRequest);
    if (headOutcome.IsSuccess()) {
        return true;
    }

    // No answer at all says nothing about the bucket, so it is not created then: the reason is the network, and
    // the attempt to create it would only fail the same way and hide that.
    if (headOutcome.GetError().GetResponseCode() == Aws::Http::HttpResponseCode::REQUEST_NOT_MADE) {
        std::cerr << "S3 bucket '" << m_folder << "' is not accessible"
                  << (m_params.m_serverUrl.empty() ? "" : (" at endpoint " + m_params.m_serverUrl))
                  << ": " << headOutcome.GetError().GetMessage() << std::endl;
        return false;
    }

    if (!m_params.m_createFolderIfMissing) {
        std::cerr << "S3 bucket '" << m_folder << "' is not accessible"
                  << (m_params.m_serverUrl.empty() ? "" : (" at endpoint " + m_params.m_serverUrl))
                  << ": " << headOutcome.GetError().GetMessage()
                  << ". Create the bucket or enable bucket auto-creation." << std::endl;
        return false;
    }

    Aws::S3::Model::CreateBucketRequest createRequest;
    createRequest.SetBucket(m_folder);

    // Real AWS S3 requires a location constraint for every region other than
    // us-east-1. S3-compatible targets (Garage/MinIO/Ceph) reached through a
    // custom endpoint reject the constraint, so only send it for native AWS.
    if (m_params.m_serverUrl.empty() && !m_params.m_region.empty() && m_params.m_region != "us-east-1") {
        Aws::S3::Model::CreateBucketConfiguration bucketConfig;
        bucketConfig.SetLocationConstraint(
            Aws::S3::Model::BucketLocationConstraintMapper::GetBucketLocationConstraintForName(m_params.m_region));
        createRequest.SetCreateBucketConfiguration(bucketConfig);
    }

    auto createOutcome = m_s3_client->CreateBucket(createRequest);
    if (createOutcome.IsSuccess()) {
        std::cerr << "S3 bucket '" << m_folder << "' did not exist; created it." << std::endl;
        return true;
    }

    // A concurrent backup may have created it between our Head and Create calls.
    const auto &err = createOutcome.GetError();
    if (err.GetErrorType() == Aws::S3::S3Errors::BUCKET_ALREADY_OWNED_BY_YOU ||
        err.GetErrorType() == Aws::S3::S3Errors::BUCKET_ALREADY_EXISTS) {
        return true;
    }

    std::cerr << "Failed to create S3 bucket '" << m_folder << "'"
              << (m_params.m_serverUrl.empty() ? "" : (" at endpoint " + m_params.m_serverUrl))
              << ": " << err.GetMessage() << std::endl;
    return false;
}

bool Abr::S3BackupManager::isFreeName(const std::string &path) const
{
    if (path.empty()) {
        std::cerr << "Backup name is empty" << std::endl;
        return false;
    }

    Aws::S3::Model::HeadObjectRequest request;
    request.SetBucket(getFolder());
    request.SetKey(path);

    bool exists = false;
    auto outcome = m_s3_client->HeadObject(request);

    if (outcome.IsSuccess()) {
        exists = true;
    } else if (outcome.GetError().GetResponseCode() == Aws::Http::HttpResponseCode::FORBIDDEN) {
        // Credentials that may write but not read get this for every object, and the listing tells them instead.
        // An object comes before all others that its key is a prefix of.
        Aws::S3::Model::ListObjectsV2Request listRequest;
        listRequest.WithBucket(getFolder()).WithPrefix(path).WithMaxKeys(1);

        auto listOutcome = m_s3_client->ListObjectsV2(listRequest);
        if (!listOutcome.IsSuccess()) {
            std::cerr << "Error: cannot check whether '" << path << "' already exists: "
                      << listOutcome.GetError().GetMessage() << std::endl;
            return false;
        }

        const auto &objects = listOutcome.GetResult().GetContents();
        exists = !objects.empty() && objects.front().GetKey() == path;
    } else if (outcome.GetError().GetResponseCode() != Aws::Http::HttpResponseCode::NOT_FOUND) {
        // An answer to a HEAD request has no text to report, only its status
        const auto &err = outcome.GetError();
        std::cerr << "Error: cannot check whether '" << path << "' already exists: "
                  << (err.GetResponseCode() == Aws::Http::HttpResponseCode::REQUEST_NOT_MADE
                          ? std::string(err.GetMessage())
                          : "HTTP status " + std::to_string(static_cast<int>(err.GetResponseCode())))
                  << std::endl;
        return false;
    }

    if (exists) {
        std::cerr << "File '" << path << "' already exists!\n";
    }
    return !exists;
}

bool Abr::S3BackupManager::listBackups(const std::string &path, std::vector<std::string> &backups)
{
    Aws::String continuationToken;
    Aws::Vector<Aws::S3::Model::Object> allObjects;
    Aws::S3::Model::ListObjectsV2Request request;

    request.WithBucket(m_folder).WithPrefix(path);

    do {
        if (!continuationToken.empty()) {
            request.SetContinuationToken(continuationToken);
        }

        auto outcome = m_s3_client->ListObjectsV2(request);

        if (!outcome.IsSuccess()) {
            std::cerr << "Error: listObjects: " << outcome.GetError().GetMessage() << std::endl;
            return false;
        }
        
        Aws::Vector<Aws::S3::Model::Object> objects = outcome.GetResult().GetContents();

        allObjects.insert(allObjects.end(), objects.begin(), objects.end());
        continuationToken = outcome.GetResult().GetNextContinuationToken();

    } while (!continuationToken.empty());

    std::string ext = Abr::INDEX_FILE_EXT;
    std::string prefix = path;
    if (!prefix.empty() && prefix.back() != '/') {
        prefix.push_back('/');
    }

    for (const auto &object: allObjects) {
        const std::string key = object.GetKey();
        if (key.rfind(ext) != key.length() - ext.length()) {
            continue; // skip non index files
        }

        std::string name = key;
        if (!prefix.empty() && name.rfind(prefix, 0) == 0) {
            name.erase(0, prefix.length());
        }

        if (name.find('/') != std::string::npos) {
            continue;
        }

        name.erase(name.length() - ext.length());
        if (!name.empty()) {
            backups.push_back(name);
        }
    }

    return true;
}

bool Abr::S3BackupManager::createBackup(const std::string &path, const std::string &name,
    const BackupInfo& info, std::shared_ptr<IBackup> &pBackup, const std::string encryptionKey)
{
    if (info.formatVersion == INDEX_FILE_VERSION_2) {
        // The moment the hold ends is fixed now, as for a backup of version 1, and is the same for the index and for
        // every block the backup names
        ObjectLockRetention held;
        std::string why;
        if (!resolveBackupRetention(getFolderInfo(), info, held, why)) {
            std::cerr << "S3 bucket '" << getFolder() << "' " << why << "." << std::endl;
            return false;
        }
        BackupInfo heldInfo = info;
        heldInfo.m_immutabilityDays = 0;
        heldInfo.m_immutabilityUntil =
            held.m_mode == ImmutabilityMode::NONE ? 0 : held.m_retainUntil.Millis() / 1000;

        auto blocks = std::make_shared<BlockBackup>(shared_from_this(), *m_io, *m_stores);
        if (!blocks->create(path, name, heldInfo, encryptionKey)) {
            return false;
        }
        pBackup = blocks;
        return true;
    }

    ObjectLockRetention retention;
    std::string reason;

    if (!resolveBackupRetention(getFolderInfo(), info, retention, reason)) {
        std::cerr << "S3 bucket '" << getFolder() << "' " << reason << "." << std::endl;
        return false;
    }

    std::shared_ptr<S3BackupManager> self = shared_from_this();
    auto backup = std::make_shared<S3Backup>(self, retention);

    if (!backup->create(path, name, info, encryptionKey)) {
        std::cerr << "Failed to create backup " << name << " in " << path << std::endl;
        return false;
    }

    pBackup = backup;

    return true;
}

bool Abr::S3BackupManager::openBackup(const std::string &path, const std::string &name,
     std::shared_ptr<IRestore> &pRestore, const std::string decryptionKey)
{
    std::shared_ptr<S3BackupManager> self = shared_from_this();
    auto backup = std::make_shared<S3Restore>(self);
    std::shared_ptr<BlockRestore> blocks;

    if (!backup->open(path, name, decryptionKey)) {
        if (backup->isVersion2()) {
            blocks = std::make_shared<BlockRestore>(self, *m_io, *m_stores);
        }
        if (!blocks || !blocks->open(path, name, decryptionKey)) {
            std::cerr << "Failed to open backup " << name << " in " << path << std::endl;
            return false;
        }
    }

    // A backup keeps no record of its own retention, so it is read back from the
    // storage. The index file stands for the backup: it is written with the same
    // Object Lock headers as the rest of it, and without it the backup cannot be
    // restored at all.
    ImmutabilityMode mode = ImmutabilityMode::NONE;
    int days = 0;
    int64_t until = 0;

    readBackupRetention(join_backup_path(path, name) + Abr::INDEX_FILE_EXT, mode, days, &until);
    if (blocks) {
        blocks->setImmutability(mode, days, until);
        pRestore = blocks;
        return true;
    }
    backup->setImmutability(mode, days, until);

    pRestore = backup;
    
    return true;
}

bool Abr::S3BackupManager::readBackupInfo(const std::string &path, const std::string &name, BackupInfo &info)
{
    S3Restore backup(shared_from_this());

    if (backup.readInfo(path, name)) {
        info = backup.getInfo();
    } else {
        BlockRestore blocks(shared_from_this(), *m_io, *m_stores);
        if (!backup.isVersion2() || !blocks.readInfo(path, name)) {
            return false;
        }
        info = blocks.getInfo();
    }

    // The index object stands for the backup here too, as when a backup is opened
    readBackupRetention(join_backup_path(path, name) + Abr::INDEX_FILE_EXT, info.m_immutabilityMode,
                        info.m_immutabilityDays, &info.m_immutabilityUntil);

    return true;
}

bool Abr::S3BackupManager::readIndexDigest(const std::string &path, const std::string &name, std::string &digest)
{
    std::string found;
    if (!S3Restore(shared_from_this()).readIndexDigest(path, name, found)) {
        return false;
    }

    // A proxy may answer every request with a page of its own, whose digest says nothing about the index.
    // It gives itself away by having an object that nobody stored.
    Aws::S3::Model::HeadObjectRequest request;
    request.SetBucket(getFolder());
    request.SetKey(join_backup_path(path, name) + Abr::INDEX_FILE_EXT + ".no-such-object");
    if (m_s3_client->HeadObject(request).IsSuccess()) {
        std::cerr << "The storage has every object it is asked for, so what it gave out as the index is not one"
                  << std::endl;
        return false;
    }

    digest = found;
    return true;
}

bool Abr::S3BackupManager::loadMetaData(const std::string &path, const std::string &name, std::ostream &metaData)
{
    // The same key deleteBackup() and the retention of a backup use, also at the top of the bucket
    std::string fullPath = join_backup_path(path, name) + Abr::META_FILE_EXT;

    Aws::S3::Model::GetObjectRequest request;
    request.SetBucket(getFolder());
    request.SetKey(fullPath);
    
    // The SDK's own response stream, new for each of its attempts, so that an attempt that failed midway leaves
    // nothing behind in metaData.
    auto outcome = m_s3_client->GetObject(request);

    if (!outcome.IsSuccess()) {
        std::cerr << "Error Getting object: " << outcome.GetError().GetMessage() << std::endl;
        return false;
    }

    auto& body = outcome.GetResult().GetBody();
    const auto written = std::copy(std::istreambuf_iterator<char>(body), std::istreambuf_iterator<char>(),
                                   std::ostreambuf_iterator<char>(metaData));
    if (written.failed()) {
        std::cerr << "Error: failed to write the metadata of '" << fullPath << "'" << std::endl;
        return false;
    }
    return true;
}

bool Abr::S3BackupManager::saveMetaData(const std::string &path, const std::string &name, std::istream &metaData)
{
    std::string fullPath = join_backup_path(path, name) + Abr::META_FILE_EXT;

    Aws::S3::Model::PutObjectRequest request;
    request.SetBucket(getFolder());
    request.SetKey(fullPath);

    // S3 wants the length of the body up front, which a pipe such as standard input cannot give, so the blob
    // is read into memory first. Metadata is small next to the backups it describes.
    auto dataStream = Aws::MakeShared<Aws::StringStream>("PutObjectMetaDataStream");
    *dataStream << metaData.rdbuf();
    if (metaData.bad()) {
        std::cerr << "Error: the metadata for '" << fullPath << "' could not be read" << std::endl;
        return false;
    }
    dataStream->clear();
    dataStream->seekg(0, std::ios::end);
    const auto length = static_cast<long long>(dataStream->tellg());
    dataStream->seekg(0, std::ios::beg);
    request.SetContentLength(length);
    request.SetBody(dataStream);

    auto outcome = m_s3_client->PutObject(request);

    if (!outcome.IsSuccess()) {
        std::cerr << "Error: putObject: " << outcome.GetError().GetMessage() << std::endl;
        return false;
    }

    return true;
}

bool Abr::S3BackupManager::listNames(const std::string &path, bool recursive, std::vector<StoredName> &names)
{
    std::string prefix = path;
    while (!prefix.empty() && prefix.back() == '/') {
        prefix.pop_back();
    }
    if (!prefix.empty()) {
        prefix.push_back('/');
    }

    Aws::S3::Model::ListObjectsV2Request request;
    request.WithBucket(m_folder).WithPrefix(prefix);
    if (!recursive) {
        // The keys of subfolders come back as common prefixes, which are not listed
        request.SetDelimiter("/");
    }

    const std::string indexExt = Abr::INDEX_FILE_EXT;
    const std::string metaExt = Abr::META_FILE_EXT;
    const std::string blocksFolder = std::string("/") + Abr::BLOCKS_FOLDER + "/";
    std::map<std::string, StoredName> found;
    Aws::String continuationToken;
    bool listOn = false;

    do {
        if (!continuationToken.empty()) {
            request.SetContinuationToken(continuationToken);
        }

        auto outcome = m_s3_client->ListObjectsV2(request);
        if (!outcome.IsSuccess()) {
            std::cerr << "Error: listObjects: " << outcome.GetError().GetMessage() << std::endl;
            return false;
        }

        // A block store may hold millions of objects, and none of them is a name to list. The listing goes on behind
        // it: the keys of a folder ".blocks/" all come before ".blocks0", since '0' follows '/'.
        std::string behindStore;

        for (const auto &object : outcome.GetResult().GetContents()) {
            std::string key = object.GetKey();
            if (key.compare(0, prefix.length(), prefix) != 0) {
                continue;
            }
            key.erase(0, prefix.length());

            const size_t inside = ("/" + key).find(blocksFolder);
            if (recursive && inside != std::string::npos) {
                behindStore = prefix + key.substr(0, inside + blocksFolder.length() - 2) + "0";
                break;
            }

            bool index = false;
            bool meta = false;
            if (key.length() > indexExt.length() &&
                key.compare(key.length() - indexExt.length(), indexExt.length(), indexExt) == 0) {
                index = true;
                key.erase(key.length() - indexExt.length());
            } else if (key.length() > metaExt.length() &&
                       key.compare(key.length() - metaExt.length(), metaExt.length(), metaExt) == 0) {
                meta = true;
                key.erase(key.length() - metaExt.length());
            } else {
                continue;
            }
            if (key.empty() || key.back() == '/' || (!recursive && key.find('/') != std::string::npos)) {
                continue;
            }

            StoredName &stored = found[key];
            stored.name = key;
            stored.backup = stored.backup || index;
            stored.metadata = stored.metadata || meta;
        }

        continuationToken = outcome.GetResult().GetNextContinuationToken();
        if (!behindStore.empty()) {
            request = Aws::S3::Model::ListObjectsV2Request();
            request.WithBucket(m_folder).WithPrefix(prefix).WithStartAfter(behindStore);
            continuationToken.clear();
            listOn = true;
        } else {
            listOn = !continuationToken.empty();
        }
    } while (listOn);

    for (auto &item : found) {
        names.push_back(item.second);
    }
    return true;
}

Abr::MetaDataPresence Abr::S3BackupManager::metaDataPresence(const std::string &path, const std::string &name)
{
    Aws::S3::Model::HeadObjectRequest request;
    request.SetBucket(getFolder());
    request.SetKey(join_backup_path(path, name) + Abr::META_FILE_EXT);

    auto outcome = m_s3_client->HeadObject(request);
    if (outcome.IsSuccess()) {
        return MetaDataPresence::PRESENT;
    }
    if (outcome.GetError().GetResponseCode() == Aws::Http::HttpResponseCode::NOT_FOUND) {
        return MetaDataPresence::ABSENT;
    }
    return MetaDataPresence::UNKNOWN;
}

bool Abr::S3BackupManager::deleteFile(const std::string &path, std::string *pVersionId)
{
    if (pVersionId) {
        pVersionId->clear();
    }

    Aws::String versionId;
    Aws::S3::Model::HeadObjectRequest request;
    request.SetBucket(m_folder);
    request.SetKey(path);
    
    auto outcome = m_s3_client->HeadObject(request);

    if (outcome.IsSuccess()) {
        // Object exists, get its version id if versioning is enabled
        versionId = outcome.GetResult().GetVersionId();
        if (pVersionId) {
            *pVersionId = versionId;
        }
    } else {
        auto err = outcome.GetError();
        if (err.GetResponseCode() == Aws::Http::HttpResponseCode::NOT_FOUND) {
            // Object does not exist, consider it deleted
            return true;
        } else {
            std::cerr << "Error: headObject: " << err.GetExceptionName() << ": " << err.GetMessage() << std::endl;
            return false;
        }
    }

    Aws::S3::Model::DeleteObjectRequest drequest;
    drequest.WithBucket(m_folder);
    drequest.WithKey(path);
    if (!versionId.empty()) {
        drequest.SetVersionId(versionId);
    }

    auto doutcome = m_s3_client->DeleteObject(drequest);
    if (doutcome.IsSuccess()) {
        return true;
    }

    auto err = doutcome.GetError();
    if (err.GetResponseCode() == Aws::Http::HttpResponseCode::NOT_FOUND) {
        return true;
    }

    std::cerr << "Error: deleteObject: " << err.GetExceptionName() << ": " << err.GetMessage() << std::endl;
    return false;
}

bool Abr::S3BackupManager::deleteFileWithVersions(const std::string &path)
{
    std::string previous;

    while (true) {
        std::string versionId;
        if (!deleteFile(path, &versionId)) {
            return false;
        }
        if (versionId.empty()) {
            return true;
        }
        // Asking again would never end with a storage that keeps what it says it deleted
        if (versionId == previous) {
            std::cerr << "Error: version " << versionId << " of '" << path << "' is still there after its deletion"
                      << std::endl;
            return false;
        }
        previous = versionId;
    }
}

bool Abr::S3BackupManager::deleteBackup(const std::string &path, const std::string &name)
{
    std::string baseName = join_backup_path(path, name);

    // The index goes first, and the rest only after it: without its index a backup is no longer listed, so a removal
    // that stops halfway, or one that Object Lock refuses, never leaves one that opens and fails at its first read.
    if (!deleteFileWithVersions(baseName + Abr::INDEX_FILE_EXT)) {
        return false;
    }

    // Metadata may be saved again under the same name, so a versioned bucket can hold several versions of it
    bool dataDeleted = deleteFileWithVersions(baseName + Abr::DATA_FILE_EXT);
    bool metaDataDeleted = deleteFileWithVersions(baseName + Abr::META_FILE_EXT);

    // A run that died mid upload leaves a multipart upload of the data object
    // pending. Its parts are stored and billed while the object itself does not
    // exist yet, so deleting the keys alone would leave that partial data behind
    // with nothing left to reach it by.
    bool uploadsAborted = abortPendingUploads(baseName + Abr::DATA_FILE_EXT);

    return dataDeleted && metaDataDeleted && uploadsAborted;
}

//
// What the storage is told to hold one object under from now on.
//
Abr::RetentionOutcome Abr::S3BackupManager::putObjectRetention(const std::string &key, const ObjectLockRetention &retention)
{
    Aws::S3::Model::ObjectLockRetention lock;
    lock.SetMode(retention.m_mode == ImmutabilityMode::COMPLIANCE
            ? Aws::S3::Model::ObjectLockRetentionMode::COMPLIANCE
            : Aws::S3::Model::ObjectLockRetentionMode::GOVERNANCE);
    lock.SetRetainUntilDate(retention.m_retainUntil);

    Aws::S3::Model::PutObjectRetentionRequest request;
    request.SetBucket(m_folder);
    request.SetKey(key);
    request.SetRetention(lock);

    auto outcome = m_s3_client->PutObjectRetention(request);

    if (outcome.IsSuccess()) {
        return RetentionOutcome::HELD;
    }

    // Asking for the object first would not do: a failed HEAD read as "not there" would leave a real
    // backup unprotected without a word, so only the storage's own answer to the request itself counts.
    auto err = outcome.GetError();
    if (err.GetResponseCode() == Aws::Http::HttpResponseCode::NOT_FOUND) {
        return RetentionOutcome::MISSING;
    }

    // What a target refuses here is its own rule to state -- a compliance
    // period may only ever be extended, and a governance one may not be
    // shortened without the permission to bypass it -- so the refusal is
    // reported as it was given rather than guessed at beforehand.
    std::cerr << "Error: putObjectRetention: '" << key << "': "
              << err.GetExceptionName() << ": " << err.GetMessage() << std::endl;
    return RetentionOutcome::FAILED;
}

bool Abr::S3BackupManager::updateRetention(const std::string &path, const std::string &name,
                                           ImmutabilityMode mode, int days)
{
    // Lifting a retention is not a thing Object Lock does: a held object stays
    // held until its date, and PutObjectRetention has no way to say "none".
    if (mode == ImmutabilityMode::NONE) {
        std::cerr << "Error: a stored backup cannot be released from immutability" << std::endl;
        return false;
    }

    ObjectLockRetention retention;
    std::string reason;

    if (!resolveRetention(getFolderInfo(), mode, days, retention, reason)) {
        std::cerr << "Error: '" << m_folder << "' " << reason << std::endl;
        return false;
    }

    return putBackupRetention(path, name, retention);
}

bool Abr::S3BackupManager::updateRetentionUntil(const std::string &path, const std::string &name,
                                                ImmutabilityMode mode, int64_t retainUntil)
{
    if (mode == ImmutabilityMode::NONE) {
        std::cerr << "Error: a stored backup cannot be released from immutability" << std::endl;
        return false;
    }

    ObjectLockRetention retention;
    std::string reason;

    if (!resolveRetentionUntil(getFolderInfo(), mode, Aws::Utils::DateTime(retainUntil * 1000),
                               Aws::Utils::DateTime::Now(), retention, reason)) {
        std::cerr << "Error: '" << m_folder << "' " << reason << std::endl;
        return false;
    }

    return putBackupRetention(path, name, retention);
}

bool Abr::S3BackupManager::putBackupRetention(const std::string &path, const std::string &name,
                                              const ObjectLockRetention &retention)
{
    const std::string baseName = join_backup_path(path, name);

    // A backup of format version 2 has its data in blocks that other backups name as well. Each of them is held at
    // least as long as this backup, and never for less than it was: a hold of a block is only moved forward.
    // The blocks come first, so that a held index never stands for blocks that are not.
    bool blocksHeld = false;
    {
        BlockRestore blocks(shared_from_this(), *m_io, *m_stores);
        std::string problem;
        if (blocks.open(path, name, "", problem)) {
            BlockHold hold;
            hold.mode = retention.m_mode;
            hold.until = retention.m_retainUntil.Millis() / 1000;
            const auto store = m_io->openBlockStore(blocks.getInfo().store, "");
            const std::vector<BlockRecord> &records = blocks.records();
            std::string error;
            if (!forEach(records.size(), 8, m_params.m_stopRequested, [&](size_t i, std::string &why) {
                    if (records[i].zeros()) {
                        return true;
                    }
                    BlockName block;
                    std::copy(std::begin(records[i].name), std::end(records[i].name), block.begin());
                    return store->holdBlock(block, hold, why);
                }, error)) {
                std::cerr << "Error: '" << join_backup_path(m_folder, baseName) << "' has a block that cannot be held: "
                          << error << std::endl;
                return false;
            }
            if (m_params.m_stopRequested && m_params.m_stopRequested()) {
                return false;
            }
            blocksHeld = true;
        }
    }

    // Every object the backup is made of has to end up under the same
    // retention: one left on a shorter period would let the backup be taken
    // apart before the period the others are held for is out.
    const RetentionOutcome index = putObjectRetention(baseName + Abr::INDEX_FILE_EXT, retention);

    // Without an index there is no backup to hold. A data object left there by a run that died before
    // its index was written is not one either, and holding it would only keep the leftover from being
    // cleaned up.
    const RetentionOutcome data = index == RetentionOutcome::MISSING ? RetentionOutcome::MISSING
        : blocksHeld                                                 ? RetentionOutcome::HELD
        : putObjectRetention(baseName + Abr::DATA_FILE_EXT, retention);

    // The metadata blob is written by a command of its own, so a backup that
    // was never given one has nothing to hold under that key.
    const RetentionOutcome meta = putObjectRetention(baseName + Abr::META_FILE_EXT, retention);

    std::string reason;
    if (!honoursBackupRetention(index, data, meta, reason)) {
        if (!reason.empty()) {
            std::cerr << "Error: '" << join_backup_path(m_folder, baseName) << "' " << reason << std::endl;
        }
        return false;
    }
    return true;
}

bool Abr::S3BackupManager::honoursBackupRetention(RetentionOutcome index, RetentionOutcome data,
                                                  RetentionOutcome meta, std::string &reason)
{
    reason.clear();

    if (index == RetentionOutcome::MISSING) {
        if (meta == RetentionOutcome::MISSING) {
            reason = "holds neither a backup nor metadata";
            return false;
        }
        return meta == RetentionOutcome::HELD;
    }

    if (data == RetentionOutcome::MISSING) {
        reason = "has an index but no data, so it is not a backup that can be restored";
        return false;
    }

    return index == RetentionOutcome::HELD && data == RetentionOutcome::HELD && meta != RetentionOutcome::FAILED;
}

bool Abr::S3BackupManager::abortPendingUploads(const std::string &key)
{
    Aws::S3::Model::ListMultipartUploadsRequest request;
    request.WithBucket(m_folder).WithPrefix(key);

    bool ok = true;
    bool truncated = false;

    do {
        auto outcome = m_s3_client->ListMultipartUploads(request);
        if (!outcome.IsSuccess()) {
            // Not every S3 compatible server offers this listing. The objects of
            // the backup are deleted either way, so this is reported but does not
            // turn the deletion into a failure.
            std::cerr << "Warning: cannot check '" << key << "' for pending multipart uploads: "
                      << outcome.GetError().GetMessage() << std::endl;
            return true;
        }

        const auto &result = outcome.GetResult();

        for (const auto &upload : result.GetUploads()) {
            // The prefix also matches the uploads of longer names, only this key's
            // own uploads may be aborted.
            if (upload.GetKey() != Aws::String(key.c_str())) {
                continue;
            }

            Aws::S3::Model::AbortMultipartUploadRequest abortRequest;
            abortRequest.WithBucket(m_folder).WithKey(upload.GetKey()).WithUploadId(upload.GetUploadId());

            auto abortOutcome = m_s3_client->AbortMultipartUpload(abortRequest);
            if (!abortOutcome.IsSuccess()) {
                std::cerr << "Error aborting multipart upload of '" << upload.GetKey() << "': "
                          << abortOutcome.GetError().GetMessage() << std::endl;
                ok = false;
            }
        }

        truncated = result.GetIsTruncated();
        if (truncated) {
            request.SetKeyMarker(result.GetNextKeyMarker());
            request.SetUploadIdMarker(result.GetNextUploadIdMarker());
        }
    } while (truncated);

    return ok;
}

///////

class S3FileHandle 
{
public:
    S3FileHandle(const std::string &filename, bool partialWrite)
        : m_filename(filename)
        , m_isMultiPart(partialWrite)
    {}

    std::string m_filename;
    bool m_isMultiPart;

    Aws::String m_uploadID;
    bool m_checksums = false; // the storage was asked to keep a CRC32C of the whole object
    bool m_partsConfirmed = true; // it said of every part so far that it took the checksum

    int m_nextPartNumber = 1;

    Aws::Vector<Aws::S3::Model::CompletedPart> m_parts;
};

// A checksum as S3 writes it: its 4 bytes from the highest to the lowest, in Base64
static Aws::String checksumText(uint32_t crc)
{
    const unsigned char bytes[] = { static_cast<unsigned char>(crc >> 24), static_cast<unsigned char>(crc >> 16),
                                    static_cast<unsigned char>(crc >> 8), static_cast<unsigned char>(crc) };
    return Aws::Utils::HashingUtils::Base64Encode(Aws::Utils::ByteBuffer(bytes, sizeof(bytes)));
}

// Whether an answer says that the storage does not take the request as it is, and not that it is busy or denies access
static bool refusesRequest(Aws::Http::HttpResponseCode status)
{
    return status == Aws::Http::HttpResponseCode::BAD_REQUEST
        || status == Aws::Http::HttpResponseCode::NOT_IMPLEMENTED;
}

Handle Abr::S3Backup::createFile(const std::string &fullName, bool partialWrite)
{
    S3FileHandle *pFile = new S3FileHandle(fullName, partialWrite);
    if (!pFile) {
        std::cerr << "Failed to create file '" << fullName << "'!\n";
        return nullptr;
    }

    if (!static_cast<S3BackupManager*>(&*m_pManager)->isFreeName(fullName)) {
        delete pFile;
        return nullptr;
    }

    if (partialWrite) {
        auto pClient = static_cast<S3BackupManager*>(&*m_pManager)->getS3Client();

        Aws::S3::Model::CreateMultipartUploadRequest request;
        request.SetBucket(m_pManager->getFolder());
        request.SetKey(pFile->m_filename);
        S3BackupManager::applyRetention(m_retention, request);

        // The storage checks each part against its checksum, and joins them to the one of the whole object, which a
        // later check compares with the index.
        // It does not keep them for every upload, so it is asked for them here.
        request.SetChecksumAlgorithm(Aws::S3::Model::ChecksumAlgorithm::CRC32C);
        request.SetChecksumType(Aws::S3::Model::ChecksumType::FULL_OBJECT);
        pFile->m_checksums = true;

        auto outcome = pClient->CreateMultipartUpload(request);

        // A storage that does not know them mostly ignores them, and may also refuse the request
        if (!outcome.IsSuccess() && refusesRequest(outcome.GetError().GetResponseCode())) {
            Aws::S3::Model::CreateMultipartUploadRequest plainRequest;
            plainRequest.SetBucket(m_pManager->getFolder());
            plainRequest.SetKey(pFile->m_filename);
            S3BackupManager::applyRetention(m_retention, plainRequest);
            pFile->m_checksums = false;
            outcome = pClient->CreateMultipartUpload(plainRequest);
        }

        if (outcome.IsSuccess()) {
            pFile->m_uploadID = outcome.GetResult().GetUploadId();
        } else {
            std::cerr << "Error creating multipart upload: '" << pFile->m_filename << "': " << outcome.GetError().GetMessage() << std::endl;
            delete pFile;
            return nullptr;
        }
    }

    return pFile;
}

bool Abr::S3Backup::create(const std::string &path, const std::string &name,
     const Abr::BackupInfo &info, const std::string encryptionKey)
{
    // Refused before anything is uploaded: such a backup could fail at its last part, after days of transfer.
    if (info.sectorSize && (info.sectors > S3PartPlan::largestDisk() / info.sectorSize
                            || !S3PartPlan::make(info.sectors * info.sectorSize, m_partPlan))) {
        std::cerr << "The disk is too large for a backup in S3 storage: its data file is one upload of at most "
                  << S3PartPlan::kMaxParts << " parts of 5 GiB, which holds a disk of up to "
                  << S3PartPlan::largestDisk() / (S3PartPlan::kMiB * 1024 * 1024) << " TiB" << std::endl;
        return false;
    }
    setPartSize(1);

    return Abr::BackupCore::create(path, name, info, encryptionKey);
}

bool Abr::S3Backup::writeFile(Handle hFile, void *pDataBuf, uint64_t dataLength)
{
    S3FileHandle *pFile = static_cast<S3FileHandle*>(hFile);
    auto pManager = static_cast<S3BackupManager*>(&*m_pManager);
    auto pClient = pManager->getS3Client();
    std::chrono::milliseconds waited{0};

    // Sends a request with the data. It reads straight from the caller's buffer, which may be gigabytes large, and from
    // its start in each attempt.
    const auto send = [&](auto request, auto &outcome, auto &&put) {
        return pManager->getRetry().run([&] {
            Aws::Utils::Stream::PreallocatedStreamBuf streambuf(static_cast<unsigned char*>(pDataBuf), dataLength);
            auto attempt = request;
            attempt.SetBody(Aws::MakeShared<Aws::IOStream>("PutObjectBuffer", &streambuf));
            outcome = put(attempt);
            return attemptResult(outcome);
        }, nullptr, &waited) == AttemptResult::Done;
    };

    if (pFile->m_isMultiPart) {
        if (pFile->m_nextPartNumber > S3PartPlan::kMaxParts) {
            std::cerr << "Error: the data of '" << pFile->m_filename << "' does not fit into the "
                      << S3PartPlan::kMaxParts << " parts S3 takes in one upload" << std::endl;
            return false;
        }

        // It's a large multipart file
        Aws::S3::Model::UploadPartRequest request;
        request.SetBucket(m_pManager->getFolder());
        request.SetKey(pFile->m_filename);
        request.SetUploadId(pFile->m_uploadID);
        request.SetPartNumber(pFile->m_nextPartNumber++);
        if (pFile->m_checksums) {
            // The SDK calculates it while it sends the part
            request.SetChecksumAlgorithm(Aws::S3::Model::ChecksumAlgorithm::CRC32C);
        }

        Aws::S3::Model::UploadPartOutcome outcome;
        if (!send(request, outcome, [&](const auto &attempt) { return pClient->UploadPart(attempt); })) {
            std::cerr << "Error: uploadPart: " << outcome.GetError().GetMessage() << triedFor(waited) << std::endl;
            return false;
        }

        Aws::S3::Model::CompletedPart part;
        part.SetPartNumber(request.GetPartNumber());
        part.SetETag(outcome.GetResult().GetETag());
        if (pFile->m_checksums) {
            const uint32_t crc = crc32c::Crc32c(static_cast<const uint8_t*>(pDataBuf), dataLength);
            part.SetChecksumCRC32C(checksumText(crc));
            pFile->m_partsConfirmed = pFile->m_partsConfirmed && !outcome.GetResult().GetChecksumCRC32C().empty();
        }
        pFile->m_parts.push_back(part);

        setPartSize(pFile->m_nextPartNumber);
    } else {
        // It's a single part write file
        Aws::S3::Model::PutObjectRequest request;
        request.SetBucket(m_pManager->getFolder());
        request.SetKey(pFile->m_filename);
        S3BackupManager::applyRetention(m_retention, request);

        Aws::S3::Model::PutObjectOutcome outcome;
        if (!send(request, outcome, [&](const auto &attempt) { return pClient->PutObject(attempt); })) {
            std::cerr << "Error: putObject: " << outcome.GetError().GetMessage() << triedFor(waited) << std::endl;
            return false;
        }
    }

    return true;
}

bool Abr::S3Backup::closeFile(Handle hFile, bool bDelete)
{
    S3FileHandle *pFile = static_cast<S3FileHandle*>(hFile);

    if (!pFile) {
        return true;
    }

    auto pClient = static_cast<S3BackupManager*>(&*m_pManager)->getS3Client();

    if (bDelete) {
        if (pFile->m_isMultiPart) {
            Aws::S3::Model::AbortMultipartUploadRequest request;
            request.SetBucket(m_pManager->getFolder());
            request.SetKey(pFile->m_filename);
            request.SetUploadId(pFile->m_uploadID);

            auto outcome = pClient->AbortMultipartUpload(request);

            if (!outcome.IsSuccess()) {
                std::cerr << "Error aborting multipart upload: " << outcome.GetError().GetMessage() << std::endl;
                delete pFile;
                return false;
            }
        } else {
            if (!static_cast<S3BackupManager*>(&*m_pManager)->deleteFile(pFile->m_filename)) {
                std::cerr << "Error deleting file: " << pFile->m_filename << std::endl;
                delete pFile;
                return false;
            }
        }

        delete pFile;
        return true;
    }

    RequestRetry &retry = static_cast<S3BackupManager*>(&*m_pManager)->getRetry();
    bool ok = true;
    if (pFile->m_isMultiPart && pFile->m_parts.empty()) {
        // Nothing was ever written to this data file: the image held no data at
        // all, or a no-change incremental found nothing to store. S3 refuses to
        // complete an upload without a single part, so the upload is released
        // and the empty data file is written as a plain object instead. A backup
        // that stored nothing is a backup like any other, and every one of them
        // has a data file that opens.
        Aws::S3::Model::AbortMultipartUploadRequest abortRequest;
        abortRequest.SetBucket(m_pManager->getFolder());
        abortRequest.SetKey(pFile->m_filename);
        abortRequest.SetUploadId(pFile->m_uploadID);

        auto abortOutcome = pClient->AbortMultipartUpload(abortRequest);

        if (!abortOutcome.IsSuccess()) {
            // The upload holds no part, so nothing of it is stored or billed, and
            // whatever is left of it is released by the next deleteBackup(). The
            // object written below is what the backup is made of, so a failure to
            // tidy up here must not turn it into a failed backup.
            std::cerr << "Warning: the empty data upload of '" << pFile->m_filename
                      << "' stays pending until the backup is deleted: "
                      << abortOutcome.GetError().GetMessage() << std::endl;
        }

        Aws::S3::Model::PutObjectRequest request;
        request.SetBucket(m_pManager->getFolder());
        request.SetKey(pFile->m_filename);
        request.SetBody(Aws::MakeShared<Aws::StringStream>("PutObjectEmptyBuffer",
                std::stringstream::in | std::stringstream::out | std::stringstream::binary));
        S3BackupManager::applyRetention(m_retention, request);

        Aws::S3::Model::PutObjectOutcome outcome;
        std::chrono::milliseconds waited{0};
        retry.run([&] {
            outcome = pClient->PutObject(request);
            return attemptResult(outcome);
        }, nullptr, &waited);

        if (!outcome.IsSuccess()) {
            std::cerr << "Error: putObject: " << outcome.GetError().GetMessage() << triedFor(waited) << std::endl;
            ok = false;
        }
    } else if (pFile->m_isMultiPart) {
        Aws::S3::Model::CompletedMultipartUpload completedMultipartUpload;
        completedMultipartUpload.SetParts(pFile->m_parts);

        Aws::S3::Model::CompleteMultipartUploadRequest request;
        request.SetBucket(m_pManager->getFolder());
        request.SetKey(pFile->m_filename);
        request.SetUploadId(pFile->m_uploadID);
        request.SetMultipartUpload(completedMultipartUpload);

        // The last request of an upload that may have taken hours, so it waits for a busy storage as the parts do
        std::chrono::milliseconds waited{0};
        const auto complete = [&] {
            Aws::S3::Model::CompleteMultipartUploadOutcome result;
            retry.run([&] {
                result = pClient->CompleteMultipartUpload(request);
                return attemptResult(result);
            }, nullptr, &waited);
            return result;
        };
        auto outcome = complete();

        // A storage that took the checksums of the parts wants them named here, and Garage 1 does so without having
        // said that it took them. Any other storage is expected to pass over them. One that refuses the request for
        // them gets it without.
        if (!outcome.IsSuccess() && pFile->m_checksums && !pFile->m_partsConfirmed
            && refusesRequest(outcome.GetError().GetResponseCode())) {
            for (auto &part : pFile->m_parts) {
                part = Aws::S3::Model::CompletedPart().WithPartNumber(part.GetPartNumber()).WithETag(part.GetETag());
            }
            completedMultipartUpload.SetParts(pFile->m_parts);
            request.SetMultipartUpload(completedMultipartUpload);
            auto second = complete();
            if (second.IsSuccess()) {
                outcome = std::move(second);
            }
        }

        if (!outcome.IsSuccess()) {
            // A failed completion leaves the object absent or truncated. Return
            // failure so the backup is reported as failed instead of silently
            // recording an unrestorable backup as successful.
            std::cerr << "Error completing multipart upload: " << outcome.GetError().GetMessage() << triedFor(waited)
                      << std::endl;
            ok = false;

            // The upload stays pending after a failed completion, with its parts
            // stored and billed. This handle holds the only reference to it, so it
            // has to be aborted here.
            Aws::S3::Model::AbortMultipartUploadRequest abortRequest;
            abortRequest.SetBucket(m_pManager->getFolder());
            abortRequest.SetKey(pFile->m_filename);
            abortRequest.SetUploadId(pFile->m_uploadID);

            auto abortOutcome = pClient->AbortMultipartUpload(abortRequest);

            if (!abortOutcome.IsSuccess()) {
                std::cerr << "Error aborting multipart upload: " << abortOutcome.GetError().GetMessage() << std::endl;
            }
        }
    }

    delete pFile;
    return ok;
}

bool Abr::S3Backup::deleteFile(const std::string &fullName)
{
    return static_cast<S3BackupManager*>(&*m_pManager)->deleteFile(fullName);
}

Handle Abr::S3Restore::openFile(const std::string &fullName)
{
    S3FileHandle *pFile = new S3FileHandle(fullName, false);

    if (!pFile) {
        std::cerr << "Failed to open file '" << fullName << "'!\n";
        return nullptr;
    }

    return pFile;
}

bool Abr::S3Restore::readFile(Handle hFile, void *pDataBuf, uint64_t offset, uint32_t dataLength,
                              std::string &error, const std::atomic<bool> *pStop)
{
    // Nothing to read: a zero-length ranged GET would build an invalid
    // "bytes=offset-(offset-1)" request that some S3 servers answer with the
    // whole object, overflowing the caller's buffer.
    if (dataLength == 0) {
        return true;
    }

    S3FileHandle *pFile = static_cast<S3FileHandle*>(hFile);
    auto pManager = static_cast<S3BackupManager*>(&*m_pManager);
    auto pClient = pManager->getS3Client();

    Aws::S3::Model::GetObjectRequest request;
    request.SetBucket(m_pManager->getFolder());
    request.SetKey(pFile->m_filename);
    std::string range = "bytes=" + std::to_string(offset) + "-" + std::to_string(offset + dataLength - 1);
    request.SetRange(range);

    // Each attempt gets a stream of its own, and so writes from the start of the buffer, also after one that failed
    // midway.
    request.SetResponseStreamFactory([pDataBuf, dataLength]() {
        return Aws::New<ReadStream>("ReadStream", pDataBuf, dataLength);
    });

    // The SDK asks this while data arrives and while it waits, and does not try a request again that ended by it.
    if (pStop) {
        request.SetContinueRequestHandler([pStop](const Aws::Http::HttpRequest *) { return !*pStop; });
    }

    Aws::S3::Model::GetObjectOutcome outcome;
    std::chrono::milliseconds waited{0};
    const auto result = pManager->getRetry().run([&] {
        outcome = pClient->GetObject(request);
        return attemptResult(outcome);
    }, pStop, &waited);

    if (result != AttemptResult::Done) {
        error = "Error Getting object: " + outcome.GetError().GetMessage() + triedFor(waited);
        return false;
    }

    const auto received = static_cast<std::streamoff>(outcome.GetResult().GetBody().tellp());
    if (received != static_cast<std::streamoff>(dataLength)) {
        error = "Error Getting object: the storage sent " + std::to_string(received) + " bytes of '"
            + pFile->m_filename + "' at offset " + std::to_string(offset) + " in place of "
            + std::to_string(dataLength);
        return false;
    }

    return true;
}

bool Abr::S3Restore::storageIsDown()
{
    if (!static_cast<S3BackupManager*>(&*m_pManager)->getRetry().resting()) {
        return false;
    }

    // The index was read when the backup was opened, so only a storage that gives out nothing refuses it now
    S3FileHandle index(join_backup_path(m_path, m_name) + Abr::INDEX_FILE_EXT, false);
    char byte;
    std::string error;
    return !readFile(&index, &byte, 0, sizeof(byte), error, nullptr);
}

bool Abr::S3Restore::fileState(Handle hFile, StoredFileState &state, std::string &error)
{
    S3FileHandle *pFile = static_cast<S3FileHandle*>(hFile);
    auto pClient = static_cast<S3BackupManager*>(&*m_pManager)->getS3Client();

    Aws::S3::Model::HeadObjectRequest request;
    request.SetBucket(m_pManager->getFolder());
    request.SetKey(pFile->m_filename);
    request.SetChecksumMode(Aws::S3::Model::ChecksumMode::ENABLED);

    auto outcome = pClient->HeadObject(request);
    if (!outcome.IsSuccess()) {
        const auto &failure = outcome.GetError();
        if (failure.GetResponseCode() == Aws::Http::HttpResponseCode::NOT_FOUND) {
            state.exists = false;
            return true;
        }
        error = "the storage did not tell about '" + pFile->m_filename + "': " + failure.GetMessage();
        return false;
    }

    const auto &result = outcome.GetResult();
    state.size = static_cast<uint64_t>(result.GetContentLength());

    // The value is 4 bytes in 8 characters of Base64.
    // A checksum made of the parts' checksums has the number of parts after it, so it is longer.
    const auto &checksum = result.GetChecksumCRC32C();
    uint8_t bytes[6];
    if (checksum.size() == 8 && checksum.compare(6, 2, "==") == 0
        && EVP_DecodeBlock(bytes, reinterpret_cast<const uint8_t *>(checksum.data()), 8) == sizeof(bytes)) {
        state.crc32c = static_cast<uint32_t>(bytes[0]) << 24 | static_cast<uint32_t>(bytes[1]) << 16
            | static_cast<uint32_t>(bytes[2]) << 8 | static_cast<uint32_t>(bytes[3]);
        state.crcOfWholeFile = result.GetChecksumType() == Aws::S3::Model::ChecksumType::FULL_OBJECT;
    }
    return true;
}

bool Abr::S3Restore::closeFile(Handle hFile)
{
    S3FileHandle *pFile = static_cast<S3FileHandle*>(hFile);

    delete pFile;

    return true;
}

bool Abr::S3Restore::deleteFile(const std::string &fullName)
{
    return static_cast<S3BackupManager*>(&*m_pManager)->deleteFile(fullName);
}

bool Abr::S3BackupManager::createBlockStore(const BlockStoreParams &params, const std::string &key,
                                            std::string &store)
{
    std::string error;
    if (!makeBlockStore(*m_io, params, key, store, error)) {
        std::cerr << "Error: the block store cannot be made: " << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::S3BackupManager::acceptBlocks(const std::string &store, const std::string &session,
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

bool Abr::S3BackupManager::runStoreTask(const StoreTaskParams &params, const std::string &key, StoreReport &report)
{
    std::string error;
    if (!Abr::runStoreTask(shared_from_this(), *m_io, *m_stores, params, key, report, error)) {
        std::cerr << "Error: the block store '" << params.store << "': " << error << std::endl;
        return false;
    }
    return true;
}

bool Abr::S3BackupManager::mergeBackups(const std::string &path, const std::string &newest, const std::string &name,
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
