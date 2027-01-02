// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// An S3 storage in memory, for tests of S3BackupManager without a server
//
// It takes the place of the HTTP client of the AWS SDK, so the manager and the SDK run as they do in the tools.
// Only the requests these tests need are answered; any other one fails the test that sent it.
//

#pragma once

#include <gtest/gtest.h>

#include <aws/core/client/CoreErrors.h>
#include <aws/core/http/HttpClient.h>
#include <aws/core/http/HttpClientFactory.h>
#include <aws/core/http/standard/StandardHttpRequest.h>
#include <aws/core/http/standard/StandardHttpResponse.h>
#include <aws/core/utils/DateTime.h>
#include <aws/core/utils/HashingUtils.h>
#include <aws/core/utils/StringUtils.h>
#include <aws/core/utils/memory/AWSMemory.h>

#include "crc32c/crc32c.h"

#include <algorithm>
#include <iterator>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <utility>
#include <vector>

namespace ut
{
    //
    // The objects of one bucket, each with its versions from the oldest to the newest.
    // A bucket without versioning keeps one version of an object, with no ID.
    //
    class MemoryS3
    {
    public:
        static constexpr const char *BUCKET = "backups";

        using Request = Aws::Http::HttpRequest;
        using Response = Aws::Http::Standard::StandardHttpResponse;

        // The bucket keeps the earlier versions of an object that is written again
        bool versioned = false;

        // Refuses HEAD and GET requests of objects, as for credentials that may only write and list
        bool readsDenied = false;

        // How many of the next HEAD requests of a key fail, as while the storage is overloaded
        std::map<std::string, int> failingHeads;

        // How many times in a row each range of an object is refused before it is sent
        int refusalsPerRange = 0;

        // The one object whose ranges are refused, those of every object when empty
        std::string refusedKey;

        // How many of the next requests that store data are refused, parts of an upload or whole objects, and how many
        // of those that complete an upload
        int refusedPuts = 0;
        int refusedCompletions = 0;

        // What such a refused read is answered with
        Aws::Http::HttpResponseCode refusalStatus = Aws::Http::HttpResponseCode::SERVICE_UNAVAILABLE;
        std::string refusalCode = "SlowDown";

        // The page of a proxy that answers every HEAD and GET request with it, as one that wants a sign-in first
        std::string pageForAll;

        // Sends this many bytes less than a read asked for
        size_t missingBytes = 0;

        // Answers a read of a range with the whole object, as a server that does not know ranges
        bool ignoresRanges = false;

        // What the storage does with the checksums of an upload
        enum class Checksums
        {
            WHOLE_OBJECT, // checks each part and keeps the checksum of the object, as AWS, MinIO and RustFS
            WHOLE_OBJECT_UNTYPED, // the same, but does not say that the value is of the whole object, as Garage 2
            PARTS_UNTYPED, // keeps a checksum of the parts' checksums and says neither that nor that it took them,
                           // as Garage 1
            IGNORED, // takes the request and knows nothing of them
            NOT_NAMED, // knows nothing of them, and refuses to complete an upload that names them
            REFUSED // refuses an upload that asks for them
        };
        Checksums checksums = Checksums::WHOLE_OBJECT;

        // Changes one bit of the next part that arrives
        bool damagesNextPart = false;

        // Takes a write to a stored name that asks to be taken only for a free one, as Garage does
        bool ignoresIfNoneMatch = false;

        // The most keys one answer to a listing holds, and how many such requests arrived
        size_t listedAtOnce = 1000;
        int listings = 0;

        // Keeps no SHA-256 of an object that was written with one
        bool forgetsSha256 = false;

        // The clock of the storage in seconds since 1970, which a test moves on. Every version gets its time from it.
        int64_t now = 1800000000;

        // Does not tell whether the bucket keeps versions, as a storage that lacks the request
        bool hidesVersioning = false;

        // The bucket has Object Lock: a version can be held in a mode until a moment, and is not deleted before
        bool objectLock = false;

        // How many holds were put on stored objects
        int holds = 0;

        // How many copies inside the bucket and how many deletions arrived
        int copies = 0;
        int deletions = 0;

        // How many writes of whole objects arrived for each key, refused ones included
        std::map<std::string, int> puts;

        // The headers of the last write of a whole object that was taken
        Aws::Http::HeaderValueCollection lastPutHeaders;

        // Stores an object as a program would that knows nothing of checksums and metadata
        void addPlain(const std::string &key, const std::string &body)
        {
            add(key, body, false);
        }

        // The metadata of the newest version of an object, for a test that changes what the storage tells of it
        std::map<std::string, std::string> &metadata(const std::string &key)
        {
            return m_objects.at(key).back().metadata;
        }

        // Puts the body of one object in the place of another one's, with the checksum it was stored with
        void replace(const std::string &key, const std::string &by)
        {
            m_objects.at(key).back() = m_objects.at(by).back();
        }

        // The body of an object, for a test that changes what is stored
        std::string &body(const std::string &key)
        {
            return m_objects.at(key).back().body;
        }

        // Puts a delete marker on an object of a bucket with versions, which hides it
        void hide(const std::string &key)
        {
            add(key, "", true);
        }

        // Puts the newest version of an object under Object Lock, so that it cannot be deleted
        void hold(const std::string &key)
        {
            m_objects.at(key).back().held = true;
        }

        // Whether an object is there for a reader: stored, and not behind a delete marker
        bool has(const std::string &key) const
        {
            const auto object = m_objects.find(key);
            return object != m_objects.end() && !object->second.back().deleteMarker;
        }

        // The keys below a prefix that a reader finds
        std::vector<std::string> keysBelow(const std::string &prefix) const
        {
            std::vector<std::string> keys;
            for (const auto &object : m_objects) {
                if (object.first.compare(0, prefix.size(), prefix) == 0 && !object.second.back().deleteMarker) {
                    keys.push_back(object.first);
                }
            }
            return keys;
        }

        // The moment the newest version of an object is held until, 0 for one that is not held
        int64_t heldUntil(const std::string &key) const
        {
            const auto object = m_objects.find(key);
            return object == m_objects.end() ? 0 : object->second.back().lockUntil;
        }

        std::string holdMode(const std::string &key) const
        {
            const auto object = m_objects.find(key);
            return object == m_objects.end() ? "" : object->second.back().lockMode;
        }

        size_t versionsOf(const std::string &key) const
        {
            const auto object = m_objects.find(key);
            return object == m_objects.end() ? 0 : object->second.size();
        }

        // Requests may come from several threads, and are answered one after the other
        std::shared_ptr<Aws::Http::HttpResponse> answer(const std::shared_ptr<Request> &request)
        {
            std::lock_guard<std::mutex> lock(m_lock);
            using Aws::Http::HttpMethod;
            using Aws::Http::HttpResponseCode;

            auto response = Aws::MakeShared<Response>("MemoryS3", request);
            const auto query = request->GetQueryStringParameters();
            const HttpMethod method = request->GetMethod();
            const std::string bucketPath = std::string("/") + BUCKET;
            const std::string path = request->GetUri().GetPath().c_str();

            if (path == bucketPath || path == bucketPath + "/") {
                if (method == HttpMethod::HTTP_HEAD) {
                    response->SetResponseCode(HttpResponseCode::OK);
                } else if (method == HttpMethod::HTTP_GET && query.count("object-lock") && objectLock) {
                    response->SetResponseCode(HttpResponseCode::OK);
                    writeBody(*response, "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled>"
                                         "</ObjectLockConfiguration>");
                } else if (method == HttpMethod::HTTP_GET && query.count("object-lock")) {
                    fail(*response, HttpResponseCode::NOT_FOUND, "ObjectLockConfigurationNotFoundError");
                } else if (method == HttpMethod::HTTP_GET && query.count("uploads")) {
                    response->SetResponseCode(HttpResponseCode::OK);
                    writeBody(*response, "<ListMultipartUploadsResult/>");
                } else if (method == HttpMethod::HTTP_GET && query.count("versioning")) {
                    if (hidesVersioning) {
                        fail(*response, HttpResponseCode::NOT_IMPLEMENTED, "NotImplemented");
                    } else {
                        response->SetResponseCode(HttpResponseCode::OK);
                        writeBody(*response, std::string("<VersioningConfiguration>")
                                                 + (versioned ? "<Status>Enabled</Status>" : "")
                                                 + "</VersioningConfiguration>");
                    }
                } else if (method == HttpMethod::HTTP_GET && query.count("versions")) {
                    const auto value = [&](const char *name) {
                        const auto found = query.find(name);
                        return found == query.end() ? std::string() : std::string(found->second.c_str());
                    };
                    listVersions(value("prefix"), value("key-marker"), *response);
                } else if (method == HttpMethod::HTTP_GET && query.count("list-type")) {
                    const auto value = [&](const char *name) {
                        const auto found = query.find(name);
                        return found == query.end() ? std::string() : std::string(found->second.c_str());
                    };
                    // A listing that goes on starts behind the last key it gave, which is its token here
                    list(value("prefix"), std::max(value("start-after"), value("continuation-token")), *response);
                } else {
                    refuse(*request, *response);
                }
                return response;
            }

            const std::string key = path.substr(std::min(path.size(), bucketPath.size() + 1));

            if (method == HttpMethod::HTTP_PUT && refusedPuts > 0) {
                // The SDK sent the body, and has to send all of it again
                bodyOf(*request);
                --refusedPuts;
                fail(*response, HttpResponseCode::SERVICE_UNAVAILABLE, "SlowDown");
            } else if (method == HttpMethod::HTTP_POST && query.count("uploadId") && refusedCompletions > 0) {
                --refusedCompletions;
                fail(*response, HttpResponseCode::SERVICE_UNAVAILABLE, "SlowDown");
            } else if (method == HttpMethod::HTTP_PUT && query.empty() && request->HasHeader("x-amz-copy-source")) {
                copy(key, *request, *response);
            } else if (method == HttpMethod::HTTP_PUT && query.empty()) {
                put(key, *request, *response);
            } else if (method == HttpMethod::HTTP_PUT && query.count("uploadId")) {
                addPart(m_uploads[key], *request, *response);
            } else if (method == HttpMethod::HTTP_POST && query.count("uploadId")) {
                complete(key, *request, *response);
            } else if (method == HttpMethod::HTTP_POST && query.count("uploads")
                       && checksums == Checksums::REFUSED && request->HasHeader("x-amz-checksum-algorithm")) {
                fail(*response, HttpResponseCode::NOT_IMPLEMENTED, "NotImplemented");
            } else if (method == HttpMethod::HTTP_POST && query.count("uploads")) {
                // The parts of an upload come in order, and one upload of a key at a time
                m_uploads[key] = Upload();
                m_uploads[key].checksums = request->HasHeader("x-amz-checksum-algorithm")
                    && request->GetHeaderValue("x-amz-checksum-algorithm") == "CRC32C"
                    && request->GetHeaderValue("x-amz-checksum-type") == "FULL_OBJECT";
                response->SetResponseCode(HttpResponseCode::OK);
                writeBody(*response, "<InitiateMultipartUploadResult><UploadId>upload</UploadId>"
                                     "</InitiateMultipartUploadResult>");
            } else if (method == HttpMethod::HTTP_DELETE && query.count("uploadId")) {
                m_uploads.erase(key);
                response->SetResponseCode(HttpResponseCode::NO_CONTENT);
            } else if (method == HttpMethod::HTTP_HEAD && failingHeads[key] > 0) {
                --failingHeads[key];
                fail(*response, HttpResponseCode::SERVICE_UNAVAILABLE, "SlowDown");
            } else if (readsDenied && (method == HttpMethod::HTTP_GET || method == HttpMethod::HTTP_HEAD)) {
                fail(*response, HttpResponseCode::FORBIDDEN, "AccessDenied");
            } else if (!pageForAll.empty() && (method == HttpMethod::HTTP_GET || method == HttpMethod::HTTP_HEAD)) {
                answerWithPage(*request, *response);
            } else if (method == HttpMethod::HTTP_PUT && query.count("retention")) {
                putRetention(key, *request, *response);
            } else if (method == HttpMethod::HTTP_GET && query.count("retention")) {
                getRetention(key, *response);
            } else if ((method == HttpMethod::HTTP_GET || method == HttpMethod::HTTP_HEAD) && query.empty()) {
                get(key, *request, *response);
            } else if (method == HttpMethod::HTTP_GET && query.size() == 1 && query.count("versionId")) {
                get(key, *request, *response, query.find("versionId")->second.c_str());
            } else if (method == HttpMethod::HTTP_DELETE) {
                ++deletions;
                const auto versionId = query.find("versionId");
                remove(key, versionId == query.end() ? "" : versionId->second.c_str(), *response);
            } else {
                refuse(*request, *response);
            }
            return response;
        }

    private:
        struct Version
        {
            std::string id;
            std::string body;
            bool deleteMarker = false;
            bool held = false;
            Aws::String crc32c; // as a HEAD request tells it
            bool crcOfWholeObject = false;
            Aws::String sha256; // as the write gave it, in Base64
            std::map<std::string, std::string> metadata; // by name, without the x-amz-meta- before it
            int64_t modified = 0; // by the clock of the storage
            std::string lockMode; // GOVERNANCE or COMPLIANCE, for a version under Object Lock
            int64_t lockUntil = 0;
        };

        static int64_t secondsOf(const std::string &time)
        {
            return Aws::Utils::DateTime(time.c_str(), Aws::Utils::DateFormat::ISO_8601).Millis() / 1000;
        }

        // The text between the tags of an element in a small document
        static std::string element(const std::string &text, const std::string &name)
        {
            const size_t start = text.find("<" + name + ">");
            const size_t end = text.find("</" + name + ">");
            return start == std::string::npos || end == std::string::npos
                       ? std::string()
                       : text.substr(start + name.size() + 2, end - start - name.size() - 2);
        }

        bool isHeld(const Version &version) const { return version.held || version.lockUntil > now; }

        // A hold on the newest version of an object. It is moved forward and never back, and a stricter mode stays.
        void putRetention(const std::string &key, const Request &request, Response &response)
        {
            const auto object = m_objects.find(key);
            if (!objectLock) {
                fail(response, Aws::Http::HttpResponseCode::BAD_REQUEST, "InvalidRequest");
                return;
            }
            if (object == m_objects.end() || object->second.back().deleteMarker) {
                fail(response, Aws::Http::HttpResponseCode::NOT_FOUND, "NoSuchKey");
                return;
            }
            const std::string body = bodyOf(request);
            const std::string mode = element(body, "Mode");
            const int64_t until = secondsOf(element(body, "RetainUntilDate"));
            Version &version = object->second.back();
            if (until < version.lockUntil || (version.lockMode == "COMPLIANCE" && mode != "COMPLIANCE")) {
                fail(response, Aws::Http::HttpResponseCode::FORBIDDEN, "AccessDenied");
                return;
            }
            ++holds;
            version.lockMode = mode;
            version.lockUntil = until;
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
        }

        void getRetention(const std::string &key, Response &response)
        {
            const auto object = m_objects.find(key);
            if (object == m_objects.end() || object->second.back().lockMode.empty()) {
                fail(response, Aws::Http::HttpResponseCode::NOT_FOUND, "NoSuchObjectLockConfiguration");
                return;
            }
            const Version &version = object->second.back();
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            writeBody(response, "<Retention><Mode>" + version.lockMode + "</Mode><RetainUntilDate>"
                                    + timeText(version.lockUntil) + "</RetainUntilDate></Retention>");
        }

        // A moment as a listing writes it
        static std::string timeText(int64_t seconds)
        {
            return Aws::Utils::DateTime(seconds * 1000).ToGmtString(Aws::Utils::DateFormat::ISO_8601).c_str();
        }

        // What the pending upload of a key holds so far
        struct Upload
        {
            std::string body;
            std::string partCrcs; // the 4 bytes of each part's checksum
            std::vector<Aws::String> parts;
            bool checksums = false;
        };

        static std::string crcBytes(const std::string &data)
        {
            const uint32_t crc = crc32c::Crc32c(data.data(), data.size());
            return { static_cast<char>(crc >> 24), static_cast<char>(crc >> 16), static_cast<char>(crc >> 8),
                     static_cast<char>(crc) };
        }

        static Aws::String base64(const std::string &bytes)
        {
            return Aws::Utils::HashingUtils::Base64Encode(Aws::Utils::ByteBuffer(
                reinterpret_cast<const unsigned char *>(bytes.data()), bytes.size()));
        }

        bool keepsChecksums() const
        {
            return checksums == Checksums::WHOLE_OBJECT || checksums == Checksums::WHOLE_OBJECT_UNTYPED
                || checksums == Checksums::PARTS_UNTYPED;
        }

        void addPart(Upload &upload, const Request &request, Response &response)
        {
            std::string part = bodyOf(request);
            const std::string sent = crcBytes(part);
            if (damagesNextPart) {
                damagesNextPart = false;
                part[part.size() / 2] ^= 1;
            }

            // The SDK sends the checksum after the body and names its algorithm here
            if (keepsChecksums() && request.HasHeader("x-amz-sdk-checksum-algorithm")) {
                EXPECT_EQ(request.GetHeaderValue("x-amz-sdk-checksum-algorithm"), "CRC32C");
                if (crcBytes(part) != sent) {
                    fail(response, Aws::Http::HttpResponseCode::BAD_REQUEST, "BadDigest");
                    return;
                }
                if (checksums != Checksums::PARTS_UNTYPED) {
                    response.AddHeader("x-amz-checksum-crc32c", base64(sent));
                }
                upload.partCrcs += sent;
                upload.parts.push_back(base64(sent));
            }
            upload.body += part;
            response.AddHeader("ETag", "part");
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
        }

        void complete(const std::string &key, const Request &request, Response &response)
        {
            const Upload upload = m_uploads.at(key);

            // The checksum of every part the storage took one with is named again
            const std::string text = bodyOf(request);
            const std::string element = "<ChecksumCRC32C>";
            size_t at = text.find(element);
            const bool named = at != std::string::npos;
            bool right = !(named && checksums == Checksums::NOT_NAMED);
            for (const auto &part : upload.parts) {
                right = right && named && text.compare(at + element.size(), part.size(), part.c_str()) == 0;
                at = right ? text.find(element, at + 1) : at;
            }
            if (!right) {
                fail(response, Aws::Http::HttpResponseCode::BAD_REQUEST, "InvalidDigest");
                return;
            }

            m_uploads.erase(key);
            add(key, upload.body, false);
            if (upload.checksums && keepsChecksums()) {
                Version &version = m_objects.at(key).back();
                version.crc32c = base64(crcBytes(checksums == Checksums::PARTS_UNTYPED ? upload.partCrcs : upload.body));
                version.crcOfWholeObject = checksums == Checksums::WHOLE_OBJECT;
            }
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            writeBody(response, "<CompleteMultipartUploadResult/>");
        }

        // The answer to a HEAD request never has a body
        static void writeBody(Response &response, const std::string &body)
        {
            if (response.GetOriginatingRequest().GetMethod() != Aws::Http::HttpMethod::HTTP_HEAD) {
                response.GetResponseBody() << body;
            }
        }

        static void fail(Response &response, Aws::Http::HttpResponseCode status, const std::string &code)
        {
            response.SetResponseCode(status);
            writeBody(response, "<Error><Code>" + code + "</Code><Message>" + code + "</Message></Error>");
        }

        static void refuse(const Request &request, Response &response)
        {
            ADD_FAILURE() << "MemoryS3 does not answer "
                          << Aws::Http::HttpMethodMapper::GetNameForHttpMethod(request.GetMethod()) << " "
                          << request.GetUri().GetURIString();
            fail(response, Aws::Http::HttpResponseCode::BAD_REQUEST, "InvalidRequest");
        }

        void add(const std::string &key, const std::string &body, bool deleteMarker)
        {
            auto &versions = m_objects[key];
            if (!versioned) {
                versions.clear();
            }
            versions.push_back({ versioned ? "v" + std::to_string(++m_lastId) : "", body, deleteMarker });
            versions.back().modified = now;
        }

        // A copy inside the bucket takes the newest version of an object with what the storage keeps of it
        void copy(const std::string &key, const Request &request, Response &response)
        {
            ++copies;
            const std::string source = Aws::Utils::StringUtils::URLDecode(
                request.GetHeaderValue("x-amz-copy-source").c_str()).c_str();
            const std::string from = source.substr(source.find('/', 1) + 1);
            const auto object = m_objects.find(from);
            if (object == m_objects.end() || object->second.back().deleteMarker) {
                fail(response, Aws::Http::HttpResponseCode::NOT_FOUND, "NoSuchKey");
                return;
            }
            const Version original = object->second.back();
            add(key, original.body, false);
            Version &version = m_objects[key].back();
            version.sha256 = original.sha256;
            version.crc32c = original.crc32c;
            version.crcOfWholeObject = original.crcOfWholeObject;
            version.metadata = original.metadata;
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            writeBody(response, "<CopyObjectResult><ETag>\"copy\"</ETag></CopyObjectResult>");
        }

        // Every version and delete marker of the keys with a prefix, the newest of a key first. An answer ends
        // between two keys, after as many keys as a listing gives at once.
        void listVersions(const std::string &prefix, const std::string &after, Response &response)
        {
            ++listings;
            std::string entries;
            std::string last;
            size_t given = 0;
            for (const auto &object : m_objects) {
                if (object.first.compare(0, prefix.size(), prefix) != 0 || (!after.empty() && object.first <= after)) {
                    continue;
                }
                if (given == listedAtOnce) {
                    entries += "<IsTruncated>true</IsTruncated><NextKeyMarker>" + last + "</NextKeyMarker>";
                    break;
                }
                const auto &versions = object.second;
                for (size_t i = versions.size(); i-- > 0;) {
                    const Version &version = versions[i];
                    const std::string element = version.deleteMarker ? "DeleteMarker" : "Version";
                    entries += "<" + element + "><Key>" + object.first + "</Key><VersionId>"
                        + (version.id.empty() ? "null" : version.id) + "</VersionId><IsLatest>"
                        + (i + 1 == versions.size() ? "true" : "false") + "</IsLatest><LastModified>"
                        + timeText(version.modified) + "</LastModified>"
                        + (version.deleteMarker ? "" : "<Size>" + std::to_string(version.body.size()) + "</Size>")
                        + "</" + element + ">";
                }
                last = object.first;
                ++given;
            }
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            writeBody(response, "<ListVersionsResult>" + entries + "</ListVersionsResult>");
        }

        // A write of a whole object: taken only for a free name when it asks for that, and only with data that
        // matches the SHA-256 it names
        void put(const std::string &key, const Request &request, Response &response)
        {
            const std::string metaPrefix = "x-amz-meta-";
            const std::string body = bodyOf(request);
            ++puts[key];

            const auto object = m_objects.find(key);
            const bool stored = object != m_objects.end() && !object->second.back().deleteMarker;
            if (stored && request.HasHeader("if-none-match") && !ignoresIfNoneMatch) {
                fail(response, Aws::Http::HttpResponseCode::PRECONDITION_FAILED, "PreconditionFailed");
                return;
            }

            Aws::String sha256;
            if (request.HasHeader("x-amz-checksum-sha256")) {
                sha256 = request.GetHeaderValue("x-amz-checksum-sha256");
                const Aws::String data(body.data(), body.size());
                if (sha256 != Aws::Utils::HashingUtils::Base64Encode(Aws::Utils::HashingUtils::CalculateSHA256(data))) {
                    fail(response, Aws::Http::HttpResponseCode::BAD_REQUEST, "BadDigest");
                    return;
                }
            }

            add(key, body, false);
            Version &version = m_objects[key].back();
            version.sha256 = forgetsSha256 ? "" : sha256;
            if (objectLock && request.HasHeader("x-amz-object-lock-mode")) {
                version.lockMode = request.GetHeaderValue("x-amz-object-lock-mode").c_str();
                version.lockUntil = secondsOf(request.GetHeaderValue("x-amz-object-lock-retain-until-date").c_str());
            }
            for (const auto &header : request.GetHeaders()) {
                const std::string name = header.first.c_str();
                if (name.compare(0, metaPrefix.size(), metaPrefix) == 0) {
                    version.metadata[name.substr(metaPrefix.size())] = header.second.c_str();
                }
            }
            lastPutHeaders = request.GetHeaders();
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
        }

        static std::string bodyOf(const Request &request)
        {
            if (!request.GetContentBody()) {
                return "";
            }
            return { std::istreambuf_iterator<char>(*request.GetContentBody()), std::istreambuf_iterator<char>() };
        }

        void answerWithPage(const Request &request, Response &response) const
        {
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            response.AddHeader("content-length", std::to_string(pageForAll.size()).c_str());
            if (request.GetMethod() == Aws::Http::HttpMethod::HTTP_GET) {
                writeBody(response, pageForAll);
            }
        }

        // The newest version of an object, or the one that is asked for by its ID
        void get(const std::string &key, const Request &request, Response &response, const std::string &versionId = "")
        {
            const auto object = m_objects.find(key);
            const Version *asked = nullptr;
            if (object != m_objects.end() && versionId.empty()) {
                asked = &object->second.back();
            } else if (object != m_objects.end()) {
                for (const Version &version : object->second) {
                    if (version.id == versionId) {
                        asked = &version;
                    }
                }
            }
            if (!asked || asked->deleteMarker) {
                fail(response, Aws::Http::HttpResponseCode::NOT_FOUND,
                     versionId.empty() ? "NoSuchKey" : "NoSuchVersion");
                return;
            }

            const Version &newest = *asked;
            std::string body = newest.body;
            if (request.HasHeader("range")) {
                const std::string range = request.GetHeaderValue("range").c_str(); // bytes=<first>-<last>
                if ((refusedKey.empty() || refusedKey == key) && m_refusals[key + " " + range]++ < refusalsPerRange) {
                    fail(response, refusalStatus, refusalCode);
                    return;
                }
                if (!ignoresRanges) {
                    const size_t first = std::stoull(range.substr(range.find('=') + 1));
                    const size_t last = std::stoull(range.substr(range.find('-') + 1));
                    if (first >= body.size()) {
                        fail(response, Aws::Http::HttpResponseCode::REQUESTED_RANGE_NOT_SATISFIABLE, "InvalidRange");
                        return;
                    }
                    body = body.substr(first, last - first + 1);
                }
                body.resize(body.size() - std::min(body.size(), missingBytes));
            }

            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            if (request.GetMethod() == Aws::Http::HttpMethod::HTTP_HEAD) {
                response.AddHeader("content-length", std::to_string(body.size()).c_str());
                if (!newest.crc32c.empty() && request.HasHeader("x-amz-checksum-mode")) {
                    response.AddHeader("x-amz-checksum-crc32c", newest.crc32c);
                    if (newest.crcOfWholeObject) {
                        response.AddHeader("x-amz-checksum-type", "FULL_OBJECT");
                    }
                }
                if (!newest.sha256.empty() && request.HasHeader("x-amz-checksum-mode")) {
                    response.AddHeader("x-amz-checksum-sha256", newest.sha256);
                }
            }
            for (const auto &item : newest.metadata) {
                response.AddHeader(("x-amz-meta-" + item.first).c_str(), item.second.c_str());
            }
            if (!newest.id.empty()) {
                response.AddHeader("x-amz-version-id", newest.id.c_str());
            }
            if (!newest.lockMode.empty()) {
                response.AddHeader("x-amz-object-lock-mode", newest.lockMode.c_str());
                response.AddHeader("x-amz-object-lock-retain-until-date", timeText(newest.lockUntil).c_str());
            }
            writeBody(response, body);
        }

        void list(const std::string &prefix, const std::string &after, Response &response)
        {
            ++listings;
            std::string contents;
            std::string last;
            size_t given = 0;
            for (const auto &object : m_objects) {
                if (object.first.compare(0, prefix.size(), prefix) != 0 || object.second.back().deleteMarker
                    || (!after.empty() && object.first <= after)) {
                    continue;
                }
                if (given == listedAtOnce) {
                    contents += "<IsTruncated>true</IsTruncated><NextContinuationToken>" + last
                        + "</NextContinuationToken>";
                    break;
                }
                contents += "<Contents><Key>" + object.first + "</Key><LastModified>"
                    + timeText(object.second.back().modified) + "</LastModified><Size>"
                    + std::to_string(object.second.back().body.size()) + "</Size></Contents>";
                last = object.first;
                ++given;
            }
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            writeBody(response, "<ListBucketResult>" + contents + "</ListBucketResult>");
        }

        // Without a version ID, versioning only hides the object behind a delete marker, as S3 does
        void remove(const std::string &key, const std::string &versionId, Response &response)
        {
            if (versioned && versionId.empty()) {
                add(key, "", true);
            } else if (const auto object = m_objects.find(key); object != m_objects.end()) {
                auto &versions = object->second;
                const auto version = std::find_if(versions.begin(), versions.end(),
                                                  [&](const Version &item) { return item.id == versionId; });
                if (version != versions.end() && isHeld(*version)) {
                    fail(response, Aws::Http::HttpResponseCode::FORBIDDEN, "AccessDenied");
                    return;
                }
                if (version != versions.end()) {
                    versions.erase(version);
                }
                if (versions.empty()) {
                    m_objects.erase(object);
                }
            }
            response.SetResponseCode(Aws::Http::HttpResponseCode::NO_CONTENT);
        }

        std::mutex m_lock;
        std::map<std::string, std::vector<Version>> m_objects;
        std::map<std::string, Upload> m_uploads; // by key
        std::map<std::string, int> m_refusals;
        int m_lastId = 0;
    };

    //
    // Hands every request of the SDK to a MemoryS3.
    //
    class MemoryS3ClientFactory : public Aws::Http::HttpClientFactory
    {
    public:
        explicit MemoryS3ClientFactory(std::shared_ptr<MemoryS3> storage)
            : m_storage(std::move(storage))
        {}

        std::shared_ptr<Aws::Http::HttpClient> CreateHttpClient(
            const Aws::Client::ClientConfiguration &) const override
        {
            return Aws::MakeShared<Client>("MemoryS3", m_storage);
        }

        std::shared_ptr<Aws::Http::HttpRequest> CreateHttpRequest(
            const Aws::String &uri, Aws::Http::HttpMethod method,
            const Aws::IOStreamFactory &streamFactory) const override
        {
            return CreateHttpRequest(Aws::Http::URI(uri), method, streamFactory);
        }

        std::shared_ptr<Aws::Http::HttpRequest> CreateHttpRequest(
            const Aws::Http::URI &uri, Aws::Http::HttpMethod method,
            const Aws::IOStreamFactory &streamFactory) const override
        {
            auto request = Aws::MakeShared<Aws::Http::Standard::StandardHttpRequest>("MemoryS3", uri, method);
            request->SetResponseStreamFactory(streamFactory);
            return request;
        }

    private:
        class Client : public Aws::Http::HttpClient
        {
        public:
            explicit Client(std::shared_ptr<MemoryS3> storage)
                : m_storage(std::move(storage))
            {}

            std::shared_ptr<Aws::Http::HttpResponse> MakeRequest(
                const std::shared_ptr<Aws::Http::HttpRequest> &request,
                Aws::Utils::RateLimits::RateLimiterInterface *,
                Aws::Utils::RateLimits::RateLimiterInterface *) const override
            {
                auto response = m_storage->answer(request);

                // The SDK's own client on Linux reports a body that the stream of the caller did not take as an error
                // of its own, whatever the storage answered
                response->GetResponseBody().flush();
                if (response->GetResponseBody().fail()) {
                    response->SetClientErrorType(Aws::Client::CoreErrors::INTERNAL_FAILURE);
                    response->SetClientErrorMessage("Failed to flush response stream");
                }
                return response;
            }

        private:
            std::shared_ptr<MemoryS3> m_storage;
        };

        std::shared_ptr<MemoryS3> m_storage;
    };
}
