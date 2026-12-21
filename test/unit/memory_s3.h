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

#include <aws/core/http/HttpClient.h>
#include <aws/core/http/HttpClientFactory.h>
#include <aws/core/http/standard/StandardHttpRequest.h>
#include <aws/core/http/standard/StandardHttpResponse.h>
#include <aws/core/utils/memory/AWSMemory.h>

#include <algorithm>
#include <iterator>
#include <map>
#include <memory>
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

        // Puts the newest version of an object under Object Lock, so that it cannot be deleted
        void hold(const std::string &key)
        {
            m_objects.at(key).back().held = true;
        }

        size_t versionsOf(const std::string &key) const
        {
            const auto object = m_objects.find(key);
            return object == m_objects.end() ? 0 : object->second.size();
        }

        std::shared_ptr<Aws::Http::HttpResponse> answer(const std::shared_ptr<Request> &request)
        {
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
                } else if (method == HttpMethod::HTTP_GET && query.count("object-lock")) {
                    fail(*response, HttpResponseCode::NOT_FOUND, "ObjectLockConfigurationNotFoundError");
                } else if (method == HttpMethod::HTTP_GET && query.count("uploads")) {
                    response->SetResponseCode(HttpResponseCode::OK);
                    writeBody(*response, "<ListMultipartUploadsResult/>");
                } else if (method == HttpMethod::HTTP_GET && query.count("list-type")) {
                    const auto prefix = query.find("prefix");
                    list(prefix == query.end() ? "" : prefix->second.c_str(), *response);
                } else {
                    refuse(*request, *response);
                }
                return response;
            }

            const std::string key = path.substr(std::min(path.size(), bucketPath.size() + 1));

            if (method == HttpMethod::HTTP_PUT && query.empty()) {
                put(key, *request, *response);
            } else if (method == HttpMethod::HTTP_POST && query.count("uploads")) {
                // An upload stores nothing before it is completed, which these tests do not need
                response->SetResponseCode(HttpResponseCode::OK);
                writeBody(*response, "<InitiateMultipartUploadResult><UploadId>upload</UploadId>"
                                     "</InitiateMultipartUploadResult>");
            } else if (method == HttpMethod::HTTP_DELETE && query.count("uploadId")) {
                response->SetResponseCode(HttpResponseCode::NO_CONTENT);
            } else if (method == HttpMethod::HTTP_HEAD && failingHeads[key] > 0) {
                --failingHeads[key];
                fail(*response, HttpResponseCode::SERVICE_UNAVAILABLE, "SlowDown");
            } else if (readsDenied && (method == HttpMethod::HTTP_GET || method == HttpMethod::HTTP_HEAD)) {
                fail(*response, HttpResponseCode::FORBIDDEN, "AccessDenied");
            } else if ((method == HttpMethod::HTTP_GET || method == HttpMethod::HTTP_HEAD) && query.empty()) {
                get(key, *response);
            } else if (method == HttpMethod::HTTP_DELETE) {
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
        };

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
        }

        void put(const std::string &key, const Request &request, Response &response)
        {
            std::string body;
            if (request.GetContentBody()) {
                body.assign(std::istreambuf_iterator<char>(*request.GetContentBody()),
                            std::istreambuf_iterator<char>());
            }
            add(key, body, false);
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
        }

        void get(const std::string &key, Response &response)
        {
            const auto object = m_objects.find(key);
            if (object == m_objects.end() || object->second.back().deleteMarker) {
                fail(response, Aws::Http::HttpResponseCode::NOT_FOUND, "NoSuchKey");
                return;
            }

            const Version &newest = object->second.back();
            response.SetResponseCode(Aws::Http::HttpResponseCode::OK);
            if (!newest.id.empty()) {
                response.AddHeader("x-amz-version-id", newest.id.c_str());
            }
            writeBody(response, newest.body);
        }

        void list(const std::string &prefix, Response &response) const
        {
            std::string contents;
            for (const auto &object : m_objects) {
                if (object.first.compare(0, prefix.size(), prefix) == 0 && !object.second.back().deleteMarker) {
                    contents += "<Contents><Key>" + object.first + "</Key></Contents>";
                }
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
                if (version != versions.end() && version->held) {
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

        std::map<std::string, std::vector<Version>> m_objects;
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
                return m_storage->answer(request);
            }

        private:
            std::shared_ptr<MemoryS3> m_storage;
        };

        std::shared_ptr<MemoryS3> m_storage;
    };
}
