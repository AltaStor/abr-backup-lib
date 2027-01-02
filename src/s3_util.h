// SPDX-License-Identifier: Apache-2.0
// Copyright © 2026 Norvitex OÜ (AltaStor.com)
//
// What the S3 backend needs around its requests, for the other code that talks to S3.
// The functions are defined in s3_backup.cpp.
//
#pragma once

#include <chrono>
#include <cstddef>
#include <string>

#include <aws/core/utils/memory/stl/AWSStreamFwd.h>

namespace Abr::S3Util
{
    // A stream that takes the answer to a read into the buffer of the caller, without a copy in between, for the
    // response stream factory of a request. The text of a refusal may be longer than the buffer and is kept apart.
    // The SDK frees the stream.
    Aws::IOStream *newReadStream(void *pData, size_t size);

    // What to add to the error of a request that was tried for longer than the SDK does
    std::string triedFor(std::chrono::milliseconds waited);
}
