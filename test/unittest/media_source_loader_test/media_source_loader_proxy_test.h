/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#ifndef MEDIA_SOURCE_LOADER_PROXY_TEST_H
#define MEDIA_SOURCE_LOADER_PROXY_TEST_H

#include "gtest/gtest.h"

#include "i_standard_media_source_loader.h"
#include "media_source_loader_proxy.h"
#include "media_errors.h"

namespace OHOS {
namespace Media {
namespace Test {
// Test double
class TestMediaSourceLoaderStub : public IRemoteStub<IStandardMediaSourceLoader> {
public:
    TestMediaSourceLoaderStub() = default;
    ~TestMediaSourceLoaderStub() override = default;

    // Test control knobs (set in the Given phase)
    int32_t remoteErr_ = MSERR_OK;
    int32_t initReply_ = MSERR_OK;
    int64_t openReplyUuid_ = 12345;

    // Request records (bias for side-effect assertions)
    uint32_t lastCode_ = IStandardMediaSourceLoader::MAX_IPC_ID;
    std::string openUrl_;
    std::map<std::string, std::string> openHeader_;
    int64_t readUuid_ = 0;
    int64_t readOffset_ = 0;
    int64_t readLength_ = 0;
    int64_t closeUuid_ = 0;

    int32_t OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
        MessageOption &option) override;

    int32_t Init(std::shared_ptr<IMediaSourceLoadingRequest> &request) override;
    int64_t Open(const std::string &url, const std::map<std::string, std::string> &header) override;
    int32_t Read(int64_t uuid, int64_t requestedOffset, int64_t requestedLength) override;
    int32_t Close(int64_t uuid) override;
};

// Test double: an empty IMediaSourceLoadingRequest implementation used as the Init argument
class TestLoadingRequest : public IMediaSourceLoadingRequest {
public:
    TestLoadingRequest() = default;
    ~TestLoadingRequest() override = default;

    int32_t RespondData(int64_t uuid, int64_t offset, const std::shared_ptr<AVSharedMemory> &mem) override;
    int32_t RespondHeader(int64_t uuid, std::map<std::string, std::string> header,
        std::string redirectUrl) override;
    int32_t FinishLoading(int64_t uuid, LoadingRequestError requestedError) override;
    void Release() override;
};

class MediaSourceLoaderProxyTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp(void);
    void TearDown(void);

protected:
    sptr<TestMediaSourceLoaderStub> loaderStub_ = nullptr;
    sptr<MediaSourceLoaderProxy> proxy_ = nullptr;
};
} // namespace Test
} // namespace Media
} // namespace OHOS
#endif // MEDIA_SOURCE_LOADER_PROXY_TEST_H
