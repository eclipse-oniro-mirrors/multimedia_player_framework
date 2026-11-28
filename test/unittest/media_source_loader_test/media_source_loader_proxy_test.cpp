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

#include "media_source_loader_proxy_test.h"

#include "media_errors.h"
#include "media_source.h"

using namespace std;
using namespace testing::ext;

namespace {
constexpr int64_t TEST_OPEN_UUID = 424242;
constexpr int64_t TEST_READ_UUID = 9527;
constexpr int64_t TEST_READ_OFFSET = 1024;
constexpr int64_t TEST_READ_LENGTH = 4096;
constexpr int64_t TEST_CLOSE_UUID = 9527;
}

namespace OHOS {
namespace Media {
namespace Test {
void MediaSourceLoaderProxyTest::SetUpTestCase(void) {}

void MediaSourceLoaderProxyTest::TearDownTestCase(void) {}

void MediaSourceLoaderProxyTest::SetUp(void)
{
    loaderStub_ = new (std::nothrow) TestMediaSourceLoaderStub();
    ASSERT_NE(loaderStub_, nullptr);
    proxy_ = new (std::nothrow) MediaSourceLoaderProxy(loaderStub_->AsObject());
    ASSERT_NE(proxy_, nullptr);
}

void MediaSourceLoaderProxyTest::TearDown(void)
{
    proxy_ = nullptr;
    loaderStub_ = nullptr;
}

int32_t TestMediaSourceLoaderStub::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    (void)option;
    auto remoteDescriptor = data.ReadInterfaceToken();
    if (GetDescriptor() != remoteDescriptor) {
        return MSERR_INVALID_OPERATION;
    }
    if (remoteErr_ != MSERR_OK) {
        return remoteErr_;
    }
    lastCode_ = code;
    switch (static_cast<IStandardMediaSourceLoader::SourceLoaderMsg>(code)) {
        case IStandardMediaSourceLoader::SourceLoaderMsg::INIT: {
            reply.WriteInt32(initReply_);
            break;
        }
        case IStandardMediaSourceLoader::SourceLoaderMsg::OPEN: {
            openUrl_ = data.ReadString();
            uint32_t mapSize = data.ReadUint32();
            for (uint32_t i = 0; i < mapSize; i++) {
                auto key = data.ReadString();
                auto value = data.ReadString();
                openHeader_[key] = value;
            }
            reply.WriteInt64(openReplyUuid_);
            break;
        }
        case IStandardMediaSourceLoader::SourceLoaderMsg::READ: {
            readUuid_ = data.ReadInt64();
            readOffset_ = data.ReadInt64();
            readLength_ = data.ReadInt64();
            break;
        }
        case IStandardMediaSourceLoader::SourceLoaderMsg::CLOSE: {
            closeUuid_ = data.ReadInt64();
            break;
        }
        default: {
            return MSERR_INVALID_OPERATION;
        }
    }
    return MSERR_OK;
}

int32_t TestMediaSourceLoaderStub::Init(std::shared_ptr<IMediaSourceLoadingRequest> &request)
{
    (void)request;
    return MSERR_OK;
}

int64_t TestMediaSourceLoaderStub::Open(const std::string &url, const std::map<std::string, std::string> &header)
{
    (void)url;
    (void)header;
    return openReplyUuid_;
}

int32_t TestMediaSourceLoaderStub::Read(int64_t uuid, int64_t requestedOffset, int64_t requestedLength)
{
    (void)uuid;
    (void)requestedOffset;
    (void)requestedLength;
    return MSERR_OK;
}

int32_t TestMediaSourceLoaderStub::Close(int64_t uuid)
{
    (void)uuid;
    return MSERR_OK;
}

int32_t TestMediaSourceLoaderStub::RespondData(int64_t uuid, int64_t offset,
    const std::shared_ptr<AVSharedMemory> &mem)
{
    (void)uuid;
    (void)offset;
    (void)mem;
    return MSERR_OK;
}

int32_t TestMediaSourceLoaderStub::RespondHeader(int64_t uuid, std::map<std::string, std::string> header,
    std::string redirectUrl)
{
    (void)uuid;
    (void)header;
    (void)redirectUrl;
    return MSERR_OK;
}

int32_t TestMediaSourceLoaderStub::FinishLoading(int64_t uuid, LoadingRequestError requestedError)
{
    (void)uuid;
    (void)requestedError;
    return MSERR_OK;
}

void TestLoadingRequest::Release(void) {}

/**
 * @tc.name: Test MediaSourceLoaderProxy Init API
 * @tc.number: MediaSourceLoaderProxy_Init_001
 * @tc.desc: Test MediaSourceLoaderProxy Init interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Init_SendRequestSuccess_ReturnReplyValue, TestSize.Level0)
{
    std::shared_ptr<IMediaSourceLoadingRequest> request = std::make_shared<TestLoadingRequest>();
    ASSERT_NE(request, nullptr);
    loaderStub_->initReply_ = MSERR_INVALID_VAL;

    int32_t ret = proxy_->Init(request);

    EXPECT_EQ(MSERR_INVALID_VAL, ret);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::INIT), loaderStub_->lastCode_);
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Init API when SendRequest fails
 * @tc.number: MediaSourceLoaderProxy_Init_002
 * @tc.desc: Test MediaSourceLoaderProxy Init interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Init_SendRequestFail_ReturnReplyInvalidOperation, TestSize.Level0)
{
    std::shared_ptr<IMediaSourceLoadingRequest> request = std::make_shared<TestLoadingRequest>();
    ASSERT_NE(request, nullptr);
    loaderStub_->initReply_ = MSERR_UNKNOWN;

    int32_t ret = proxy_->Init(request);

    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Init API with a non-empty header map
 * @tc.number: MediaSourceLoaderProxy_Open_001
 * @tc.desc: Test MediaSourceLoaderProxy open interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Open_WithHeaderMap_ReturnUuid, TestSize.Level0)
{
    std::string url = "http://example.com/video.mp4";
    std::map<std::string, std::string> header = {
        {"User-Agent", "MediaTest"},
        {"Range", "bytes=0-1023"},
    };
    loaderStub_->openReplyUuid_ = TEST_OPEN_UUID;

    int64_t uuid = proxy_->Open(url, header);

    EXPECT_EQ(TEST_OPEN_UUID, uuid);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::OPEN), loaderStub_->lastCode_);
    EXPECT_EQ(url, loaderStub_->openUrl_);
    EXPECT_EQ(header.size(), loaderStub_->openHeader_.size());
    EXPECT_EQ(header.at("User-Agent"), loaderStub_->openHeader_.at("User-Agent"));
    EXPECT_EQ(header.at("Range"), loaderStub_->openHeader_.at("Range"));
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Open API with an empty header map
 * @tc.number: MediaSourceLoaderProxy_Open_002
 * @tc.desc: Test MediaSourceLoaderProxy open interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Open_EmptyHeaderMap_ReturnUuid, TestSize.Level0)
{
    std::string url = "http://example.com/audio.mp3";
    std::map<std::string, std::string> header;
    loaderStub_->openReplyUuid_ = TEST_OPEN_UUID;

    int64_t uuid = proxy_->Open(url, header);

    EXPECT_EQ(TEST_OPEN_UUID, uuid);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::OPEN), loaderStub_->lastCode_);
    EXPECT_EQ(url, loaderStub_->openUrl_);
    EXPECT_TRUE(loaderStub_->openHeader_.empty());
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Open API when SendRequest fails
 * @tc.number: MediaSourceLoaderProxy_Open_003
 * @tc.desc: Test MediaSourceLoaderProxy open interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Open_SendRequestFail_ReturnMediaSourceErrorIo, TestSize.Level0)
{
    std::string url = "http://example.com/video.mp4";
    std::map<std::string, std::string> header = {{"User-Agent", "MediaTest"}};
    loaderStub_->remoteErr_ = MSERR_UNKNOWN;

    int64_t uuid = proxy_->Open(url, header);

    EXPECT_EQ(static_cast<int64_t>(MEDIA_SOURCE_ERROR_IO), uuid);
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Read API on the success path
 * @tc.number: MediaSourceLoaderProxy_Read_001
 * @tc.desc: Test MediaSourceLoaderProxy Read interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Read_SendRequestSucess_RetrunMserrOk, TestSize.Level0)
{
    int32_t ret = proxy_->Read(TEST_READ_UUID, TEST_READ_OFFSET, TEST_READ_LENGTH);

    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::READ), loaderStub_->lastCode_);
    EXPECT_EQ(TEST_READ_UUID, loaderStub_->readUuid_);
    EXPECT_EQ(TEST_READ_OFFSET, loaderStub_->readOffset_);
    EXPECT_EQ(TEST_READ_LENGTH, loaderStub_->readLength_);
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Read API when SendRequest fails
 * @tc.number: MediaSourceLoaderProxy_Read_002
 * @tc.desc: Test MediaSourceLoaderProxy Read interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Read_SendRequestFail_RetrunInvalidOperation, TestSize.Level0)
{
    loaderStub_->remoteErr_ = MSERR_UNKNOWN;

    int32_t ret = proxy_->Read(TEST_READ_UUID, TEST_READ_OFFSET, TEST_READ_LENGTH);

    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Close API on the sucess path
 * @tc.number: MediaSourceLoaderProxy_Close_001
 * @tc.desc: Test MediaSourceLoaderProxy Close interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Close_SendRequestSucess_RetrunMserrOk, TestSize.Level0)
{
    int32_t ret = proxy_->Close(TEST_CLOSE_UUID);

    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::CLOSE), loaderStub_->lastCode_);
    EXPECT_EQ(TEST_CLOSE_UUID, loaderStub_->closeUuid_);
}

/**
 * @tc.name: Test MediaSourceLoaderProxy Close API when SendRequests fails
 * @tc.number: MediaSourceLoaderProxy_Close_002
 * @tc.desc: Test MediaSourceLoaderProxy Close interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Close_SendRequestFail_RetrunInvalidOperation, TestSize.Level0)
{
    loaderStub_->remoteErr_ = MSERR_UNKNOWN;

    int32_t ret = proxy_->Close(TEST_CLOSE_UUID);

    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Init API with a valid ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Init_001
 * @tc.desc: Test MediaSourceLoaderCallback Init interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_DelegateInitToProxy_ReturnReplyValue, TestSize.Level0)
{
    std::shared_ptr<IMediaSourceLoadingRequest> request = std::make_shared<TestLoadingRequest>();
    ASSERT_NE(request, nullptr);
    sptr<IStandardMediaSourceLoader> loaderProxy = proxy_.GetRefPtr();
    ASSERT_NE(loaderProxy, nullptr);
    MediaSourceLoaderCallback callback(loaderProxy);
    loaderStub_->initReply_ = MSERR_INVALID_VAL;

    int32_t ret = callback.Init(request);

    EXPECT_EQ(MSERR_INVALID_VAL, ret);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::INIT), loaderStub_->lastCode_);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Open API with a valid ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Open_001
 * @tc.desc: Test MediaSourceLoaderCallback Open interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_DelegateOpenToProxy_ReturnReplyValue, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> loaderProxy = proxy_.GetRefPtr();
    ASSERT_NE(loaderProxy, nullptr);
    MediaSourceLoaderCallback callback(loaderProxy);
    std::string url = "http://example.com/video.mp4";
    std::map<std::string, std::string> header = {{"Range", "byte-0-1023"}};
    loaderStub_->openReplyUuid_ = TEST_OPEN_UUID;

    int64_t uuid = callback.Open(url, header);

    EXPECT_EQ(TEST_OPEN_UUID, uuid);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::OPEN), loaderStub_->lastCode_);
    EXPECT_EQ(url, loaderStub_->openUrl_);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Read API with a valid ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Read_001
 * @tc.desc: Test MediaSourceLoaderCallback Read interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_DelegateReadToProxy_ReturnReplyValue, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> loaderProxy = proxy_.GetRefPtr();
    ASSERT_NE(loaderProxy, nullptr);
    MediaSourceLoaderCallback callback(loaderProxy);

    int32_t ret = callback.Read(TEST_READ_UUID, TEST_READ_OFFSET, TEST_READ_LENGTH);

    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::READ), loaderStub_->lastCode_);
    EXPECT_EQ(TEST_READ_UUID, loaderStub_->readUuid_);
    EXPECT_EQ(TEST_READ_OFFSET, loaderStub_->readOffset_);
    EXPECT_EQ(TEST_READ_LENGTH, loaderStub_->readLength_);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Close API with a valid ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Close_001
 * @tc.desc: Test MediaSourceLoaderCallback Close interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_DelegateCloseToProxy_ReturnReplyValue, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> loaderProxy = proxy_.GetRefPtr();
    ASSERT_NE(loaderProxy, nullptr);
    MediaSourceLoaderCallback callback(loaderProxy);

    int32_t ret = callback.Close(TEST_CLOSE_UUID);

    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(static_cast<uint32_t>(IStandardMediaSourceLoader::SourceLoaderMsg::CLOSE), loaderStub_->lastCode_);
    EXPECT_EQ(TEST_CLOSE_UUID, loaderStub_->closeUuid_);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Init API with a null ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Init_002
 * @tc.desc: Test MediaSourceLoaderCallback Init interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_NullProxyInit_ReturnInvalidVal, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> nullProxy = null;
    MediaSourceLoaderCallback callback(nullProxy);
    std::shared_ptr<IMediaSourceLoadingRequest> request = std::make_shared<TestLoadingRequest>();
    ASSERT_NE(request, nullptr);

    int32_t ret = callback.Init(request);

    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Open API with a null ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Open_002
 * @tc.desc: Test MediaSourceLoaderCallback Open interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_NullProxyOpen_ReturnMediaSourceErrorIo, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> nullProxy = nullptr;
    MediaSourceLoaderCallback callback(nullProxy);

    int64_t uuid = callback.Open("http://example.com/video.mp4", {{"User-Agent", "MediaTest"}});

    EXPECT_EQ(static_cast<int64_t>(MEDIA_SOURCE_ERROR_IO), uuid);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Read API with a null ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Read_002
 * @tc.desc: Test MediaSourceLoaderCallback Read interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_NullProxyRead_ReturnInvalidVal, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> nullProxy = nullptr;
    MediaSourceLoaderCallback callback(nullProxy);

    int32_t ret = callback.Read(TEST_READ_UUID, TEST_READ_OFFSET, TEST_READ_LENGTH);

    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

/**
 * @tc.name: Test MediaSourceLoaderCallback Close API with a null ipc proxy
 * @tc.number: MediaSourceLoaderCallback_Close_002
 * @tc.desc: Test MediaSourceLoaderCallback Close interface
 */
HWTEST_F(MediaSourceLoaderProxyTest, Callback_NullProxyClose_ReturnInvalidVal, TestSize.Level0)
{
    sptr<IStandardMediaSourceLoader> nullProxy = nullptr;
    MediaSourceLoaderCallback callback(nullProxy);

    int32_t ret = callback.Close(TEST_CLOSE_UUID);

    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}
} // namespace Test
} // namespace Media
} // namespace OHOS
