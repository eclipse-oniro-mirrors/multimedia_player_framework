/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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
#include "lpp_video_streamer_stub_unit_test.h"

namespace OHOS {
namespace Media {
using namespace testing;
using namespace testing::ext;

void LppVideoStreamerStubUnitTest::SetUpTestCase(void) {}
void LppVideoStreamerStubUnitTest::TearDownTestCase(void) {}

void LppVideoStreamerStubUnitTest::SetUp(void)
{
    stub_ = new LppVideoStreamerServiceStub();
    mockService_ = std::make_shared<MockILppVideoStreamerService>();
    stub_->lppVideoPlayerServer_ = mockService_;
    stub_->framePacket_ = OHOS::sptr<LppDataPacket>::MakeSptr();
    stub_->SetPlayerFuncs();
}

void LppVideoStreamerStubUnitTest::TearDown(void)
{
    stub_->lppVideoPlayerServer_ = nullptr;
    stub_ = nullptr;
    mockService_ = nullptr;
}

HWTEST_F(LppVideoStreamerStubUnitTest, Create_001, TestSize.Level0)
{
    auto stub = LppVideoStreamerServiceStub::Create();
    ASSERT_NE(nullptr, stub);
    EXPECT_NE(nullptr, stub->lppVideoPlayerServer_);
    EXPECT_NE(nullptr, stub->framePacket_);
    EXPECT_FALSE(stub->playerFuncs_.empty());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Init_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("video/avc");
    EXPECT_CALL(*mockService_, Init(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Init(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Init_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    EXPECT_CALL(*mockService_, Init(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Init("video/avc");
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Init_NonParcel_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Init("video/avc");
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetParameter_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    Format param;
    MediaParcel::Unmarshalling(data, param);
    EXPECT_CALL(*mockService_, SetParameter(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetParameter(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetParameter_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    Format param;
    auto ret = stub_->SetParameter(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetParameter_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetParameter(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->GetParameter(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetParameter_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    Format param;
    auto ret = stub_->GetParameter(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Configure_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    Format param;
    MediaParcel::Unmarshalling(data, param);
    EXPECT_CALL(*mockService_, Configure(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Configure(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Configure_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    Format param;
    auto ret = stub_->Configure(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Prepare_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Prepare()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Prepare(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Prepare_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Prepare();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Start_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Start()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Start(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Start_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Start();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Pause_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Pause()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Pause(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Pause_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Pause();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Resume_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Resume()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Resume(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Resume_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Resume();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Flush_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Flush()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Flush(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Flush_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Flush();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Stop_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Stop()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Stop(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Stop_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Stop();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Reset_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Reset()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Reset(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Reset_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Reset();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, Release_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Release()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Release(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, Release_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->Release();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetVolume_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteFloat(0.8f);
    EXPECT_CALL(*mockService_, SetVolume(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetVolume(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetVolume_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->SetVolume(0.5f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, StartDecode_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, StartDecode()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->StartDecode(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, StartDecode_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->StartDecode();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, StartRender_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, StartRender()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->StartRender(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, StartRender_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->StartRender();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetOutputSurface_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    auto ret = stub_->SetOutputSurface(data, reply);
    EXPECT_EQ(MSERR_NO_MEMORY, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetOutputSurface_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    sptr<Surface> surface = Surface::CreateSurfaceAsConsumer();
    auto ret = stub_->SetOutputSurface(surface);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetSyncAudioStreamer_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    auto ret = stub_->SetSyncAudioStreamer(data, reply);
    EXPECT_EQ(MSERR_NO_MEMORY, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetSyncAudioStreamer_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->SetSyncAudioStreamer(nullptr);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetTargetStartFrame_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteInt64(1000);
    data.WriteInt32(500);
    EXPECT_CALL(*mockService_, SetTargetStartFrame(_, _)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetTargetStartFrame(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetTargetStartFrame_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->SetTargetStartFrame(1000, 500);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetPlaybackSpeed_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteFloat(2.0f);
    EXPECT_CALL(*mockService_, SetPlaybackSpeed(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetPlaybackSpeed(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetPlaybackSpeed_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->SetPlaybackSpeed(2.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, ReturnFrames_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, ReturnFrames(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->ReturnFrames(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, ReturnFrames_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto packet = OHOS::sptr<LppDataPacket>::MakeSptr();
    auto ret = stub_->ReturnFrames(packet);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, ReturnFrames_NonParcel_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    EXPECT_CALL(*mockService_, ReturnFrames(_)).WillOnce(Return(MSERR_INVALID_VAL));
    auto ret = stub_->ReturnFrames(nullptr);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, RegisterCallback_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, RegisterCallback()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->RegisterCallback(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, RegisterCallback_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->RegisterCallback();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetListenerObject_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteRemoteObject(nullptr);
    auto ret = stub_->SetListenerObject(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_NO_MEMORY, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetListenerObject_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    auto ret = stub_->SetListenerObject(nullptr);
    EXPECT_EQ(MSERR_NO_MEMORY, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetLppVideoStreamerCallback_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, SetLppVideoStreamerCallback(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetLppVideoStreamerCallback(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetLppVideoStreamerCallback_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->SetLppVideoStreamerCallback();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetLppAudioStreamerId_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("audio_id_001");
    EXPECT_CALL(*mockService_, SetLppAudioStreamerId(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetLppAudioStreamerId(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetLppAudioStreamerId_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->SetLppAudioStreamerId("audio_id_001");
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetStreamerId_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetStreamerId()).WillOnce(Return("video_stream_456"));
    auto ret = stub_->GetStreamerId(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ("video_stream_456", reply.ReadString());
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetStreamerId_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto id = stub_->GetStreamerId();
    EXPECT_EQ("", id);
}

HWTEST_F(LppVideoStreamerStubUnitTest, RenderFirstFrame_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, RenderFirstFrame()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->RenderFirstFrame(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppVideoStreamerStubUnitTest, RenderFirstFrame_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    auto ret = stub_->RenderFirstFrame();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetLatestPts_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetLatestPts(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->GetLatestPts(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
    reply.ReadInt64();
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetLatestPts_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    int64_t pts = 0;
    auto ret = stub_->GetLatestPts(pts);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetShareBufferFd_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetShareBufferFd(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->GetShareBufferFd(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
    reply.ReadInt32();
}

HWTEST_F(LppVideoStreamerStubUnitTest, GetShareBufferFd_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppVideoPlayerServer_ = nullptr;
    int32_t fd = -1;
    auto ret = stub_->GetShareBufferFd(fd);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, OnRemoteRequest_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(String16(u"IStandardLppVideoStreamerService"));
    EXPECT_CALL(*mockService_, Prepare()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->OnRemoteRequest(IStandardLppVideoStreamerService::PREPARE, data, reply, option);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, OnRemoteRequest_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(String16(u"InvalidDescriptor"));
    auto ret = stub_->OnRemoteRequest(IStandardLppVideoStreamerService::PREPARE, data, reply, option);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, OnRemoteRequest_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(String16(u"IStandardLppVideoStreamerService"));
    auto ret = stub_->OnRemoteRequest(9999, data, reply, option);
    EXPECT_NE(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerStubUnitTest, SetPlayerFuncs_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->playerFuncs_.clear();
    EXPECT_TRUE(stub_->playerFuncs_.empty());
    stub_->SetPlayerFuncs();
    EXPECT_FALSE(stub_->playerFuncs_.empty());
    auto it = stub_->playerFuncs_.find(IStandardLppVideoStreamerService::INIT);
    EXPECT_NE(stub_->playerFuncs_.end(), it);
}

HWTEST_F(LppVideoStreamerStubUnitTest, FillPlayerFuncPart1_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->playerFuncs_.clear();
    stub_->FillPlayerFuncPart1();
    EXPECT_FALSE(stub_->playerFuncs_.empty());
    auto it = stub_->playerFuncs_.find(IStandardLppVideoStreamerService::INIT);
    EXPECT_NE(stub_->playerFuncs_.end(), it);
}

HWTEST_F(LppVideoStreamerStubUnitTest, FillPlayerFuncPart2_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->playerFuncs_.clear();
    stub_->FillPlayerFuncPart2();
    EXPECT_EQ(2, stub_->playerFuncs_.size());
    auto it = stub_->playerFuncs_.find(IStandardLppVideoStreamerService::GET_LATEST_PTS);
    EXPECT_NE(stub_->playerFuncs_.end(), it);
    it = stub_->playerFuncs_.find(IStandardLppVideoStreamerService::GET_SHARE_BUFFER_FD);
    EXPECT_NE(stub_->playerFuncs_.end(), it);
}
} // namespace Media
} // namespace OHOS
