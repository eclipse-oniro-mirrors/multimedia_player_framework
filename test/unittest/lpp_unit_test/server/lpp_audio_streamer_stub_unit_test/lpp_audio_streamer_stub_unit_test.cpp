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
#include "lpp_audio_streamer_stub_unit_test.h"
#include "media_parcel.h"

namespace OHOS {
namespace Media {
using namespace testing;
using namespace testing::ext;

void LppAudioStreamerStubUnitTest::SetUpTestCase(void) {}
void LppAudioStreamerStubUnitTest::TearDownTestCase(void) {}

void LppAudioStreamerStubUnitTest::SetUp(void)
{
    stub_ = new LppAudioStreamerServiceStub();
    mockService_ = std::make_shared<MockILppAudioStreamerService>();
    stub_->lppAudioPlayerServer_ = mockService_;
    stub_->framePacket_ = OHOS::sptr<LppDataPacket>::MakeSptr();
    stub_->SetPlayerFuncs();
}

void LppAudioStreamerStubUnitTest::TearDown(void)
{
    stub_->lppAudioPlayerServer_ = nullptr;
    stub_ = nullptr;
    mockService_ = nullptr;
}

HWTEST_F(LppAudioStreamerStubUnitTest, Create_001, TestSize.Level0)
{
    auto stub = LppAudioStreamerServiceStub::Create();
    ASSERT_NE(nullptr, stub);
    EXPECT_NE(nullptr, stub->lppAudioPlayerServer_);
    EXPECT_NE(nullptr, stub->framePacket_);
    EXPECT_FALSE(stub_->playerFuncs_.empty());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Init_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("audio/mp4a-latm");
    EXPECT_CALL(*mockService_, Init(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Init(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Init_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    EXPECT_CALL(*mockService_, Init(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Init("audio/mp4a-latm");
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Init_NonParcel_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Init("audio/mp4a-latm");
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetParameter_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    Format param;
    param.PutIntValue("key", 1);
    MediaParcel::MetaMarshalling(data, param);
    EXPECT_CALL(*mockService_, SetParameter(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetParameter(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetParameter_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    Format param;
    auto ret = stub_->SetParameter(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, GetParameter_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetParameter(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->GetParameter(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, GetParameter_Parcel_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetParameter(_)).WillOnce(Return(MSERR_INVALID_OPERATION));
    auto ret = stub_->GetParameter(data, reply);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
    EXPECT_EQ(MSERR_INVALID_OPERATION, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, GetParameter_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    Format param;
    auto ret = stub_->GetParameter(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Configure_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    Format param;
    MediaParcel::MetaMarshalling(data, param);
    EXPECT_CALL(*mockService_, Configure(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Configure(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Configure_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    Format param;
    auto ret = stub_->Configure(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Prepare_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Prepare()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Prepare(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Prepare_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Prepare();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Start_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Start()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Start(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Start_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Start();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Pause_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Pause()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Pause(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Pause_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Pause();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Resume_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Resume()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Resume(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Resume_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Resume();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Flush_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Flush()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Flush(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Flush_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Flush();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Stop_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Stop()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Stop(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Stop_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Stop();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Reset_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Reset()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Reset(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Reset_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Reset();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, Release_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, Release()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->Release(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, Release_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->Release();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetVolume_Parcel_001, TestSize.Level0)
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

HWTEST_F(LppAudioStreamerStubUnitTest, SetVolume_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->SetVolume(0.5f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetLoudnessGain_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteFloat(5.0f);
    EXPECT_CALL(*mockService_, SetLoudnessGain(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetLoudnessGain(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetLoudnessGain_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->SetLoudnessGain(5.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetPlaybackSpeed_Parcel_001, TestSize.Level0)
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

HWTEST_F(LppAudioStreamerStubUnitTest, SetPlaybackSpeed_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->SetPlaybackSpeed(2.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, ReturnFrames_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, ReturnFrames(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->ReturnFrames(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, ReturnFrames_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto packet = OHOS::sptr<LppDataPacket>::MakeSptr();
    auto ret = stub_->ReturnFrames(packet);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, ReturnFrames_NonParcel_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    EXPECT_CALL(*mockService_, ReturnFrames(_)).WillOnce(Return(MSERR_INVALID_VAL));
    auto ret = stub_->ReturnFrames(nullptr);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, RegisterCallback_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, RegisterCallback()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->RegisterCallback(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, RegisterCallback_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->RegisterCallback();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetListenerObject_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteRemoteObject(nullptr);
    auto ret = stub_->SetListenerObject(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_NO_MEMORY, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetListenerObject_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    auto ret = stub_->SetListenerObject(nullptr);
    EXPECT_EQ(MSERR_NO_MEMORY, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetLppAudioStreamerCallback_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, SetLppAudioStreamerCallback(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetLppAudioStreamerCallback(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetLppAudioStreamerCallback_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->SetLppAudioStreamerCallback();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetLppVideoStreamerId_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    data.WriteString("video_id_001");
    EXPECT_CALL(*mockService_, SetLppVideoStreamerId(_)).WillOnce(Return(MSERR_OK));
    auto ret = stub_->SetLppVideoStreamerId(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(MSERR_OK, reply.ReadInt32());
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetLppVideoStreamerId_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto ret = stub_->SetLppVideoStreamerId("video_id_001");
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, GetStreamerId_Parcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    EXPECT_CALL(*mockService_, GetStreamerId()).WillOnce(Return("stream_id_123"));
    auto ret = stub_->GetStreamerId(data, reply);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ("stream_id_123", reply.ReadString());
}

HWTEST_F(LppAudioStreamerStubUnitTest, GetStreamerId_NonParcel_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->lppAudioPlayerServer_ = nullptr;
    auto id = stub_->GetStreamerId();
    EXPECT_EQ("", id);
}

HWTEST_F(LppAudioStreamerStubUnitTest, OnRemoteRequest_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"IStandardLppAudioStreamerService");
    EXPECT_CALL(*mockService_, Prepare()).WillOnce(Return(MSERR_OK));
    auto ret = stub_->OnRemoteRequest(IStandardLppAudioStreamerService::PREPARE, data, reply, option);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, OnRemoteRequest_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"InvalidDescriptor");
    auto ret = stub_->OnRemoteRequest(IStandardLppAudioStreamerService::PREPARE, data, reply, option);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, OnRemoteRequest_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"IStandardLppAudioStreamerService");
    auto ret = stub_->OnRemoteRequest(9999, data, reply, option);
    EXPECT_NE(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, OnRemoteRequest_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"IStandardLppAudioStreamerService");
    auto ret = stub_->OnRemoteRequest(9999, data, reply, option);
    EXPECT_NE(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerStubUnitTest, SetPlayerFuncs_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->playerFuncs_.clear();
    EXPECT_TRUE(stub_->playerFuncs_.empty());
    stub_->SetPlayerFuncs();
    EXPECT_FALSE(stub_->playerFuncs_.empty());
    auto it = stub_->playerFuncs_.find(IStandardLppAudioStreamerService::INIT);
    EXPECT_NE(stub_->playerFuncs_.end(), it);
}

HWTEST_F(LppAudioStreamerStubUnitTest, FillPlayerFuncPart1_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, stub_);
    stub_->playerFuncs_.clear();
    stub_->FillPlayerFuncPart1();
    EXPECT_EQ(stub_->playerFuncs_.size(),
        static_cast<size_t>(IStandardLppAudioStreamerService::MAX_IPC_ID));
}
} // namespace Media
} // namespace OHOS
