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
#include "lpp_audio_streamer_server_unit_test.h"

namespace OHOS {
namespace Media {
using namespace testing;
using namespace testing::ext;

void LppAudioStreamerServerUnitTest::SetUpTestCase(void) {}
void LppAudioStreamerServerUnitTest::TearDownTestCase(void) {}

void LppAudioStreamerServerUnitTest::SetUp(void)
{
    server_ = std::make_shared<LppAudioStreamerServer>();
    mockEngine_ = std::make_shared<MockILppAudioStreamerEngine>();
    callback_ = std::make_shared<TestAudioStreamerCallback>();
}

void LppAudioStreamerServerUnitTest::TearDown(void)
{
    server_ = nullptr;
    mockEngine_ = nullptr;
    callback_ = nullptr;
}

void LppAudioStreamerServerUnitTest::TransitionToState(LppAudioState state)
{
    server_->state_ = state;
}

HWTEST_F(LppAudioStreamerServerUnitTest, Create_001, TestSize.Level0)
{
    auto server = LppAudioStreamerServer::Create();
    ASSERT_NE(nullptr, server);
    auto ret = server->Release();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Init_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Init(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->Init("audio/mp4a-latm");
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Init_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Init("audio/mp4a-latm");
    EXPECT_NE(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLppVideoStreamerId_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetLppVideoStreamerId(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetLppVideoStreamerId("video_streamer_001");
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLppVideoStreamerId_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetLppVideoStreamerId("video_streamer_001");
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, GetStreamerId_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, GetStreamerId()).WillOnce(Return("audio_id_123"));
    auto id = server_->GetStreamerId();
    EXPECT_EQ("audio_id_123", id);
}

HWTEST_F(LppAudioStreamerServerUnitTest, GetStreamerId_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto id = server_->GetStreamerId();
    EXPECT_EQ("", id);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetParameter_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    Format param;
    param.PutIntValue("test_key", 100);
    auto ret = server_->SetParameter(param);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, GetParameter_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    Format param;
    param.PutIntValue("stored_key", 42);
    server_->param_ = param;
    Format out;
    auto ret = server_->GetParameter(out);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, GetParameter_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    Format out;
    auto ret = server_->GetParameter(out);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Configure_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Init(_)).WillOnce(Return(MSERR_OK));
    EXPECT_CALL(*mockEngine_, Configure(_)).WillOnce(Return(MSERR_OK));
    Format param;
    param.PutIntValue("codec_key", 1);
    auto ret = server_->Configure(param);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Configure_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::RELEASED);
    server_->streamerEngine_ = mockEngine_;
    Format param;
    auto ret = server_->Configure(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Configure_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Init(_)).WillOnce(Return(MSERR_OK));
    EXPECT_CALL(*mockEngine_, Configure(_)).WillOnce(Return(MSERR_INVALID_OPERATION));
    Format param;
    auto ret = server_->Configure(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Prepare_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::INITIALIZED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Prepare()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Prepare();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Prepare_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Prepare();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Prepare_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::INITIALIZED);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Prepare();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Start_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::READY);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Start()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Start();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Start_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Start();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Pause_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::STARTING);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Pause()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Pause();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Pause_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Pause();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Resume_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::PAUSED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Resume()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Resume();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Resume_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Resume();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Flush_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::PAUSED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Flush()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Flush();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Flush_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Flush();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Stop_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::STARTING);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Stop()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Stop();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Stop_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Stop();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Reset_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::STOPPED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Reset()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Reset();
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(nullptr, server_->streamerEngine_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Reset_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::STOPPED);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Reset();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Release_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Release();
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(nullptr, server_->streamerEngine_);
    EXPECT_EQ(LppAudioState::RELEASED, server_->state_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, Release_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Release();
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(LppAudioState::RELEASED, server_->state_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetVolume_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetVolume(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetVolume(0.5f);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetVolume_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetVolume(0.5f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLoudnessGain_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::ERROR);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->SetLoudnessGain(0.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLoudnessGain_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->SetLoudnessGain(-100.0f);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
    ret = server_->SetLoudnessGain(25.0f);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLoudnessGain_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetLoudnessGain(0.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLoudnessGain_004, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetLoudnessGain(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetLoudnessGain(10.0f);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetPlaybackSpeed_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetPlaybackSpeed(1.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetPlaybackSpeed_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->SetPlaybackSpeed(0.1f);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
    ret = server_->SetPlaybackSpeed(5.0f);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetPlaybackSpeed_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetPlaybackSpeed(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetPlaybackSpeed(2.0f);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, ReturnFrames_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto packet = OHOS::sptr<LppDataPacket>::MakeSptr();
    auto ret = server_->ReturnFrames(packet);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, ReturnFrames_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->ReturnFrames(nullptr);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, ReturnFrames_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto packet = OHOS::sptr<LppDataPacket>::MakeSptr();
    EXPECT_CALL(*mockEngine_, ReturnFrames(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->ReturnFrames(packet);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, RegisterCallback_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->RegisterCallback();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, RegisterCallback_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetObs(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->RegisterCallback();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLppAudioStreamerCallback_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    auto ret = server_->SetLppAudioStreamerCallback(nullptr);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, SetLppAudioStreamerCallback_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    ASSERT_NE(nullptr, callback_);
    auto ret = server_->SetLppAudioStreamerCallback(callback_);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_NE(nullptr, server_->lppAudioStreamerCb_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnError_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = nullptr;
    server_->OnError(MSERR_INVALID_OPERATION, "test error");
    EXPECT_EQ(LppAudioState::ERROR, server_->state_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnError_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = callback_;
    server_->OnError(MSERR_INVALID_VAL, "error msg");
    EXPECT_EQ(LppAudioState::ERROR, server_->state_);
    EXPECT_TRUE(callback_->errorCalled_);
    EXPECT_EQ(static_cast<int32_t>(MSERR_INVALID_VAL), callback_->lastErrorCode_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnDataNeeded_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = nullptr;
    server_->OnDataNeeded(1024);
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnDataNeeded_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = callback_;
    server_->OnDataNeeded(2048);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(AudioStreamerOnInfoType::INFO_TYPE_LPP_AUDIO_DATA_NEEDED, callback_->lastInfoType_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnPositionUpdated_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = callback_;
    server_->OnPositionUpdated(5000);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(AudioStreamerOnInfoType::INFO_TYPE_LPP_AUDIO_POSITION_UPDATE, callback_->lastInfoType_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnEos_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::STARTING);
    server_->lppAudioStreamerCb_ = nullptr;
    server_->OnEos();
    EXPECT_EQ(LppAudioState::EOS, server_->state_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnEos_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::STARTING);
    server_->lppAudioStreamerCb_ = callback_;
    server_->OnEos();
    EXPECT_EQ(LppAudioState::EOS, server_->state_);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(AudioStreamerOnInfoType::INFO_TYPE_LPP_AUDIO_EOS, callback_->lastInfoType_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnInterrupted_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = callback_;
    server_->OnInterrupted(1, 2);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(AudioStreamerOnInfoType::INFO_TYPE_LPP_AUDIO_INTERRUPT, callback_->lastInfoType_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnInterrupted_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = nullptr;
    server_->OnInterrupted(1, 2);
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnDeviceChanged_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = callback_;
    server_->OnDeviceChanged(3);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(AudioStreamerOnInfoType::INFO_TYPE_LPP_AUDIO_DEVICE_CHANGE, callback_->lastInfoType_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, OnDeviceChanged_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->lppAudioStreamerCb_ = nullptr;
    server_->OnDeviceChanged(3);
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, StateEnter_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    bool ret = server_->StateEnter(LppAudioState::INITIALIZED);
    EXPECT_TRUE(ret);
    EXPECT_EQ(LppAudioState::INITIALIZED, server_->state_);
    ret = server_->StateEnter(LppAudioState::INITIALIZED);
    EXPECT_FALSE(ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, StateCheck_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::READY);
    bool ret = server_->StateCheck(LppAudioState::READY);
    EXPECT_TRUE(ret);
    ret = server_->StateCheck(LppAudioState::CREATED);
    EXPECT_FALSE(ret);
}

HWTEST_F(LppAudioStreamerServerUnitTest, ErrorCheck_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    bool ret = server_->ErrorCheck(MSERR_OK);
    EXPECT_TRUE(ret);
    EXPECT_EQ(LppAudioState::CREATED, server_->state_);
}

HWTEST_F(LppAudioStreamerServerUnitTest, ErrorCheck_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(LppAudioState::CREATED);
    bool ret = server_->ErrorCheck(MSERR_INVALID_OPERATION);
    EXPECT_FALSE(ret);
    EXPECT_EQ(LppAudioState::ERROR, server_->state_);
}
} // namespace Media
} // namespace OHOS
