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
#include "lpp_video_streamer_server_unit_test.h"

namespace OHOS {
namespace Media {
using namespace testing;
using namespace testing::ext;

void LppVideoStreamerServerUnitTest::SetUpTestCase(void) {}
void LppVideoStreamerServerUnitTest::TearDownTestCase(void) {}

void LppVideoStreamerServerUnitTest::SetUp(void)
{
    server_ = std::make_shared<LppVideoStreamerServer>();
    mockEngine_ = std::make_shared<MockILppVideoStreamerEngine>();
    callback_ = std::make_shared<TestVideoStreamerCallback>();
}

void LppVideoStreamerServerUnitTest::TearDown(void)
{
    server_ = nullptr;
    mockEngine_ = nullptr;
    callback_ = nullptr;
}

void LppVideoStreamerServerUnitTest::TransitionToState(VideoState state)
{
    server_->state_ = state;
}

HWTEST_F(LppVideoStreamerServerUnitTest, Create_001, TestSize.Level0)
{
    auto server = LppVideoStreamerServer::Create();
    ASSERT_NE(nullptr, server);
    auto ret = server->Release();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Init_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Init(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->Init("video/avc");
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Init_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Init("video/avc");
    EXPECT_NE(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetParameter_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetParameter(_)).WillOnce(Return(MSERR_OK));
    Format param;
    param.PutIntValue("key", 1);
    auto ret = server_->SetParameter(param);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetParameter_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    Format param;
    auto ret = server_->SetParameter(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetParameter_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    Format param;
    param.PutIntValue("stored_key", 42);
    server_->param_ = param;
    Format out;
    auto ret = server_->GetParameter(out);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Configure_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Init(_)).WillOnce(Return(MSERR_OK));
    EXPECT_CALL(*mockEngine_, Configure(_)).WillOnce(Return(MSERR_OK));
    Format param;
    auto ret = server_->Configure(param);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Configure_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::RELEASED);
    server_->streamerEngine_ = mockEngine_;
    Format param;
    auto ret = server_->Configure(param);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Prepare_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::INITIALIZED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Prepare()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Prepare();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Prepare_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Prepare();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Prepare_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::INITIALIZED);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Prepare();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Start_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    auto ret = server_->Start();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StartDecode_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::READY);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, StartDecode()).WillOnce(Return(MSERR_OK));
    auto ret = server_->StartDecode();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StartDecode_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->StartDecode();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StartDecode_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::READY);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->StartDecode();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StartRender_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::DECODING);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, StartRender()).WillOnce(Return(MSERR_OK));
    auto ret = server_->StartRender();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StartRender_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->StartRender();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Pause_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::RENDERING);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Pause()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Pause();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Pause_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Pause();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Resume_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::PAUSED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Resume()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Resume();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Resume_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Resume();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Flush_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::PAUSED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Flush()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Flush();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Flush_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Flush();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Stop_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::RENDERING);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Stop()).WillOnce(Return(MSERR_OK));
    auto ret = server_->Stop();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Stop_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->Stop();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Reset_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::STOPPED);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Reset()).Times(AtLeast(0));
    EXPECT_CALL(*mockEngine_, Stop()).Times(AtLeast(0));
    auto ret = server_->Reset();
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(nullptr, server_->streamerEngine_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Reset_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::STOPPED);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->Reset();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, Release_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, Reset()).Times(AtLeast(0));
    EXPECT_CALL(*mockEngine_, Stop()).Times(AtLeast(0));
    auto ret = server_->Release();
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_EQ(VideoState::RELEASED, server_->state_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetOutputSurface_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetVideoSurface(_)).WillOnce(Return(MSERR_OK));
    sptr<Surface> surface = Surface::CreateSurfaceAsConsumer();
    auto ret = server_->SetOutputSurface(surface);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetOutputSurface_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    sptr<Surface> surface = Surface::CreateSurfaceAsConsumer();
    auto ret = server_->SetOutputSurface(surface);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetSyncAudioStreamer_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    auto ret = server_->SetSyncAudioStreamer(nullptr);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetTargetStartFrame_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::READY);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetTargetStartFrame(_, _)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetTargetStartFrame(1000, 500);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetTargetStartFrame_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->SetTargetStartFrame(1000, 500);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetVolume_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    auto ret = server_->SetVolume(0.5f);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetPlaybackSpeed_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetPlaybackSpeed(1.0f);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetPlaybackSpeed_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->SetPlaybackSpeed(0.1f);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
    ret = server_->SetPlaybackSpeed(5.0f);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetPlaybackSpeed_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetPlaybackSpeed(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetPlaybackSpeed(2.0f);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, ReturnFrames_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto packet = OHOS::sptr<LppDataPacket>::MakeSptr();
    auto ret = server_->ReturnFrames(packet);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, ReturnFrames_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->ReturnFrames(nullptr);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, ReturnFrames_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    auto packet = OHOS::sptr<LppDataPacket>::MakeSptr();
    EXPECT_CALL(*mockEngine_, ReturnFrames(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->ReturnFrames(packet);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, RegisterCallback_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->RegisterCallback();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, RegisterCallback_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetObs(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->RegisterCallback();
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetLppVideoStreamerCallback_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    auto ret = server_->SetLppVideoStreamerCallback(nullptr);
    EXPECT_EQ(MSERR_INVALID_VAL, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetLppVideoStreamerCallback_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    ASSERT_NE(nullptr, callback_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetLppVideoStreamerCallback(callback_);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetLppVideoStreamerCallback_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    ASSERT_NE(nullptr, callback_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetObs(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetLppVideoStreamerCallback(callback_);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetLatestPts_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, GetLatestPts(_)).WillOnce(Return(MSERR_OK));
    int64_t pts = 0;
    auto ret = server_->GetLatestPts(pts);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetLatestPts_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    int64_t pts = 0;
    auto ret = server_->GetLatestPts(pts);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetLppAudioStreamerId_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, SetLppAudioStreamerId(_)).WillOnce(Return(MSERR_OK));
    auto ret = server_->SetLppAudioStreamerId("audio_id_001");
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, SetLppAudioStreamerId_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto ret = server_->SetLppAudioStreamerId("audio_id_001");
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetStreamerId_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, GetStreamerId()).WillOnce(Return("video_id_123"));
    auto id = server_->GetStreamerId();
    EXPECT_EQ("video_id_123", id);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetStreamerId_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    auto id = server_->GetStreamerId();
    EXPECT_EQ("", id);
}

HWTEST_F(LppVideoStreamerServerUnitTest, RenderFirstFrame_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::DECODING);
    server_->isFirstFrameDecoded_.store(true);
    server_->isFirstFrameRendered_.store(false);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, RenderFirstFrame()).WillOnce(Return(MSERR_OK));
    auto ret = server_->RenderFirstFrame();
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_TRUE(server_->isFirstFrameRendered_.load());
}

HWTEST_F(LppVideoStreamerServerUnitTest, RenderFirstFrame_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    server_->isFirstFrameDecoded_.store(true);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->RenderFirstFrame();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, RenderFirstFrame_003, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::DECODING);
    server_->isFirstFrameDecoded_.store(false);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->RenderFirstFrame();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, RenderFirstFrame_004, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::DECODING);
    server_->isFirstFrameDecoded_.store(true);
    server_->isFirstFrameRendered_.store(true);
    server_->streamerEngine_ = mockEngine_;
    auto ret = server_->RenderFirstFrame();
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetShareBufferFd_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = mockEngine_;
    EXPECT_CALL(*mockEngine_, GetShareBufferFd(_)).WillOnce(Return(MSERR_OK));
    int32_t fd = -1;
    auto ret = server_->GetShareBufferFd(fd);
    EXPECT_EQ(MSERR_OK, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, GetShareBufferFd_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->streamerEngine_ = nullptr;
    int32_t fd = -1;
    auto ret = server_->GetShareBufferFd(fd);
    EXPECT_EQ(MSERR_INVALID_OPERATION, ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnDataNeeded_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = nullptr;
    server_->OnDataNeeded(1024, 10);
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnDataNeeded_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = callback_;
    server_->OnDataNeeded(2048, 20);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(VideoStreamerOnInfoType::VIDEO_INFO_TYPE_LPP_DATA_NEEDED, callback_->lastInfoType_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnAnchorUpdateNeeded_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    int64_t anchorPts = 0;
    int64_t anchorClk = 0;
    bool ret = server_->OnAnchorUpdateNeeded(anchorPts, anchorClk);
    EXPECT_FALSE(ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnError_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = nullptr;
    server_->OnError(MSERR_INVALID_OPERATION, "test error");
    EXPECT_FALSE(callback_->errorCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnError_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = callback_;
    server_->OnError(MSERR_INVALID_VAL, "error msg");
    EXPECT_TRUE(callback_->errorCalled_);
    EXPECT_EQ(static_cast<int32_t>(MSERR_INVALID_VAL), callback_->lastErrorCode_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnEos_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::RENDERING);
    server_->callback_ = nullptr;
    server_->OnEos();
    EXPECT_EQ(VideoState::EOS, server_->state_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnEos_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::RENDERING);
    server_->callback_ = callback_;
    server_->OnEos();
    EXPECT_EQ(VideoState::EOS, server_->state_);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(VideoStreamerOnInfoType::VIDEO_INFO_TYPE_LPP_EOS, callback_->lastInfoType_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnRenderStarted_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = callback_;
    server_->OnRenderStarted();
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(VideoStreamerOnInfoType::VIDEO_INFO_TYPE_LPP_RENDER_STARTED, callback_->lastInfoType_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnRenderStarted_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = nullptr;
    server_->OnRenderStarted();
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnTargetArrived_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = callback_;
    server_->OnTargetArrived(5000, false);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(VideoStreamerOnInfoType::VIDEO_INFO_TYPE_LPP_TARGET_ARRIVED, callback_->lastInfoType_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnTargetArrived_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = nullptr;
    server_->OnTargetArrived(5000, true);
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnFirstFrameReady_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->isFirstFrameDecoded_.store(false);
    server_->callback_ = callback_;
    server_->OnFirstFrameReady();
    EXPECT_TRUE(server_->isFirstFrameDecoded_.load());
    EXPECT_TRUE(callback_->infoCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnFirstFrameReady_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->isFirstFrameDecoded_.store(true);
    server_->callback_ = callback_;
    server_->OnFirstFrameReady();
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnStreamChanged_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = callback_;
    Format format;
    server_->OnStreamChanged(format);
    EXPECT_TRUE(callback_->infoCalled_);
    EXPECT_EQ(VideoStreamerOnInfoType::VIDEO_INFO_TYPE_LPP_STREAM_CHANGED, callback_->lastInfoType_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, OnStreamChanged_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    server_->callback_ = nullptr;
    Format format;
    server_->OnStreamChanged(format);
    EXPECT_FALSE(callback_->infoCalled_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StateEnter_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    bool ret = server_->StateEnter(VideoState::INITIALIZED);
    EXPECT_TRUE(ret);
    EXPECT_EQ(VideoState::INITIALIZED, server_->state_);
    ret = server_->StateEnter(VideoState::INITIALIZED);
    EXPECT_FALSE(ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, StateCheck_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::READY);
    bool ret = server_->StateCheck(VideoState::READY);
    EXPECT_TRUE(ret);
    ret = server_->StateCheck(VideoState::CREATED);
    EXPECT_FALSE(ret);
}

HWTEST_F(LppVideoStreamerServerUnitTest, ErrorCheck_001, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    bool ret = server_->ErrorCheck(MSERR_OK);
    EXPECT_TRUE(ret);
    EXPECT_EQ(VideoState::CREATED, server_->state_);
}

HWTEST_F(LppVideoStreamerServerUnitTest, ErrorCheck_002, TestSize.Level0)
{
    ASSERT_NE(nullptr, server_);
    TransitionToState(VideoState::CREATED);
    bool ret = server_->ErrorCheck(MSERR_INVALID_OPERATION);
    EXPECT_FALSE(ret);
    EXPECT_EQ(VideoState::ERROR, server_->state_);
}
} // namespace Media
} // namespace OHOS
