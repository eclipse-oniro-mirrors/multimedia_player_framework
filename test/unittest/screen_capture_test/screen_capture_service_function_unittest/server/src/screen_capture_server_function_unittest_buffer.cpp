/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "image_source.h"
#include "image_type.h"
#include "media_dfx.h"
#include "media_errors.h"
#include "media_log.h"
#include "media_utils.h"
#include "param_wrapper.h"
#include "pixel_map.h"
#include "scope_guard.h"
#include "screen_capture_server_function_unittest.h"
#include "ui_extension_ability_connection.h"
#include "uri_helper.h"
#include <sys/stat.h>
#include <unistd.h>

using namespace testing::ext;
using namespace OHOS::Media::ScreenCaptureTestParam;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
HWTEST_F(ScreenCaptureServerFunctionTest, StopVideoCapture_001, TestSize.Level2)
{
    // Given: 预置非空 virtualScreen_、consumer_ 为空，验证虚拟屏清理副作用
    screenCaptureServer_->consumer_ = nullptr;
    screenCaptureServer_->virtualScreen_ = MakeTestVirtualScreen(Rosen::SCREEN_ID_INVALID);
    ASSERT_NE(screenCaptureServer_->virtualScreen_, nullptr);
    ASSERT_EQ(screenCaptureServer_->StopVideoCapture(), MSERR_OK);
    // 断言函数副作用：virtualScreen_ 与 consumer_ 被清理
    ASSERT_EQ(screenCaptureServer_->virtualScreen_, nullptr);
    ASSERT_EQ(screenCaptureServer_->consumer_, nullptr);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StopVideoCapture_002, TestSize.Level2)
{
    // Given: 预置非空 consumer_，验证非空 consumer 分支被清理
    screenCaptureServer_->virtualScreen_ = MakeTestVirtualScreen(Rosen::SCREEN_ID_INVALID);
    screenCaptureServer_->consumer_ = OHOS::Surface::CreateSurfaceAsConsumer();
    ASSERT_NE(screenCaptureServer_->consumer_, nullptr);
    ASSERT_EQ(screenCaptureServer_->StopVideoCapture(), MSERR_OK);
    // 断言副作用：非空 consumer_ 分支被执行后 consumer_ 被置空
    ASSERT_EQ(screenCaptureServer_->virtualScreen_, nullptr);
    ASSERT_EQ(screenCaptureServer_->consumer_, nullptr);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StopVideoCapture_003, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    screenCaptureServer_->consumer_ = OHOS::Surface::CreateSurfaceAsConsumer();
    ASSERT_EQ(screenCaptureServer_->StopVideoCapture(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->virtualScreen_, nullptr);
    ASSERT_EQ(screenCaptureServer_->consumer_, nullptr);
}


/**
 * @tc.name: AcquireAudioBuffer_NotActive_001
 * @tc.desc: AcquireAudioBuffer rejected when capture is not STARTED/RESUMED (L2819)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, AcquireAudioBuffer_NotActive_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->micAudioCapture_ = nullptr;
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    std::shared_ptr<AudioBuffer> audioBuffer;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::MIC),
        MSERR_INVALID_OPERATION);
}

/**
 * @tc.name: AcquireAudioBuffer_UnsupportedType_001
 * @tc.desc: AcquireAudioBuffer returns MSERR_UNKNOWN for unsupported source type (L2832)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, AcquireAudioBuffer_UnsupportedType_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->micAudioCapture_ = nullptr;
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    std::shared_ptr<AudioBuffer> audioBuffer;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::SOURCE_INVALID),
        MSERR_UNKNOWN);
}

/**
 * @tc.name: ReleaseAudioBuffer_NotActive_001
 * @tc.desc: ReleaseAudioBuffer rejected when capture is not STARTED/RESUMED (L2844)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_NotActive_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->micAudioCapture_ = nullptr;
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::ALL_PLAYBACK), MSERR_INVALID_OPERATION);
}

/**
 * @tc.name: ReleaseAudioBuffer_UnsupportedType_001
 * @tc.desc: ReleaseAudioBuffer returns MSERR_UNKNOWN for unsupported source type (L2859)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_UnsupportedType_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->micAudioCapture_ = nullptr;
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::SOURCE_INVALID), MSERR_UNKNOWN);
}

/**
 * @tc.name: ReleaseAudioBuffer_MicSuccess_001
 * @tc.desc: ReleaseAudioBuffer mic recording success path (L2859-2861)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_MicSuccess_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.micCapInfo, "MicAd", false);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    auto buf = std::make_unique<uint8_t[]>(10);
    wrapper->availBuffers_.push_back(
        std::make_shared<CacheBuffer>(std::move(buf), 10, 0, 0, AudioCaptureSourceType::MIC));
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::MIC), MSERR_OK);
    EXPECT_TRUE(wrapper->availBuffers_.empty());
    screenCaptureServer_->micAudioCapture_ = nullptr;
}

/**
 * @tc.name: ReleaseAudioBuffer_SourceDefaultSuccess_001
 * @tc.desc: ReleaseAudioBuffer SOURCE_DEFAULT mic recording success (L2859-2861)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_SourceDefaultSuccess_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.micCapInfo, "MicAd", false);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    auto buf = std::make_unique<uint8_t[]>(10);
    wrapper->availBuffers_.push_back(
        std::make_shared<CacheBuffer>(std::move(buf), 10, 0, 0, AudioCaptureSourceType::SOURCE_DEFAULT));
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::SOURCE_DEFAULT), MSERR_OK);
    EXPECT_TRUE(wrapper->availBuffers_.empty());
    screenCaptureServer_->micAudioCapture_ = nullptr;
}

/**
 * @tc.name: ReleaseAudioBuffer_InnerAllPlaybackSuccess_001
 * @tc.desc: ReleaseAudioBuffer ALL_PLAYBACK inner recording success (L2863-2865)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_InnerAllPlaybackSuccess_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo, "InnAd", true);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    auto buf = std::make_unique<uint8_t[]>(10);
    wrapper->availBuffers_.push_back(
        std::make_shared<CacheBuffer>(std::move(buf), 10, 0, 0, AudioCaptureSourceType::ALL_PLAYBACK));
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::ALL_PLAYBACK), MSERR_OK);
    EXPECT_TRUE(wrapper->availBuffers_.empty());
    screenCaptureServer_->innerAudioCapture_ = nullptr;
}

/**
 * @tc.name: ReleaseAudioBuffer_InnerAppPlaybackSuccess_001
 * @tc.desc: ReleaseAudioBuffer APP_PLAYBACK inner recording success (L2863-2865)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_InnerAppPlaybackSuccess_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo, "InnAd", true);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    auto buf = std::make_unique<uint8_t[]>(10);
    wrapper->availBuffers_.push_back(
        std::make_shared<CacheBuffer>(std::move(buf), 10, 0, 0, AudioCaptureSourceType::APP_PLAYBACK));
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::APP_PLAYBACK), MSERR_OK);
    EXPECT_TRUE(wrapper->availBuffers_.empty());
    screenCaptureServer_->innerAudioCapture_ = nullptr;
}

/**
 * @tc.name: ReleaseAudioBuffer_MicNotRecording_001
 * @tc.desc: ReleaseAudioBuffer mic wrapper set but not recording -> else branch (L2859 true, L2860 false)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_MicNotRecording_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.micCapInfo, "MicAd", false);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_STOPED;
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::MIC), MSERR_UNKNOWN);
    screenCaptureServer_->micAudioCapture_ = nullptr;
}

/**
 * @tc.name: ReleaseAudioBuffer_InnerNotRecording_001
 * @tc.desc: ReleaseAudioBuffer inner wrapper set but not recording -> else branch (L2863 true, L2864 false)
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, ReleaseAudioBuffer_InnerNotRecording_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo, "InnAd", true);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_STOPED;
    EXPECT_EQ(screenCaptureServer_->ReleaseAudioBuffer(AudioCaptureSourceType::ALL_PLAYBACK), MSERR_UNKNOWN);
    screenCaptureServer_->innerAudioCapture_ = nullptr;
}

} // namespace Media
} // namespace OHOS
