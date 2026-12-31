/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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

#include "audio_capturer_wrapper.h"
#include "media_errors.h"
#include "media_log.h"
#include "media_utils.h"
#include "mock/mock_audio_capturer.h"
#include "mock/mock_screen_capture_service_providers.h"
#include "screen_capture_server_function_unittest.h"
#include "screen_capture_server_manager.h"
#include <algorithm>
#include <notification_content.h>
#include <gtest/gtest.h>
#include <unistd.h>

using testing::Return;
using namespace testing::ext;
using namespace OHOS::Media::ScreenCaptureTestParam;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
using CaptureScene = ScreenCaptureServer::CaptureScene;

static constexpr int32_t MAX_LINE_COLOR_RGB = 0xFFFFFF;
static constexpr int32_t MIN_LINE_COLOR_ARGB = 0xFF000000;
static constexpr int32_t MIN_LINE_WIDTH = 1;
static const std::string BUTTON_NAME_MIC = "mic";

namespace {
// 用于统计OnCaptureContentChanged回调触发次数，验证NotifyCaptureContentChanged
// 在非存活分支下不触发回调（若提前返回失效，count_会变为1，断言可失败）
class ContentChangedCounter : public ScreenCaptureCallBack {
public:
    void OnError(ScreenCaptureErrorType errorType, int32_t errorCode) override {}
    void OnAudioBufferAvailable(bool isReady, AudioCaptureSourceType type) override {}
    void OnVideoBufferAvailable(bool isReady) override {}
    void OnStateChange(AVScreenCaptureStateCode stateCode) override {}
    void OnDisplaySelected(uint64_t displayId) override {}
    void OnCaptureContentChanged(AVScreenCaptureContentChangedEvent event, ScreenCaptureRect *area) override
    {
        ++count_;
    }
    void OnUserSelected(ScreenCaptureUserSelectionInfo selectionInfo) override {}
    void OnPrivacyProtect(AVScreenCapturePrivacyProtect privacyProtect) override {}
    int count_ = 0;
};
} // namespace

HWTEST_F(ScreenCaptureServerFunctionTest, HandleNotificationButton_MicButton_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    // 预置density_与实况通知内容，使UpdateLiveViewContent的重算副作用可观测
    screenCaptureServer_->density_ = 2.0f;
    screenCaptureServer_->capsulePxSize_ = 0;
    screenCaptureServer_->localLiveViewContent_ =
        std::make_shared<Notification::NotificationLocalLiveViewContent>();
    screenCaptureServer_->HandleNotificationButtonResponse(BUTTON_NAME_MIC);
    // mic分支调用UpdateMicrophoneEnabled，其调用链UpdateLiveViewContent按density_重算capsule px尺寸：
    // 若分支未执行或调用链中断，capsulePxSize_保持0，断言失败
    EXPECT_EQ(screenCaptureServer_->capsulePxSize_, screenCaptureServer_->capsuleVpSize_ * 2);
    EXPECT_EQ(screenCaptureServer_->capsulePxSize_, 36);
    // mic分支不应改变采集状态（若误入stop/pause/resume分支则失败）
    EXPECT_EQ(screenCaptureServer_->captureState_, AVScreenCaptureState::STARTED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, HandleNotificationButton_UnknownButton_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    // 预置density_使mic分支副作用可观测：若unknown按钮误入mic分支，capsulePxSize_会被重算为36
    screenCaptureServer_->density_ = 2.0f;
    screenCaptureServer_->capsulePxSize_ = 0;
    screenCaptureServer_->HandleNotificationButtonResponse("unknown_button");
    // unknown分支仅打日志，不得触发通知更新调用链（若误入mic分支则capsulePxSize_变为36，断言失败）
    EXPECT_EQ(screenCaptureServer_->capsulePxSize_, 0);
    // 也不得误入stop/pause/resume分支（否则captureState_改变，断言失败）
    EXPECT_EQ(screenCaptureServer_->captureState_, AVScreenCaptureState::STARTED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsCaptureScreen_DisplayIdNotInList_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->SetDisplayId(static_cast<uint64_t>(1));
    ASSERT_EQ(screenCaptureServer_->IsCaptureScreen(static_cast<uint64_t>(999)), false);
}

HWTEST_F(ScreenCaptureServerFunctionTest, NotifyCaptureContentChanged_NotAliveState_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    auto recorder = std::make_shared<ContentChangedCounter>();
    screenCaptureServer_->cbProxy_->SetCallback(recorder);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STOPPED;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    screenCaptureServer_->NotifyCaptureContentChanged(
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE, nullptr);
    // 非存活分支提前返回：回调不得触发（若IsState(CAP_ALIVE)保护失效，count_变为1，断言失败）
    EXPECT_EQ(recorder->count_, 0);
    // 事件不得被更新（若保护失效，curWindowEvent_被改为入参VISIBLE，断言失败）
    ASSERT_EQ(screenCaptureServer_->curWindowEvent_,
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, NotifyCaptureContentChanged_AliveState_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    screenCaptureServer_->NotifyCaptureContentChanged(
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE, nullptr);
    ASSERT_EQ(screenCaptureServer_->curWindowEvent_,
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsSetHighlightConfig_LineColorOutOfRange_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureConfig_.highlightConfig.lineThickness = MIN_LINE_WIDTH;
    screenCaptureServer_->captureConfig_.highlightConfig.lineColor = MAX_LINE_COLOR_RGB + 1;
    screenCaptureServer_->captureConfig_.highlightConfig.mode = ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED;
    screenCaptureServer_->captureConfig_.captureMode = CaptureMode::CAPTURE_SPECIFIED_WINDOW;
    ASSERT_EQ(screenCaptureServer_->IsSetHighlightConfig(), false);
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsSetHighlightConfig_WrongCaptureMode_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureConfig_.highlightConfig.lineThickness = MIN_LINE_WIDTH;
    screenCaptureServer_->captureConfig_.highlightConfig.lineColor = 0xFF;
    screenCaptureServer_->captureConfig_.highlightConfig.mode = ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED;
    screenCaptureServer_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    ASSERT_EQ(screenCaptureServer_->IsSetHighlightConfig(), false);
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsSetHighlightConfig_LineThicknessOutOfRange_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureConfig_.highlightConfig.lineThickness = 0;
    screenCaptureServer_->captureConfig_.highlightConfig.lineColor = 0xFF;
    screenCaptureServer_->captureConfig_.highlightConfig.mode = ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED;
    screenCaptureServer_->captureConfig_.captureMode = CaptureMode::CAPTURE_SPECIFIED_WINDOW;
    ASSERT_EQ(screenCaptureServer_->IsSetHighlightConfig(), false);
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsSetHighlightConfig_LineColorBelowARGBMin_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureConfig_.highlightConfig.lineThickness = MIN_LINE_WIDTH;
    screenCaptureServer_->captureConfig_.highlightConfig.lineColor = MIN_LINE_COLOR_ARGB - 1;
    screenCaptureServer_->captureConfig_.highlightConfig.mode = ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED;
    screenCaptureServer_->captureConfig_.captureMode = CaptureMode::CAPTURE_SPECIFIED_WINDOW;
    ASSERT_EQ(screenCaptureServer_->IsSetHighlightConfig(), false);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureStreamParams_BothIgnore_001, TestSize.Level2)
{
    SetValidConfig();
    config_.audioInfo.innerCapInfo.audioSampleRate = 0;
    config_.audioInfo.innerCapInfo.audioChannels = 0;
    config_.videoInfo.videoCapInfo.videoFrameWidth = 0;
    config_.videoInfo.videoCapInfo.videoFrameHeight = 0;
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureStreamParams_InnerCapInvalid_001, TestSize.Level2)
{
    SetValidConfig();
    config_.audioInfo.innerCapInfo.audioSampleRate = 1;
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureStreamParams_VideoCapInvalid_001, TestSize.Level2)
{
    SetValidConfig();
    config_.videoInfo.videoCapInfo.videoFrameWidth = -1;
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureStreamParams_SurfaceModeVideoInvalid_001, TestSize.Level2)
{
    SetValidConfig();
    screenCaptureServer_->captureConfig_ = config_;
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    screenCaptureServer_->surface_ = nullptr;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureFileParams_AudioEncInvalid_001, TestSize.Level2)
{
    RecorderInfo recorderInfo;
    SetRecorderInfo(recorderInfo);
    SetValidConfigFile(recorderInfo);
    config_.audioInfo.audioEncInfo.audioCodecformat = static_cast<AudioCodecFormat>(999);
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureFileParams_VideoEncInvalid_001, TestSize.Level2)
{
    RecorderInfo recorderInfo;
    SetRecorderInfo(recorderInfo);
    SetValidConfigFile(recorderInfo);
    config_.videoInfo.videoEncInfo.videoCodec = static_cast<VideoCodecFormat>(999);
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureFileParams_InnerCapInvalid_001, TestSize.Level2)
{
    RecorderInfo recorderInfo;
    SetRecorderInfo(recorderInfo);
    SetValidConfigFile(recorderInfo);
    config_.audioInfo.innerCapInfo.audioSampleRate = 1;
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureFileParams_VideoCapInvalid_001, TestSize.Level2)
{
    RecorderInfo recorderInfo;
    SetRecorderInfo(recorderInfo);
    SetValidConfigFile(recorderInfo);
    config_.videoInfo.videoCapInfo.videoFrameWidth = -1;
    screenCaptureServer_->captureConfig_ = config_;
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitAudioCap_AppPlaybackSource_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    AudioCaptureInfo audioInfo = {
        .audioSampleRate = 48000,
        .audioChannels = 2,
        .audioSource = AudioCaptureSourceType::APP_PLAYBACK,
        .state = AVScreenCaptureParamValidationState::VALIDATION_VALID,
    };
    ASSERT_EQ(screenCaptureServer_->InitAudioCap(audioInfo), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSource,
        AudioCaptureSourceType::APP_PLAYBACK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitAudioCap_MicSource_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    AudioCaptureInfo audioInfo = {
        .audioSampleRate = 48000,
        .audioChannels = 2,
        .audioSource = AudioCaptureSourceType::MIC,
        .state = AVScreenCaptureParamValidationState::VALIDATION_VALID,
    };
    ASSERT_EQ(screenCaptureServer_->InitAudioCap(audioInfo), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSource, AudioCaptureSourceType::MIC);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitAudioCap_NotInConfigState_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    AudioCaptureInfo audioInfo = {
        .audioSampleRate = 48000,
        .audioChannels = 2,
        .audioSource = AudioCaptureSourceType::MIC,
        .state = AVScreenCaptureParamValidationState::VALIDATION_VALID,
    };
    ASSERT_EQ(screenCaptureServer_->InitAudioCap(audioInfo), MSERR_INVALID_OPERATION_CREATE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitVideoCap_ContentOnlyMultiTask_Rejected_001, TestSize.Level2)
{
    SetValidConfig();
    config_.captureMode = CaptureMode::CAPTURE_SPECIFIED_WINDOW_CONTENT_ONLY;
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(config_.captureMode), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->SetDataType(config_.dataType), MSERR_OK);
    VideoCaptureInfo videoInfo = {
        .videoFrameWidth = 720,
        .videoFrameHeight = 1280,
        .videoSource = VIDEO_SOURCE_SURFACE_RGBA,
        .state = AVScreenCaptureParamValidationState::VALIDATION_VALID,
        .taskIDs = {100, 200},
    };
    ASSERT_EQ(screenCaptureServer_->InitVideoCap(videoInfo), MSERR_INVALID_VAL);
    EXPECT_TRUE(screenCaptureServer_->missionInfos_.empty()); // the window ledger is not populated on rejection
    EXPECT_TRUE(screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.taskIDs.empty()); // parameters not stored
    // the config is left untouched: the default 0x0 video reads as "video ignored" at start
    EXPECT_EQ(screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state,
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE);
}

// a non-window scene never keeps a window ledger, even when taskIDs are supplied
HWTEST_F(ScreenCaptureServerFunctionTest, InitVideoCap_NonWindowScene_EmptyLedger_001, TestSize.Level2)
{
    SetValidConfig();
    config_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(config_.captureMode), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->SetDataType(config_.dataType), MSERR_OK);
    VideoCaptureInfo videoInfo = {
        .videoFrameWidth = 720,
        .videoFrameHeight = 1280,
        .videoSource = VIDEO_SOURCE_SURFACE_RGBA,
        .state = AVScreenCaptureParamValidationState::VALIDATION_VALID,
        .taskIDs = {100, 200},
    };
    ASSERT_EQ(screenCaptureServer_->InitVideoCap(videoInfo), MSERR_OK);
    EXPECT_TRUE(screenCaptureServer_->missionInfos_.empty());
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitVideoCap_NotInConfigState_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    VideoCaptureInfo videoInfo = {
        .videoFrameWidth = 720,
        .videoFrameHeight = 1280,
        .videoSource = VIDEO_SOURCE_SURFACE_RGBA,
        .state = AVScreenCaptureParamValidationState::VALIDATION_VALID,
    };
    ASSERT_EQ(screenCaptureServer_->InitVideoCap(videoInfo), MSERR_INVALID_OPERATION_CREATE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, GenerateThreadNameByPrefix_001, TestSize.Level2)
{
    std::string result = screenCaptureServer_->GenerateThreadNameByPrefix("TestPrefix_");
    ASSERT_EQ(result.find("TestPrefix_"), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureMode_ExtendedScreen_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckCaptureMode(CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureMode_InvalidMode_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckCaptureMode(static_cast<CaptureMode>(999)), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckDataType_InvalidType_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckDataType(static_cast<DataType>(999)), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureMode_HomeScreen_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_HOME_SCREEN), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.captureMode, CaptureMode::CAPTURE_HOME_SCREEN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureMode_ExtendedScreen_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.captureMode, CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetDataType_OriginalStream_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetDataType(DataType::ORIGINAL_STREAM), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.dataType, DataType::ORIGINAL_STREAM);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetDataType_CaptureFile_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetDataType(DataType::CAPTURE_FILE), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.dataType, DataType::CAPTURE_FILE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetDataType_Invalid_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetDataType(static_cast<DataType>(999)), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetOutputFile_InvalidFd_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetOutputFile(-1), MSERR_INVALID_FD);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetOutputFile_ValidFd_001, TestSize.Level2)
{
    int32_t fd = MakeTestOutputFd();
    ASSERT_EQ(screenCaptureServer_->SetOutputFile(fd), MSERR_OK);
    close(fd);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckAllParams_InvalidDataType_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureConfig_.dataType = static_cast<DataType>(999);
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckAllParams_InvalidCaptureMode_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    screenCaptureServer_->captureConfig_.captureMode = static_cast<CaptureMode>(999);
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetMissionInfos_SpecifiedWindow_001, TestSize.Level2)
{
    screenCaptureServer_->SetMissionInfos(42);
    ASSERT_EQ(screenCaptureServer_->missionInfos_.size(), 1);
    ASSERT_EQ(screenCaptureServer_->missionInfos_.front().missionId, 42);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetMissionInfos_Clear_001, TestSize.Level2)
{
    screenCaptureServer_->SetMissionInfos(-1);
    ASSERT_TRUE(screenCaptureServer_->missionInfos_.empty());
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsState_MultipleStates_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    ASSERT_EQ(screenCaptureServer_->IsState(CAP_ALIVE), true);
    ASSERT_EQ(screenCaptureServer_->IsState(CAP_PAUSED), false);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureMode_ContentOnly_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckCaptureMode(CaptureMode::CAPTURE_SPECIFIED_WINDOW_CONTENT_ONLY), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureMode_SpecifiedApp_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckCaptureMode(static_cast<CaptureMode>(5)), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureMode_ExceedSpecifiedApp_001, TestSize.Level2)
{
    SetValidConfig();
    ASSERT_EQ(InitStreamScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckCaptureMode(static_cast<CaptureMode>(6)), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureMode_ContentOnly_SetWindowMirrorFlag_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_SPECIFIED_WINDOW_CONTENT_ONLY), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureConfig_.captureMode, CaptureMode::CAPTURE_SPECIFIED_WINDOW_CONTENT_ONLY);
    ASSERT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::WINDOW_CONTENT_ONLY);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureMode_ContentOnly_OverrideRegion_001, TestSize.Level2)
{
    screenCaptureServer_->captureScene_.store(CaptureScene::REGION);
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_SPECIFIED_WINDOW_CONTENT_ONLY), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::REGION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureArea_BeforeInit_RegionPreserved_001, TestSize.Level2)
{
    // Simulate the pre-init order: SetCaptureArea (CREATED state) then Init -> SetCaptureMode.
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    OHOS::Rect area;
    area.x = 0;
    area.y = 0;
    area.w = 5;
    area.h = 5;
    ASSERT_EQ(screenCaptureServer_->SetCaptureArea(0, area), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::REGION);
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_HOME_SCREEN), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::REGION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureMode_SpecifiedWindow_NotSetWindowMirrorFlag_001, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_SPECIFIED_WINDOW), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::WINDOW);
}

} // namespace Media
} // namespace OHOS
