/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "screen_capture_server_function_unittest.h"
#include "screen_capture_server_manager.h"

using testing::Return;
using namespace testing::ext;
using namespace OHOS::Media;
using namespace OHOS::Rosen;

namespace OHOS {
namespace Media {

namespace {
// Records OnCaptureContentChanged callbacks dispatched through cbProxy_, so tests can
// assert whether the server really notified the client listener (both positive and
// negative "no event dispatched" guards are failable assertions).
class CaptureContentChangedRecorder : public ScreenCaptureCallBack {
public:
    void OnError(ScreenCaptureErrorType errorType, int32_t errorCode) override {}
    void OnAudioBufferAvailable(bool isReady, AudioCaptureSourceType type) override {}
    void OnVideoBufferAvailable(bool isReady) override {}
    void OnStateChange(AVScreenCaptureStateCode stateCode) override {}
    void OnDisplaySelected(uint64_t displayId) override {}
    void OnCaptureContentChanged(AVScreenCaptureContentChangedEvent event, ScreenCaptureRect *area) override
    {
        count_++;
        lastEvent_ = event;
        hasArea_ = (area != nullptr);
    }
    void OnUserSelected(ScreenCaptureUserSelectionInfo selectionInfo) override {}
    void OnPrivacyProtect(AVScreenCapturePrivacyProtect privacyProtect) override {}
 
    int32_t count_ = 0;
    AVScreenCaptureContentChangedEvent lastEvent_ =
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    bool hasArea_ = false;
};
} // namespace
 
HWTEST_F(ScreenCaptureServerFunctionTest, IsCaptureScreen_001, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({100});
    ASSERT_EQ(screenCaptureServer_->IsCaptureScreen(100), true);
}

// a display outside the ledger is not captured, unless content-only: the mirror follows the window
HWTEST_F(ScreenCaptureServerFunctionTest, IsCaptureScreen_002, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({100});
    ASSERT_EQ(screenCaptureServer_->IsCaptureScreen(999), false);
    screenCaptureServer_->captureScene_.store(ScreenCaptureServer::CaptureScene::WINDOW_CONTENT_ONLY);
    ASSERT_EQ(screenCaptureServer_->IsCaptureScreen(999), true);
}

// Non-capture screen + isMirrorChanged=false: server must notify HIDE (value change and
// listener callback are both asserted, verifying the notify path's real side effects).
HWTEST_F(ScreenCaptureServerFunctionTest, OnCaptureContentChanged_001, TestSize.Level2)
{
    auto recorder = std::make_shared<CaptureContentChangedRecorder>();
    screenCaptureServer_->cbProxy_->SetCallback(recorder);
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->curWindowInDisplayId_ = 999;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    screenCaptureServer_->OnCaptureContentChanged(false);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_,
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
    EXPECT_EQ(recorder->count_, 1);
    EXPECT_EQ(recorder->lastEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
    EXPECT_FALSE(recorder->hasArea_);
}

HWTEST_F(ScreenCaptureServerFunctionTest, OnCaptureContentChanged_002, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->curWindowInDisplayId_ = 999;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    screenCaptureServer_->OnCaptureContentChanged(false);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
}

// Non-capture screen + curWindowEvent_ already HIDE: the early-return branch must hold, i.e.
// no HIDE event is dispatched to the listener (regression to notify would make count_ 1 and fail).
HWTEST_F(ScreenCaptureServerFunctionTest, OnCaptureContentChanged_003, TestSize.Level2)
{
    auto recorder = std::make_shared<CaptureContentChangedRecorder>();
    screenCaptureServer_->cbProxy_->SetCallback(recorder);
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->curWindowInDisplayId_ = 999;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    screenCaptureServer_->OnCaptureContentChanged(false);
    EXPECT_EQ(recorder->count_, 0);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
}

// Capture screen + BACKGROUND lifecycle: the non-foreground early-return branch must hold,
// i.e. no content-changed event is dispatched to the listener.
HWTEST_F(ScreenCaptureServerFunctionTest, OnCaptureContentChanged_004, TestSize.Level2)
{
    auto recorder = std::make_shared<CaptureContentChangedRecorder>();
    screenCaptureServer_->cbProxy_->SetCallback(recorder);
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({100});
    screenCaptureServer_->curWindowInDisplayId_ = 100;
    screenCaptureServer_->curWindowLifecycle_ = ISessionLifecycleListener::SessionLifecycleEvent::BACKGROUND;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    screenCaptureServer_->OnCaptureContentChanged(false);
    EXPECT_EQ(recorder->count_, 0);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_,
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE);
}

// Capture screen + FOREGROUND but interestWindowId_ unset: the early-return branch must hold,
// i.e. no content-changed event is dispatched to the listener.
HWTEST_F(ScreenCaptureServerFunctionTest, OnCaptureContentChanged_005, TestSize.Level2)
{
    auto recorder = std::make_shared<CaptureContentChangedRecorder>();
    screenCaptureServer_->cbProxy_->SetCallback(recorder);
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({100});
    screenCaptureServer_->curWindowInDisplayId_ = 100;
    screenCaptureServer_->curWindowLifecycle_ = ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND;
    screenCaptureServer_->interestWindowId_ = -1;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    screenCaptureServer_->OnCaptureContentChanged(false);
    EXPECT_EQ(recorder->count_, 0);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_,
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, NotifyCaptureContentChanged_003, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    ScreenCaptureRect rect{0, 0, 100, 200};
    screenCaptureServer_->NotifyCaptureContentChanged(
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE, &rect);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_,
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE);
}

// Non-alive capture state: NotifyCaptureContentChanged must not update curWindowEvent_ nor
// dispatch any event to the listener (both are failable guards on the early-return branch).
HWTEST_F(ScreenCaptureServerFunctionTest, NotifyCaptureContentChanged_005, TestSize.Level2)
{
    auto recorder = std::make_shared<CaptureContentChangedRecorder>();
    screenCaptureServer_->cbProxy_->SetCallback(recorder);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STOPPED;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    ScreenCaptureRect rect{0, 0, 100, 200};
    screenCaptureServer_->NotifyCaptureContentChanged(
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE, &rect);
    EXPECT_EQ(recorder->count_, 0);
    EXPECT_EQ(screenCaptureServer_->curWindowEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetAndCheckSaLimit_002, TestSize.Level2)
{
    ON_CALL(GetMockMediaUtils(), IsSACalling()).WillByDefault(Return(true));
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    int32_t saUid = IPCSkeleton::GetCallingAppUid();
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_[saUid] = {999, 0};
    OHOS::AudioStandard::AppInfo appInfo;
    appInfo.appUid = 100;
    appInfo.appPid = 200;
    appInfo.appTokenId = 0;
    appInfo.appFullTokenId = 0;
    ASSERT_EQ(screenCaptureServer_->SetAndCheckSaLimit(appInfo), MSERR_INVALID_OPERATION);
    EXPECT_EQ(screenCaptureServer_->saUid_, -1);
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
}

// ===================== ExcludeContent (L2933-2955) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, ExcludeContent_NotAlive_B1, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STOPPED;
    ScreenCaptureContentFilter filter;
    EXPECT_EQ(screenCaptureServer_->ExcludeContent(filter), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ExcludeContent_ActiveInnerAudioNull_B1, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(1);
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    ScreenCaptureContentFilter filter;
    EXPECT_EQ(screenCaptureServer_->ExcludeContent(filter), MSERR_OK);
    screenCaptureServer_->virtualScreen_.reset();
}

// ===================== StopAndRelease (L3627-3639) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, StopAndRelease_NotAlive_B1, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STOPPED;
    EXPECT_EQ(screenCaptureServer_->StopAndRelease(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STOPPED_BY_CALL),
        MSERR_OK);
}

// ===================== StartScreenCaptureStream (L2422-2438) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureStream_IgnoreState_B2, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo
        .state = AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureStream(), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureStream_InvalidState_B2, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo
        .state = AVScreenCaptureParamValidationState::VALIDATION_INVALID;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureStream(), MSERR_INVALID_VAL);
}

// ===================== PostStartScreenCaptureSuccessAction (L1575-1596) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, PostStartScreenCaptureSuccessAction_WithDisplayId_B2, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({100});
    screenCaptureServer_->PostStartScreenCaptureSuccessAction();
    EXPECT_EQ(screenCaptureServer_->captureState_, AVScreenCaptureState::STARTED);
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
}

// ===================== StartScreenCapture / WithSurface (L2388-2420) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCapture_NotInitState_B2, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    EXPECT_EQ(screenCaptureServer_->StartScreenCapture(false), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureWithSurface_NotInitState_B2, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    sptr<OHOS::Surface> surface = OHOS::Surface::CreateSurfaceAsConsumer();
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureWithSurface(surface, false), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureWithSurface_SurfaceNull_B2, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureWithSurface(nullptr, false), MSERR_INVALID_OPERATION);
}

// StartScreenCaptureFile: dataType != CAPTURE_FILE -> MSERR_INVALID_OPERATION (L1414)
HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureFile_NotCaptureFile_B2, TestSize.Level2)
{
    SetValidConfig();
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureFile(), MSERR_INVALID_OPERATION);
}

// StartScreenCaptureStream: dataType != ORIGINAL_STREAM -> MSERR_INVALID_OPERATION (L1402)
HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureStream_NotOriginalStream_B2, TestSize.Level2)
{
    SetValidConfig();
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureStream(), MSERR_INVALID_OPERATION);
}

// StartScreenCaptureFile: outputFd_ invalid -> InitRecorder fails (MSERR_INVALID_FD)
// before reaching display/SyncAudioCaptures (L1418)
HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureFile_InvalidFd_B2, TestSize.Level2)
{
    SetValidConfig();
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    screenCaptureServer_->outputFd_.Reset();
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureFile(), MSERR_INVALID_FD);
}

} // namespace Media
} // namespace OHOS
