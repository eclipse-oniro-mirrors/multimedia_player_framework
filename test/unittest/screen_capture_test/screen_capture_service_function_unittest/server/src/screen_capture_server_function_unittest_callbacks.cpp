/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "audio_data_source_generic.h"
#include "media_errors.h"
#include "media_log.h"
#include "media_utils.h"
#include "screen_capture_event_listener.h"
#include "screen_capture_listener_manager.h"
#include "screen_capture_server_function_unittest.h"
#include <algorithm>
#include <gtest/gtest.h>

using namespace testing::ext;
using namespace OHOS::Media::ScreenCaptureTestParam;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
using CaptureScene = ScreenCaptureServer::CaptureScene;

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "ServerCallbackTest"};
} // namespace

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Foreground_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Foreground_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({screenCaptureServer_->curWindowInDisplayId_.load()});
    screenCaptureServer_->interestWindowId_ = 1;
    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Foreground_NotCaptureScreen_001,
    TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Foreground_NotCaptureScreen_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->interestWindowId_ = 1;
    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Foreground_EmptyWindowIdList_001,
    TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Foreground_EmptyWindowIdList_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({screenCaptureServer_->curWindowInDisplayId_.load()});
    screenCaptureServer_->interestWindowId_ = -1;
    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Background_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Background_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({screenCaptureServer_->curWindowInDisplayId_.load()});
    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::BACKGROUND);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::BACKGROUND);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Background_NotCaptureScreen_001,
    TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Background_NotCaptureScreen_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({});
    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::BACKGROUND);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::BACKGROUND);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Destroyed_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Destroyed_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::DESTROYED);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::DESTROYED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowInfoChanged_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowInfoChanged_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureScene_.store(CaptureScene::WINDOW);
    Rosen::DisplayId displayId = 12345;
    screenCaptureServer_->OnWindowInfoChanged(displayId);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowInDisplayId_.load(), displayId);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnScreenDisconnect_InList_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnScreenDisconnect_InList_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    Rosen::ScreenId screenId = 111;
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({screenId});
    screenCaptureServer_->OnScreenDisconnect(screenId);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowEvent_.load(),
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_UNAVAILABLE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnBatchLifecycleEvent_Foreground_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnBatchLifecycleEvent_Foreground_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_.clear();

    std::vector<Rosen::ISessionLifecycleListener::LifecycleEventPayload> payloads;
    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 100;
    payload.sessionState_ = Rosen::SessionState::STATE_FOREGROUND;
    payloads.push_back(payload);

    payload.persistentId_ = 200;
    payload.sessionState_ = Rosen::SessionState::STATE_ACTIVE;
    payloads.push_back(payload);

    screenCaptureServer_->OnBatchLifecycleEvent(payloads);
    WaitForTaskComplete();

    auto it100 = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 100; });
    ASSERT_TRUE(it100 != screenCaptureServer_->missionInfos_.end());

    auto itGround = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 100 && m.isForeground; });
    ASSERT_TRUE(itGround != screenCaptureServer_->missionInfos_.end());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAppInstanceLifecycleEvent_Foreground_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAppInstanceLifecycleEvent_Foreground_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_.clear();

    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 500;
    payload.sessionState_ = Rosen::SessionState::STATE_FOREGROUND;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();

    auto itGround = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 500 && m.isForeground; });
    ASSERT_TRUE(itGround != screenCaptureServer_->missionInfos_.end());

    auto itIds = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 500; });
    ASSERT_TRUE(itIds != screenCaptureServer_->missionInfos_.end());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAppInstanceLifecycleEvent_Background_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAppInstanceLifecycleEvent_Background_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_ = {{600, true}};

    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 600;
    payload.sessionState_ = Rosen::SessionState::STATE_BACKGROUND;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();

    auto it = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 600 && m.isForeground; });
    ASSERT_TRUE(it == screenCaptureServer_->missionInfos_.end());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAppInstanceLifecycleEvent_Disconnect_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAppInstanceLifecycleEvent_Disconnect_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_ = {{700, true}};

    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 700;
    payload.sessionState_ = Rosen::SessionState::STATE_DISCONNECT;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();

    auto it = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 700; });
    ASSERT_TRUE(it == screenCaptureServer_->missionInfos_.end());
}

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnCallStateChanged_StopByCall_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnCallStateChanged_StopByCall_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureConfig_.strategy.keepCaptureDuringCall = false;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->isInTelCall_.store(false);

    screenCaptureServer_->OnCallStateChanged(true);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnCallStateChanged_CanActive_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnCallStateChanged_CanActive_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureConfig_.strategy.keepCaptureDuringCall = true;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->isInTelCall_.store(false);

    screenCaptureServer_->OnCallStateChanged(true);
    WaitForTaskComplete();

    ASSERT_TRUE(screenCaptureServer_->isInTelCall_.load());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnCallStateChanged_False_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnCallStateChanged_False_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureConfig_.strategy.keepCaptureDuringCall = true;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->isInTelCall_.store(true);

    screenCaptureServer_->OnCallStateChanged(false);
    WaitForTaskComplete();

    ASSERT_FALSE(screenCaptureServer_->isInTelCall_.load());
}
#endif

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnRecordDisplayChange_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnRecordDisplayChange_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    std::vector<Rosen::DisplayId> displayIds = {1, 2, 3};
    screenCaptureServer_->OnRecordDisplayChange(displayIds);
    WaitForTaskComplete();
    ASSERT_EQ(screenCaptureServer_->displayIds_.size(), 3);
    // 断言内容而非仅size：验证SUT存入的displayId值与输入一致
    ASSERT_EQ(screenCaptureServer_->displayIds_[0], static_cast<Rosen::DisplayId>(1));
    ASSERT_EQ(screenCaptureServer_->displayIds_[1], static_cast<Rosen::DisplayId>(2));
    ASSERT_EQ(screenCaptureServer_->displayIds_[2], static_cast<Rosen::DisplayId>(3));
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAccountSwitched_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAccountSwitched_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->OnAccountSwitched();
    WaitForTaskComplete();
    ASSERT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnPrivateWindowChange_True_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnPrivateWindowChange_True_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->OnPrivateWindowChange(true);
    WaitForTaskComplete();
    auto cb = static_cast<ScreenCaptureListenerCallback *>(screenCaptureServer_->cbProxy_->screenCaptureCb_.get());
    auto listener = static_cast<StandardScreenCaptureServerUnittestCallback *>(cb->listener_.GetRefPtr());
    ASSERT_EQ(listener->lastStateCode_, AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_ENTER_PRIVATE_SCENE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnPrivateWindowChange_False_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnPrivateWindowChange_False_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->OnPrivateWindowChange(false);
    WaitForTaskComplete();
    auto cb = static_cast<ScreenCaptureListenerCallback *>(screenCaptureServer_->cbProxy_->screenCaptureCb_.get());
    auto listener = static_cast<StandardScreenCaptureServerUnittestCallback *>(cb->listener_.GetRefPtr());
    ASSERT_EQ(listener->lastStateCode_, AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_EXIT_PRIVATE_SCENE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAppInstanceLifecycleEvent_Active_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAppInstanceLifecycleEvent_Active_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_.clear();

    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 800;
    payload.sessionState_ = Rosen::SessionState::STATE_ACTIVE;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();

    auto it = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 800 && m.isForeground; });
    ASSERT_TRUE(it != screenCaptureServer_->missionInfos_.end());
}

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnCallStateChanged_PausedState_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnCallStateChanged_PausedState_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureConfig_.strategy.keepCaptureDuringCall = false;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::PAUSED;
    screenCaptureServer_->isInTelCall_.store(false);

    screenCaptureServer_->OnCallStateChanged(true);
    WaitForTaskComplete();

    ASSERT_TRUE(screenCaptureServer_->isInTelCall_.load());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnCallStateChanged_Resumed_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnCallStateChanged_Resumed_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureConfig_.strategy.keepCaptureDuringCall = true;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::RESUMED;
    screenCaptureServer_->isInTelCall_.store(true);

    screenCaptureServer_->OnCallStateChanged(false);
    WaitForTaskComplete();

    ASSERT_FALSE(screenCaptureServer_->isInTelCall_.load());
}
#endif

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAppInstanceLifecycleEvent_DisconnectEmptyList_001,
    TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAppInstanceLifecycleEvent_DisconnectEmptyList_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_ = {{800, true}};

    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 800;
    payload.sessionState_ = Rosen::SessionState::STATE_DISCONNECT;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();

    ASSERT_TRUE(screenCaptureServer_->missionInfos_.empty());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnAppInstanceLifecycleEvent_ForegroundExisting_001,
    TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnAppInstanceLifecycleEvent_ForegroundExisting_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->missionInfos_ = {{700, false}};

    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 700;
    payload.sessionState_ = Rosen::SessionState::STATE_FOREGROUND;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();

    auto it = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 700 && m.isForeground; });
    ASSERT_TRUE(it != screenCaptureServer_->missionInfos_.end());
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnWindowLifecycle_Foreground_AllConditions_001,
    TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnWindowLifecycle_Foreground_AllConditions_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({screenCaptureServer_->curWindowInDisplayId_.load()});
    screenCaptureServer_->interestWindowId_ = 42;
    screenCaptureServer_->OnWindowLifecycle(Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowLifecycle_.load(),
        Rosen::ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ServerCallback_OnScreenDisconnect_InList_AllConditions_001, TestSize.Level2)
{
    MEDIA_LOGI("ServerCallback_OnScreenDisconnect_InList_AllConditions_001 start");
    ASSERT_NE(screenCaptureServer_, nullptr);

    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    Rosen::ScreenId screenId = 555;
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({screenId});
    screenCaptureServer_->OnScreenDisconnect(screenId);
    WaitForTaskComplete();

    ASSERT_EQ(screenCaptureServer_->curWindowEvent_.load(),
        AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_UNAVAILABLE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, Server_UpdateMissionData_ActiveExisting_001, TestSize.Level2)
{
    screenCaptureServer_->missionInfos_ = {{800, false}};
    Rosen::ISessionLifecycleListener::LifecycleEventPayload payload;
    payload.persistentId_ = 800;
    payload.sessionState_ = Rosen::SessionState::STATE_ACTIVE;
    screenCaptureServer_->OnAppInstanceLifecycleEvent(payload);
    WaitForTaskComplete();
    auto it = std::find_if(screenCaptureServer_->missionInfos_.begin(), screenCaptureServer_->missionInfos_.end(),
        [](const auto &m) { return m.missionId == 800 && m.isForeground; });
    EXPECT_TRUE(it != screenCaptureServer_->missionInfos_.end());
}

#ifdef SCREEN_CAPTURE_SUPPORT_POWER
HWTEST_F(ScreenCaptureServerFunctionTest, Server_OnThermalLevelChanged_UpdatesFpsLevel_001, TestSize.Level2)
{
    ASSERT_NE(screenCaptureServer_, nullptr);
    screenCaptureServer_->virtualScreenFrameRate_ = 60;
    screenCaptureServer_->lastFpsLevel_ = ThermalFpsLevel::FPS_RESTORE;
    screenCaptureServer_->OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::OVERHEATED);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->lastFpsLevel_, ThermalFpsLevel::FPS_HIGH);
}

HWTEST_F(ScreenCaptureServerFunctionTest, Server_OnThermalLevelChanged_FpsLow_001, TestSize.Level2)
{
    ASSERT_NE(screenCaptureServer_, nullptr);
    screenCaptureServer_->virtualScreenFrameRate_ = 60;
    screenCaptureServer_->lastFpsLevel_ = ThermalFpsLevel::FPS_RESTORE;
    screenCaptureServer_->OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::WARNING);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->lastFpsLevel_, ThermalFpsLevel::FPS_LOW);
}

HWTEST_F(ScreenCaptureServerFunctionTest, Server_OnThermalLevelChanged_Restore_001, TestSize.Level2)
{
    ASSERT_NE(screenCaptureServer_, nullptr);
    screenCaptureServer_->virtualScreenFrameRate_ = 60;
    screenCaptureServer_->lastFpsLevel_ = ThermalFpsLevel::FPS_HIGH;
    screenCaptureServer_->OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::COOL);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->lastFpsLevel_, ThermalFpsLevel::FPS_RESTORE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, Server_OnThermalLevelChanged_NoUpscale_001, TestSize.Level2)
{
    ASSERT_NE(screenCaptureServer_, nullptr);
    screenCaptureServer_->virtualScreenFrameRate_ = 15;
    screenCaptureServer_->lastFpsLevel_ = ThermalFpsLevel::FPS_RESTORE;
    screenCaptureServer_->OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::OVERHEATED);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->lastFpsLevel_, ThermalFpsLevel::FPS_HIGH);
}
#endif
} // namespace Media
} // namespace OHOS
