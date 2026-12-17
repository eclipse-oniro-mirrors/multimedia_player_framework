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

#include <gtest/gtest.h>
#include <sys/types.h>
#include <unistd.h>
#include "accesstoken_kit.h"
#include "audio_capturer_wrapper.h"
#include "audio_data_source_generic.h"
#include "media_errors.h"
#include "media_utils.h"
#include "mock/mock_display_objects.h"
#include "mock/mock_media_utils.h"
#include "mock/mock_system_kits.h"
#include "mock/mock_privacy_kit.h"
#include "mock/mock_recorder_service.h"
#include "mock/mock_screen_capture_service_providers.h"
#include "mock/mock_window_manager.h"
#include "param_wrapper.h"
#include "parameters.h"
#include "mock/mock_screen_capture_service_providers.h"
#include "mock/mock_screen_display_manager.h"
#include "mock/mock_session_manager_lite_injector.h"
#include "screen_capture_server_function_unittest.h"
#include "screen_capture_server_manager.h"
#include "token_setproc.h"

using ::testing::_;
using ::testing::DoAll;
using ::testing::Return;
using ::testing::SetArgPointee;
using namespace testing::ext;
using namespace OHOS::Media::ScreenCaptureTestParam;
using namespace OHOS::Media;
using namespace OHOS::Rosen;
using namespace OHOS::AudioStandard;

namespace OHOS {
namespace Media {
using CaptureScene = ScreenCaptureServer::CaptureScene;
namespace {
constexpr ScreenId COV_SCREEN_ID = 100;
constexpr ScreenId COV_VIRTUAL_SCREEN_ID = 200;
constexpr int32_t COV_APP_UID = 2000000;
constexpr int32_t COV_DATATYPE_UID = 888;
constexpr int32_t COV_EXPECT_ACCOUNT = 10;
constexpr uint32_t AUDIO_STATE_HEADSET_MASK = 0x1;
constexpr uint64_t COV_REAL_DISPLAY_ID = 0;

class ContentChangedProbe : public ScreenCaptureCallBack {
public:
    void OnError(ScreenCaptureErrorType errorType, int32_t errorCode) override {}
    void OnAudioBufferAvailable(bool isReady, AudioCaptureSourceType type) override {}
    void OnVideoBufferAvailable(bool isReady) override {}
    void OnStateChange(AVScreenCaptureStateCode stateCode) override {}
    void OnDisplaySelected(uint64_t displayId) override {}
    void OnCaptureContentChanged(AVScreenCaptureContentChangedEvent event, ScreenCaptureRect *area) override
    {
        (void)event;
        areaSeen_ = area != nullptr;
        ++contentChangedCount_;
    }
    void OnUserSelected(ScreenCaptureUserSelectionInfo selectionInfo) override {}
    void OnPrivacyProtect(AVScreenCapturePrivacyProtect privacyProtect) override {}

    int ContentChangedCount() const
    {
        return contentChangedCount_;
    }

    bool AreaSeen() const
    {
        return areaSeen_;
    }

private:
    int contentChangedCount_ = 0;
    bool areaSeen_ = false;
};
} // namespace

#ifdef SUPPORT_CALL
static void SetKeepCaptureDuringCall(ScreenCaptureServer &server, bool keep)
{
    server.captureConfig_.strategy.keepCaptureDuringCall = keep;
}
#endif

// ===================== SetAndCheckSaLimit success paths =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetAndCheckSaLimit_Success_RootUid_001, TestSize.Level2)
{
    ON_CALL(GetMockMediaUtils(), IsSACalling()).WillByDefault(Return(true));
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    OHOS::AudioStandard::AppInfo appInfo;
    appInfo.appUid = 0;
    appInfo.appPid = 0;
    appInfo.appTokenId = 0;
    appInfo.appFullTokenId = 0;
    ASSERT_EQ(screenCaptureServer_->SetAndCheckSaLimit(appInfo), MSERR_OK);
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    EXPECT_EQ(screenCaptureServer_->appUserId_.load(), -1);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetAndCheckSaLimit_Success_AppUid_001, TestSize.Level2)
{
    ON_CALL(GetMockMediaUtils(), IsSACalling()).WillByDefault(Return(true));
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    OHOS::AudioStandard::AppInfo appInfo;
    appInfo.appUid = COV_APP_UID;
    appInfo.appPid = 0;
    appInfo.appTokenId = 0;
    appInfo.appFullTokenId = 0;
    ASSERT_EQ(screenCaptureServer_->SetAndCheckSaLimit(appInfo), MSERR_OK);
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    EXPECT_EQ(screenCaptureServer_->appUserId_.load(), COV_EXPECT_ACCOUNT);
}

// ===================== SetDataType per-uid datatype limit =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetDataType_DataTypeOversize_001, TestSize.Level2)
{
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    std::vector<std::shared_ptr<ScreenCaptureServer>> serverList;
    UniqueIDGenerator gIdGenerator(40);
    for (int32_t i = 0; i <= ScreenCaptureServerManager::GetInstance().maxSCServerDataTypePerUid_; i++) {
        auto server = MakeScreenCaptureServerShared();
        serverList.push_back(server);
        int32_t sessionId = gIdGenerator.GetNewID();
        server->sessionId_ = sessionId;
        server->appInfo_.appUid = COV_DATATYPE_UID;
        ScreenCaptureServerManager::GetInstance().RegisterServer(sessionId, server, COV_DATATYPE_UID);
        ScreenCaptureServerManager::GetInstance().UpdateServerDataType(sessionId, DataType::CAPTURE_FILE);
    }
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->appInfo_.appUid = COV_DATATYPE_UID;
    EXPECT_EQ(screenCaptureServer_->SetDataType(DataType::CAPTURE_FILE), MSERR_INVALID_OPERATION_OVERSIZE);
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    ASSERT_EQ(screenCaptureServer_->captureConfig_.dataType, DataType::CAPTURE_FILE);
}

// ===================== PrepareSelectWindow app selection =====================

HWTEST_F(ScreenCaptureServerFunctionTest, PrepareSelectWindow_AppInformation_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    Json::Value root;
    root["appInformation"]["bundleName"] = "com.ohos.test.covapp";
    root["appInformation"]["appIndex"] = 0;
    ASSERT_EQ(screenCaptureServer_->PrepareSelectWindow(root), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::APP);
    screenCaptureServer_->appMissionArrived_.store(true);
    sleep(11);
    ClearMockSceneSessionManagerLite();
    ASSERT_TRUE(screenCaptureServer_->missionInfos_.empty());
}

HWTEST_F(ScreenCaptureServerFunctionTest, PrepareSelectWindow_MissionIdTimeout_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    Json::Value root;
    root["appInformation"]["bundleName"] = "com.ohos.test.covapp2";
    root["appInformation"]["appIndex"] = 0;
    screenCaptureServer_->appMissionArrived_.store(false);
    ASSERT_EQ(screenCaptureServer_->PrepareSelectWindow(root), MSERR_OK);
    sleep(11);
    ClearMockSceneSessionManagerLite();
    EXPECT_EQ(screenCaptureServer_->appMissionArrived_.load(), false);
}

// ===================== UpdatePrivacyUsingPermissionState =====================

HWTEST_F(ScreenCaptureServerFunctionTest, UpdatePrivacyUsingPermissionState_Permissions_001, TestSize.Level2)
{
    screenCaptureServer_->appInfo_.appUid = 0;
    screenCaptureServer_->appInfo_.appTokenId = 0;
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::START_VIDEO), true);
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::STOP_VIDEO), true);
    screenCaptureServer_->appInfo_.appUid = 100;
    screenCaptureServer_->appInfo_.appTokenId = 999999;
    screenCaptureServer_->appInfo_.appPid = getpid();
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::START_VIDEO), false);
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::STOP_VIDEO), false);
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.startUsingRet = 0;
    g_privacyMockFlags.stopUsingRet = 0;
    g_privacyMockFlags.addRecordRet = 0;
    screenCaptureServer_->appInfo_.appTokenId = 4294967295;
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::START_VIDEO), true);
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::STOP_VIDEO), true);
    g_privacyMockFlags.addRecordRet = -1;
    EXPECT_EQ(screenCaptureServer_->UpdatePrivacyUsingPermissionState(VideoPermissionState::START_VIDEO), false);
}

// ===================== GetStringByResourceName / InitResourceManager =====================

HWTEST_F(ScreenCaptureServerFunctionTest, GetStringByResourceName_NullManager_001, TestSize.Level2)
{
    screenCaptureServer_->resourceManager_ = nullptr;
    EXPECT_EQ(screenCaptureServer_->GetStringByResourceName("cov_string"), std::string(""));
    screenCaptureServer_->InitResourceManager();
    ASSERT_NO_FATAL_FAILURE({ screenCaptureServer_->GetStringByResourceName("cov_string"); });
}

// ===================== AcquireAudioBuffer state guard =====================

HWTEST_F(ScreenCaptureServerFunctionTest, AcquireAudioBuffer_StateGuardFail_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    std::shared_ptr<AudioBuffer> audioBuffer;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::MIC),
        MSERR_INVALID_OPERATION);
}

// ===================== AudioRendererStateUpdate arms =====================

HWTEST_F(ScreenCaptureServerFunctionTest, AudioRendererStateUpdate_SkipEntries_001, TestSize.Level2)
{
    std::vector<std::shared_ptr<AudioRendererChangeInfo>> changeInfos;
    changeInfos.push_back(nullptr);
    auto info = std::make_shared<AudioRendererChangeInfo>();
    info->rendererState = RendererState::RENDERER_RELEASED;
    info->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_MEDIA;
    info->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_WIRED_HEADSET;
    changeInfos.push_back(info);
    auto voipInfo = std::make_shared<AudioRendererChangeInfo>();
    voipInfo->rendererState = RendererState::RENDERER_RUNNING;
    voipInfo->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_VOICE_COMMUNICATION;
    voipInfo->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_SPEAKER;
    changeInfos.push_back(voipInfo);
    auto videoCommInfo = std::make_shared<AudioRendererChangeInfo>();
    videoCommInfo->rendererState = RendererState::RENDERER_RUNNING;
    videoCommInfo->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_VIDEO_COMMUNICATION;
    videoCommInfo->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_SPEAKER;
    changeInfos.push_back(videoCommInfo);
    auto preparedInfo = std::make_shared<AudioRendererChangeInfo>();
    preparedInfo->rendererState = RendererState::RENDERER_PREPARED;
    preparedInfo->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_MEDIA;
    preparedInfo->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_SPEAKER;
    changeInfos.push_back(preparedInfo);
    auto modemPreparedInfo = std::make_shared<AudioRendererChangeInfo>();
    modemPreparedInfo->rendererState = RendererState::RENDERER_PREPARED;
    modemPreparedInfo->rendererInfo.streamUsage =
        AudioStandard::StreamUsage::STREAM_USAGE_VOICE_MODEM_COMMUNICATION;
    modemPreparedInfo->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_SPEAKER;
    changeInfos.push_back(modemPreparedInfo);
    auto modemRunningInfo = std::make_shared<AudioRendererChangeInfo>();
    modemRunningInfo->rendererState = RendererState::RENDERER_RUNNING;
    modemRunningInfo->rendererInfo.streamUsage =
        AudioStandard::StreamUsage::STREAM_USAGE_VOICE_MODEM_COMMUNICATION;
    modemRunningInfo->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_SPEAKER;
    changeInfos.push_back(modemRunningInfo);
    screenCaptureServer_->audioRendererState_.store(0);
    EXPECT_EQ(screenCaptureServer_->AudioRendererStateUpdate(changeInfos), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->audioRendererState_.load(), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AudioRendererStateUpdate_SameState_001, TestSize.Level2)
{
    SetupAudioDataSource(AudioCombinePolicy::MIX_ALL);
    std::vector<std::shared_ptr<AudioRendererChangeInfo>> changeInfos;
    auto info = std::make_shared<AudioRendererChangeInfo>();
    info->rendererState = RendererState::RENDERER_RUNNING;
    info->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_MEDIA;
    info->outputDeviceInfo.deviceType_ = AudioStandard::DEVICE_TYPE_WIRED_HEADSET;
    changeInfos.push_back(info);
    screenCaptureServer_->audioRendererState_.store(AUDIO_STATE_HEADSET_MASK);
    EXPECT_EQ(screenCaptureServer_->AudioRendererStateUpdate(changeInfos), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->audioRendererState_.load(), AUDIO_STATE_HEADSET_MASK);
}

// ===================== SyncAudioCaptures inner-stop arm =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SyncAudioCaptures_InnerStopAndMicStart_001, TestSize.Level2)
{
    SetupAudioDataSource(AudioCombinePolicy::MIX_ALL);
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    auto innerWrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo,
        "CovInner", true);
    innerWrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    screenCaptureServer_->audioRendererState_.store(0);
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(true);
    ASSERT_EQ(screenCaptureServer_->SyncAudioCaptures(true), MSERR_OK);
    ASSERT_NE(screenCaptureServer_->micAudioCapture_, nullptr);
    EXPECT_EQ(innerWrapper->captureState_, AudioCapturerWrapperState::CAPTURER_STOPED);
}

// ===================== InitAudioCap APP_PLAYBACK arm =====================

HWTEST_F(ScreenCaptureServerFunctionTest, InitAudioCap_AppPlayback_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    AudioCaptureInfo audioInfo;
    audioInfo.audioSampleRate = TEST_SAMPLE_RATE;
    audioInfo.audioChannels = TEST_CHANNELS;
    audioInfo.audioSource = AudioCaptureSourceType::APP_PLAYBACK;
    audioInfo.state = AVScreenCaptureParamValidationState::VALIDATION_VALID;
    ASSERT_EQ(screenCaptureServer_->InitAudioCap(audioInfo), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSource,
        AudioCaptureSourceType::APP_PLAYBACK);
    audioInfo.audioSource = AudioCaptureSourceType::ALL_PLAYBACK;
    ASSERT_EQ(screenCaptureServer_->InitAudioCap(audioInfo), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSource,
        AudioCaptureSourceType::ALL_PLAYBACK);
    audioInfo.audioSource = AudioCaptureSourceType::MIC;
    ASSERT_EQ(screenCaptureServer_->InitAudioCap(audioInfo), MSERR_OK);
    auto micRecorder = std::make_shared<MockRecorderService>();
    ON_CALL(*micRecorder, SetAudioDataSource(_, _)).WillByDefault(Return(MSERR_OK));
    screenCaptureServer_->recorder_ = micRecorder;
    screenCaptureServer_->audioSource_ = std::make_shared<AudioDataSourceGeneric>(
        AudioCombinePolicy::MIX_ALL, false);
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = 0;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    AudioCaptureInfo micInfo;
    ASSERT_EQ(screenCaptureServer_->SelectAudioSource(micInfo), MSERR_OK);
    EXPECT_EQ(micInfo.audioChannels, 0);
}

// ===================== SelectAudioSource with data source =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SelectAudioSource_WithDataSource_001, TestSize.Level2)
{
    auto recorder = std::make_shared<MockRecorderService>();
    ON_CALL(*recorder, SetAudioDataSource(_, _)).WillByDefault(Return(MSERR_OK));
    screenCaptureServer_->recorder_ = recorder;
    SetupAudioDataSource(AudioCombinePolicy::MIX_ALL);
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    AudioCaptureInfo audioInfo;
    ASSERT_EQ(screenCaptureServer_->SelectAudioSource(audioInfo), MSERR_OK);
    EXPECT_EQ(audioInfo.audioSampleRate, TEST_SAMPLE_RATE);
    screenCaptureServer_->audioSource_ = nullptr;
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    screenCaptureServer_->micAudioCapture_ = nullptr;
    AudioCaptureInfo audioInfo2;
    ASSERT_EQ(screenCaptureServer_->SelectAudioSource(audioInfo2), MSERR_OK);
    EXPECT_EQ(audioInfo2.audioSampleRate, TEST_SAMPLE_RATE);
    EXPECT_NE(screenCaptureServer_->audioSource_, nullptr);
}

// ===================== SetMicrophoneEnabled non-running arm =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetMicrophoneEnabled_StateGuards_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(false);
    ASSERT_EQ(screenCaptureServer_->SetMicrophoneEnabled(true), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->isMicrophoneSwitchTurnOn_.load(), true);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(false);
    ASSERT_EQ(screenCaptureServer_->SetMicrophoneEnabled(true), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->isMicrophoneSwitchTurnOn_.load(), false);
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(true);
    ASSERT_EQ(screenCaptureServer_->SetMicrophoneEnabled(true), MSERR_OK);
    ASSERT_NE(screenCaptureServer_->micAudioCapture_, nullptr);
    EXPECT_EQ(screenCaptureServer_->micAudioCapture_->IsRecording(), true);
}

// ===================== TelCallStateUpdated =====================

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerFunctionTest, TelCallStateUpdated_StopByCall_001, TestSize.Level2)
{
    SetKeepCaptureDuringCall(*screenCaptureServer_, false);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    ASSERT_EQ(screenCaptureServer_->TelCallStateUpdated(true), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, TelCallStateUpdated_NotActive_001, TestSize.Level2)
{
    SetKeepCaptureDuringCall(*screenCaptureServer_, true);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    ASSERT_EQ(screenCaptureServer_->TelCallStateUpdated(true), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::CREATED);
}
#endif

// ===================== StopAndRelease not-alive arm =====================

HWTEST_F(ScreenCaptureServerFunctionTest, StopAndRelease_AliveAndNotAlive_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    ASSERT_EQ(screenCaptureServer_->StopAndRelease(
        AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STOPPED_BY_USER), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
    ASSERT_EQ(screenCaptureServer_->StopAndRelease(
        AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STOPPED_BY_USER), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

// ===================== C++ factory null guards + valid lifecycle =====================

HWTEST_F(ScreenCaptureServerFunctionTest, ScreenCaptureServerFactory_Guards_001, TestSize.Level2)
{
    ASSERT_EQ(CreateScreenCaptureServer(nullptr), nullptr);
    auto *service = CreateScreenCaptureServer(CreateMockProviders().release());
    ASSERT_NE(service, nullptr);
    auto *server = static_cast<ScreenCaptureServer *>(service);
    EXPECT_EQ(server->CheckDisplayArea(COV_SCREEN_ID, {0, 0, 10, 10}), false);
    server->Release();
    DestroyScreenCaptureServer(service);
    ASSERT_NO_FATAL_FAILURE({ DestroyScreenCaptureServer(nullptr); });
}

// ===================== Display / screen manager dependent branches =====================

class ScreenCaptureServerCovDmTest : public testing::Test {
public:
    void SetUp() override;
    void TearDown() override;
    void SetHapPermission();

protected:
    ScreenCaptureServerPtr server_;
    std::unique_ptr<MockScreenManagerFlowActions> smFlow_;
    std::unique_ptr<MockDisplayManagerFlowActions> dmFlow_;

private:
    Security::AccessToken::HapInfoParams hapInfo_ = {.userID = 100,
        .bundleName = "com.ohos.test.screencapturetdd",
        .instIndex = 0,
        .appIDDesc = "com.ohos.test.screencapturetdd",
        .isSystemApp = true};
    Security::AccessToken::HapPolicyParams hapPolicy_ = {
        .apl = Security::AccessToken::APL_SYSTEM_BASIC,
        .domain = "test.domain.screencapturetdd",
        .permList = {},
        .permStateList = {
            { .permissionName = "ohos.permission.MICROPHONE", .isGeneral = true,
              .resDeviceID = { "local" },
              .grantStatus = { Security::AccessToken::PermissionState::PERMISSION_GRANTED },
              .grantFlags = { 1 } },
            { .permissionName = "ohos.permission.CAPTURE_SCREEN", .isGeneral = true,
              .resDeviceID = { "local" },
              .grantStatus = { Security::AccessToken::PermissionState::PERMISSION_GRANTED },
              .grantFlags = { 1 } },
        }
    };
};

void ScreenCaptureServerCovDmTest::SetHapPermission()
{
    Security::AccessToken::AccessTokenIDEx tokenIdEx = {0};
    tokenIdEx = Security::AccessToken::AccessTokenKit::AllocHapToken(hapInfo_, hapPolicy_);
    (void)SetSelfTokenID(tokenIdEx.tokenIDEx);
}

void ScreenCaptureServerCovDmTest::SetUp()
{
    ON_CALL(GetMockMediaUtils(), IsSACalling()).WillByDefault(Return(false));
    SetHapPermission();
    server_ = MakeScreenCaptureServer();
    ASSERT_NE(server_, nullptr);
    auto mockProviders = CreateMockProviders();
    server_->providers_ = std::move(mockProviders);
    server_->listenerManager_->providers_ = server_->providers_.get();
    sptr<IStandardScreenCaptureListener> listener = new StandardScreenCaptureServerUnittestCallback();
    server_->cbProxy_->SetCallback(std::make_shared<ScreenCaptureListenerCallback>(listener));
    smFlow_ = std::make_unique<MockScreenManagerFlowActions>();
    dmFlow_ = std::make_unique<MockDisplayManagerFlowActions>();
}

void ScreenCaptureServerCovDmTest::TearDown()
{
    ClearMockSceneSessionManagerLite();
    smFlow_.reset();
    dmFlow_.reset();
    if (server_) {
        server_->Release();
        server_ = nullptr;
    }
}

HWTEST_F(ScreenCaptureServerCovDmTest, GetDisplayIdOfWindows_MissionsFallback_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->missionInfos_ = {{100, true}, {200, true}};
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->displayIds_.clear();
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), COV_SCREEN_ID);
    server_->displayIds_.clear();
    server_->captureScene_.store(CaptureScene::APP);
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), COV_SCREEN_ID);
    ASSERT_EQ(server_->displayIds_.size(), 1u);
    EXPECT_EQ(server_->displayIds_.front(), COV_SCREEN_ID);
    server_->displayIds_ = {5};
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), COV_SCREEN_ID);
    ASSERT_EQ(server_->displayIds_.size(), 1u);
    EXPECT_EQ(server_->displayIds_.front(), COV_SCREEN_ID);
    WindowManagerMockGuard wmGuard;
    g_windowManagerMockFlags.active = true;
    g_windowManagerMockFlags.getDisplayIdByWindowIdRet = Rosen::WMError::WM_OK;
    g_windowManagerMockFlags.windowDisplayIdMap = {{45, 0}};
    server_->missionInfos_ = {{45, true}};
    server_->displayIds_ = {COV_REAL_DISPLAY_ID};
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), COV_REAL_DISPLAY_ID);
}

HWTEST_F(ScreenCaptureServerCovDmTest, GetMultiDisplayCapability_SingleDisplay_001, TestSize.Level2)
{
    MultiDisplayCapability capability;
    EXPECT_EQ(server_->GetMultiDisplayCaptureCapability({}, capability), MSERR_INVALID_OPERATION);
    EXPECT_EQ(server_->GetMultiDisplayCaptureCapability({COV_SCREEN_ID}, capability), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerCovDmTest, GetMultiDisplayCapability_DeviceNotSupport_001, TestSize.Level2)
{
    ON_CALL(*smFlow_, QueryMultiScreenCapture(_, _))
        .WillByDefault(Return(DMError::DM_ERROR_DEVICE_NOT_SUPPORT));
    MultiDisplayCapability capability;
    capability.isMultiDisplaySupport = false;
    ASSERT_EQ(server_->GetMultiDisplayCaptureCapability({COV_SCREEN_ID, COV_VIRTUAL_SCREEN_ID}, capability),
        MSERR_OK);
    EXPECT_EQ(capability.isMultiDisplaySupport, false);
}

HWTEST_F(ScreenCaptureServerCovDmTest, GetMultiDisplayCapability_QueryOk_001, TestSize.Level2)
{
    ON_CALL(*smFlow_, QueryMultiScreenCapture(_, _)).WillByDefault(
        [](const std::vector<ScreenId> &ids, DMRect &rect) {
            rect.width_ = 1920;
            rect.height_ = 1080;
            return DMError::DM_OK;
        });
    MultiDisplayCapability capability;
    capability.isMultiDisplaySupport = false;
    ASSERT_EQ(server_->GetMultiDisplayCaptureCapability({COV_SCREEN_ID, COV_VIRTUAL_SCREEN_ID}, capability),
        MSERR_OK);
    EXPECT_EQ(capability.width, 1920);
    EXPECT_EQ(capability.isMultiDisplaySupport, true);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PauseScreenCaptureInner_VirtualScreen_001, TestSize.Level2)
{
    auto recorder = std::make_shared<MockRecorderService>();
    ON_CALL(*recorder, Pause()).WillByDefault(Return(MSERR_OK));
    server_->recorder_ = recorder;
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->PauseScreenCaptureInner(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_PAUSED_BY_USER),
        MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::PAUSED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, ResumeScreenCaptureInner_VirtualScreen_001, TestSize.Level2)
{
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->captureState_ = AVScreenCaptureState::PAUSED;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->ResumeScreenCaptureInner(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_RESUMED_BY_USER),
        MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::RESUMED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PauseScreenCaptureInner_CreatedState_001, TestSize.Level2)
{
    server_->captureState_ = AVScreenCaptureState::CREATED;
    EXPECT_EQ(server_->PauseScreenCaptureInner(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_PAUSED_BY_USER),
        MSERR_INVALID_OPERATION_STARTED_RESUMED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PostStartScreenCapture_Success_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->appInfo_.appTokenId = 0;
    server_->appInfo_.appPid = getpid();
    server_->appInfo_.appUid = 0;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_SPECIFIED_WINDOW;
    server_->captureScene_.store(CaptureScene::WINDOW);
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->missionInfos_ = {{100, true}};
    server_->captureState_ = AVScreenCaptureState::STARTING;
    server_->interestWindowId_ = -1;
    server_->PostStartScreenCapture(MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STARTED);
    EXPECT_EQ(server_->interestWindowId_, 100);
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.startUsingRet = 0;
    server_->appInfo_.appUid = 100;
    server_->appInfo_.appTokenId = 4294967295;
    server_->captureState_ = AVScreenCaptureState::STARTING;
    server_->PostStartScreenCapture(MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STARTED);
}

// ===================== Round 2: remaining branch clusters =====================

HWTEST_F(ScreenCaptureServerCovDmTest, PrepareStartCapture_Ok_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->appInfo_.appUid = 0;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->density_ = 0.0f;
    ASSERT_EQ(server_->PrepareStartCapture(), MSERR_OK);
    EXPECT_FLOAT_EQ(server_->density_, 2.0f);
    server_->isSystemUI2_ = true;
    server_->density_ = 0.0f;
    ASSERT_EQ(server_->PrepareStartCapture(), MSERR_OK);
    EXPECT_EQ(server_->isSystemUI2_, false);
    EXPECT_FLOAT_EQ(server_->density_, 2.0f);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureStream_VideoInvalid_001, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_INVALID;
    screenCaptureServer_->audioSource_ = std::make_shared<AudioDataSourceGeneric>(
        AudioCombinePolicy::PASSTHROUGH, false);
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureStream(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureStreamParams_InvalidStates_001, TestSize.Level2)
{
    screenCaptureServer_->surface_ = OHOS::Surface::CreateSurfaceAsConsumer();
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_INVALID;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(screenCaptureServer_->CheckCaptureStreamParams(), MSERR_INVALID_VAL);
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_INVALID;
    EXPECT_EQ(screenCaptureServer_->CheckCaptureStreamParams(), MSERR_INVALID_VAL);
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(screenCaptureServer_->CheckCaptureStreamParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AcquireAudioBuffer_InnerNotRecording_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo,
        "CovInnerNotRec", true);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_STOPED;
    std::shared_ptr<AudioBuffer> audioBuffer;
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::ALL_PLAYBACK),
        MSERR_UNKNOWN);
}

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerFunctionTest, TelCallStateUpdated_SameThenChange_001, TestSize.Level2)
{
    SetKeepCaptureDuringCall(*screenCaptureServer_, true);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->isInTelCall_.store(false);
    ASSERT_EQ(screenCaptureServer_->TelCallStateUpdated(false), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->isInTelCall_.load(), false);
    ASSERT_EQ(screenCaptureServer_->TelCallStateUpdated(true), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->isInTelCall_.load(), true);
}
#endif

HWTEST_F(ScreenCaptureServerCovDmTest, ResumeScreenCaptureInner_InnerStartFail_001, TestSize.Level2)
{
    AcwFlagGuard flagGuard;
    g_acwCreateMockFlags.startFail = true;
    auto recorder = std::make_shared<MockRecorderService>();
    ON_CALL(*recorder, Resume()).WillByDefault(Return(MSERR_OK));
    server_->recorder_ = recorder;
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->captureState_ = AVScreenCaptureState::PAUSED;
    server_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->isMicrophoneSwitchTurnOn_.store(false);
    server_->audioSource_ = std::make_shared<AudioDataSourceGeneric>(AudioCombinePolicy::MIX_ALL, false);
    server_->audioRendererState_.store(AUDIO_STATE_HEADSET_MASK);
    server_->isMicrophoneSwitchTurnOn_.store(false);
    ASSERT_EQ(server_->ResumeScreenCaptureInner(
        AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_RESUMED_BY_USER), MSERR_UNKNOWN_AUDIO_START);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

// ===================== Round 3: remaining winnable arms =====================

HWTEST_F(ScreenCaptureServerCovDmTest, PrepareStartCapture_DisplayNull_001, TestSize.Level2)
{
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(nullptr));
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->appInfo_.appUid = 0;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->PrepareStartCapture(), MSERR_UNKNOWN_CREATE_VIRTUAL_SCREEN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckAllParams_FileMode_001, TestSize.Level2)
{
    RecorderInfo recorderInfo;
    SetRecorderInfo(recorderInfo);
    SetValidConfigFile(recorderInfo);
    ASSERT_EQ(InitFileScreenCaptureServer(), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->CheckAllParams(), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureConfig_.dataType, DataType::CAPTURE_FILE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, GetPixelMap_MissingAndValidPath_001, TestSize.Level2)
{
    EXPECT_EQ(screenCaptureServer_->GetPixelMap("/data/local/tmp/cov_missing.png"), nullptr);
    EXPECT_EQ(screenCaptureServer_->GetPixelMapSvg("/data/local/tmp/cov_missing.svg", 10, 10), nullptr);
    const char *svg = "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"10\" height=\"10\"></svg>";
    int32_t fd = open("/data/test/media/cov_valid.svg", O_CREAT | O_WRONLY, 0777);
    ASSERT_EQ(write(fd, svg, strlen(svg)), static_cast<ssize_t>(strlen(svg)));
    close(fd);
    EXPECT_NE(screenCaptureServer_->GetPixelMapSvg("/data/test/media/cov_valid.svg", 10, 10), nullptr);
}

HWTEST_F(ScreenCaptureServerFunctionTest, GetScreenScaleMode_FillModes_001, TestSize.Level2)
{
    EXPECT_EQ(screenCaptureServer_->GetScreenScaleMode(AVScreenCaptureFillMode::PRESERVE_ASPECT_RATIO),
        ScreenScaleMode::UNISCALE_MODE);
    EXPECT_EQ(screenCaptureServer_->GetScreenScaleMode(AVScreenCaptureFillMode::SCALE_TO_FILL),
        ScreenScaleMode::FILL_MODE);
    EXPECT_EQ(screenCaptureServer_->GetScreenScaleMode(static_cast<AVScreenCaptureFillMode>(2)),
        ScreenScaleMode::UNISCALE_MODE);
    EXPECT_EQ(screenCaptureServer_->GetScreenScaleMode(static_cast<AVScreenCaptureFillMode>(5)),
        ScreenScaleMode::UNISCALE_MODE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureArea_NotAlive_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STOPPED;
    EXPECT_EQ(screenCaptureServer_->SetCaptureArea(COV_SCREEN_ID, {0, 0, 10, 10}),
        MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetMicrophoneEnabled_MicStartFail_001, TestSize.Level2)
{
    AcwFlagGuard flagGuard;
    g_acwCreateMockFlags.startFail = true;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(true);
    EXPECT_EQ(screenCaptureServer_->SetMicrophoneEnabled(true), MSERR_UNKNOWN_AUDIO_START);
}

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerFunctionTest, TelCallStateUpdated_PausedState_001, TestSize.Level2)
{
    SetKeepCaptureDuringCall(*screenCaptureServer_, false);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::PAUSED;
    screenCaptureServer_->isInTelCall_.store(false);
    ASSERT_EQ(screenCaptureServer_->TelCallStateUpdated(true), MSERR_OK);
    WaitForTaskComplete();
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::PAUSED);
    EXPECT_EQ(screenCaptureServer_->isInTelCall_.load(), true);
}
#endif

HWTEST_F(ScreenCaptureServerCovDmTest, PostStartScreenCapture_TwoMissions_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->appInfo_.appTokenId = 0;
    server_->appInfo_.appPid = getpid();
    server_->appInfo_.appUid = 0;
    server_->isSystemRecorder_.store(true);
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_SPECIFIED_WINDOW;
    server_->captureScene_.store(CaptureScene::WINDOW);
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->missionInfos_ = {{100, true}, {200, true}};
    server_->captureState_ = AVScreenCaptureState::STARTING;
    server_->interestWindowId_ = -1;
    server_->PostStartScreenCapture(MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STARTED);
    EXPECT_EQ(server_->interestWindowId_, -1);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PrepareVirtualScreenMirror_SpecifiedScreen_Ok_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    ON_CALL(*dmFlow_, GetDisplayById(_)).WillByDefault(Return(display));
    ON_CALL(*dmFlow_, GetAllDisplayIds(_)).WillByDefault(
        Return(std::vector<DisplayId>{COV_SCREEN_ID}));
    ON_CALL(*dmFlow_, SetVirtualScreenSecurityExemption(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, MakeMirror(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    auto screen = MakeMockScreen(COV_VIRTUAL_SCREEN_ID);
    ON_CALL(*smFlow_, GetScreenById(_)).WillByDefault(Return(screen));
    ON_CALL(*smFlow_, SetVirtualMirrorScreenScaleMode(_, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, SetVirtualScreenMaxRefreshRate(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_SPECIFIED_SCREEN;
    server_->captureScene_.store(CaptureScene::SCREEN);
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->displayIds_ = {COV_SCREEN_ID};
    server_->canvasRotation_ = false;
    server_->captureState_ = AVScreenCaptureState::CREATED;
    ASSERT_EQ(server_->PrepareVirtualScreenMirror(), MSERR_OK);
    EXPECT_EQ(server_->virtualScreen_->GetSourceDisplayId(), COV_SCREEN_ID);
}

// ===================== Round 4: real-window IPC + registration-failure arms =====================

HWTEST_F(ScreenCaptureServerCovDmTest, GetDisplayIdOfWindows_RealWindowMap_001, TestSize.Level2)
{
    WindowManagerMockGuard wmGuard;
    g_windowManagerMockFlags.active = true;
    g_windowManagerMockFlags.getDisplayIdByWindowIdRet = Rosen::WMError::WM_OK;
    g_windowManagerMockFlags.windowDisplayIdMap = {{45, 7}};
    g_windowManagerMockFlags.focusValid = true;
    g_windowManagerMockFlags.focusWindowId = 45;
    g_windowManagerMockFlags.focusDisplayId = 7;
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->missionInfos_ = {{45, true}};
    server_->captureScene_.store(CaptureScene::APP);
    server_->displayIds_.clear();
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), 7u);
    ASSERT_EQ(server_->displayIds_.size(), 1u);
    EXPECT_EQ(server_->displayIds_.front(), 7u);
    g_windowManagerMockFlags.focusWindowId = 999;
    server_->displayIds_ = {7};
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), 7u);
    server_->displayIds_ = {9};
    ASSERT_EQ(server_->GetDisplayIdOfWindows(), 7u);
    ASSERT_EQ(server_->displayIds_.size(), 1u);
    EXPECT_EQ(server_->displayIds_.front(), 7u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, PrepareSelectWindow_VirtualExtended_001, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.captureMode = CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN;
    screenCaptureServer_->captureScene_.store(CaptureScene::EXTENDED);
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->displayIds_ = {COV_SCREEN_ID};
    Json::Value root(Json::objectValue);
    ASSERT_EQ(screenCaptureServer_->PrepareSelectWindow(root), MSERR_UNKNOWN);
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
    EXPECT_EQ(screenCaptureServer_->displayIds_, std::vector<Rosen::ScreenId>({COV_SCREEN_ID}));
}

HWTEST_F(ScreenCaptureServerFunctionTest, NotificationSubscriber_OnResponse_Stop_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    NotificationSubscriber subscriber;
    subscriber.OnResponse(screenCaptureServer_->sessionId_, nullptr);
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STARTED);
    OHOS::sptr<OHOS::Notification::NotificationButtonOption> buttonOption =
        new OHOS::Notification::NotificationButtonOption();
    buttonOption->SetButtonName("stop");
    subscriber.OnResponse(screenCaptureServer_->sessionId_, buttonOption);
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, StartScreenCaptureInner_PermFail_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->appInfo_.appUid = 100;
    server_->appInfo_.appTokenId = 0;
    server_->appInfo_.appPid = getpid();
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->StartScreenCaptureInner(false), MSERR_INVALID_OPERATION);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, Release_PrivacyStopFail_001, TestSize.Level2)
{
    screenCaptureServer_->appInfo_.appUid = 100;
    screenCaptureServer_->appInfo_.appTokenId = 999999;
    screenCaptureServer_->appInfo_.appPid = getpid();
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->Release();
    EXPECT_EQ(screenCaptureServer_->sessionId_, -1);
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.stopUsingRet = 0;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->Release();
    EXPECT_EQ(screenCaptureServer_->sessionId_, -1);
}

HWTEST_F(ScreenCaptureServerFunctionTest, DestroyPrivacySheet_NoAbility_001, TestSize.Level2)
{
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    EXPECT_EQ(screenCaptureServer_->DestroyPrivacySheet(), false);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PauseScreenCaptureInner_InvalidVirtualScreen_001, TestSize.Level2)
{
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(Rosen::SCREEN_ID_INVALID);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->PauseScreenCaptureInner(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_PAUSED_BY_USER),
        MSERR_OK);
    ASSERT_EQ(server_->virtualScreen_->GetScreenId(), Rosen::SCREEN_ID_INVALID);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::PAUSED);
}

// ===================== Round 6: link-time interposition mocks =====================

HWTEST_F(ScreenCaptureServerCovDmTest, OnCaptureContentChanged_WMListWindowInfoOk_001, TestSize.Level2)
{
    WindowManagerMockGuard wmGuard;
    g_windowManagerMockFlags.active = true;
    g_windowManagerMockFlags.listWindowInfoRet = Rosen::WMError::WM_OK;
    g_windowManagerMockFlags.listWindowInfoFill = true;
    auto recorderCb = std::make_shared<ContentChangedProbe>();
    server_->cbProxy_->SetCallback(recorderCb);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->virtualScreen_->SetSourceDisplayIds({COV_SCREEN_ID});
    server_->curWindowInDisplayId_ = COV_SCREEN_ID;
    server_->curWindowLifecycle_ = ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND;
    server_->interestWindowId_ = 45;
    server_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    server_->OnCaptureContentChanged(false);
    EXPECT_EQ(server_->curWindowEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 1);
}

HWTEST_F(ScreenCaptureServerCovDmTest, NotifyWindowVisible_WMListWindowInfoOk_001, TestSize.Level2)
{
    WindowManagerMockGuard wmGuard;
    g_windowManagerMockFlags.active = true;
    g_windowManagerMockFlags.listWindowInfoRet = Rosen::WMError::WM_OK;
    g_windowManagerMockFlags.listWindowInfoFill = true;
    auto recorderCb = std::make_shared<ContentChangedProbe>();
    server_->cbProxy_->SetCallback(recorderCb);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    server_->NotifyWindowVisible(45);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 1);
    EXPECT_EQ(recorderCb->AreaSeen(), true);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckPrivacyProtectPermission_Granted_001, TestSize.Level2)
{
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.verifyGranted = true;
    screenCaptureServer_->appInfo_.appTokenId = 4294967295;
    EXPECT_EQ(screenCaptureServer_->CheckPrivacyProtectPermission(), true);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCustScrRecPermission_Granted_001, TestSize.Level2)
{
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.verifyGranted = true;
    g_privacyMockFlags.addRecordRet = 0;
    screenCaptureServer_->appInfo_.appTokenId = 4294967295;
    EXPECT_EQ(screenCaptureServer_->CheckCustScrRecPermission(), true);
    g_privacyMockFlags.addRecordRet = -1;
    EXPECT_EQ(screenCaptureServer_->CheckCustScrRecPermission(), true);
    g_privacyMockFlags.startAbilityRet = 0;
    EXPECT_EQ(screenCaptureServer_->DestroyPrivacySheet(), true);
}

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerFunctionTest, SetMicrophoneEnabled_InCall_001, TestSize.Level2)
{
    ProviderMockGuard providerGuard;
    g_providerMockFlags.inCallActive = true;
    g_providerMockFlags.isInCall = true;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(true);
    EXPECT_EQ(screenCaptureServer_->SetMicrophoneEnabled(true), MSERR_UNKNOWN_INCALL);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PrepareStartCapture_InCallAbort_001, TestSize.Level2)
{
    ProviderMockGuard providerGuard;
    g_providerMockFlags.inCallActive = true;
    g_providerMockFlags.isInCall = true;
    SetKeepCaptureDuringCall(*server_, false);
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->appInfo_.appUid = 0;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->PrepareStartCapture(), MSERR_UNSUPPORT_INCALL);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::CREATED);
}
#endif

HWTEST_F(ScreenCaptureServerFunctionTest, AddWatermark_NoRecorder_001, TestSize.Level2)
{
    ProviderMockGuard providerGuard;
    g_providerMockFlags.createRecorderNull = true;
    auto watermarkBuffer = CreateWatermarkBuffer();
    int32_t watermarkCount = 1;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(screenCaptureServer_->AddWatermark(watermarkBuffer, 10, 10, watermarkCount),
        MSERR_UNKNOWN_CREAT_RECORDER);
}

HWTEST_F(ScreenCaptureServerCovDmTest, CreateVirtualScreen_NoSurface_001, TestSize.Level2)
{
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->surface_ = nullptr;
    server_->consumer_ = nullptr;
    EXPECT_EQ(server_->CreateVirtualScreen(), MSERR_UNKNOWN);
    server_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(server_->CreateVirtualScreen(), MSERR_UNKNOWN);
    server_->consumer_ = OHOS::Surface::CreateSurfaceAsConsumer();
    server_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(server_->CreateVirtualScreen(), MSERR_UNKNOWN_CREATE_VIRTUAL_SCREEN);
    ON_CALL(*smFlow_, CreateVirtualScreen(_, _)).WillByDefault(
        DoAll(SetArgPointee<1>(Rosen::DMError::DM_ERROR_HDR_NOT_SUPPORT),
            Return(COV_VIRTUAL_SCREEN_ID)));
    EXPECT_EQ(server_->CreateVirtualScreen(), MSERR_INVALID_OPERATION_CREATE_HDR);
}

HWTEST_F(ScreenCaptureServerCovDmTest, GetMultiDisplayCapability_ExceedMaxAndInvalidParam_001, TestSize.Level2)
{
    std::vector<uint64_t> tooMany(1001, COV_SCREEN_ID);
    MultiDisplayCapability capability;
    EXPECT_EQ(server_->GetMultiDisplayCaptureCapability(tooMany, capability), MSERR_INVALID_OPERATION);
    EXPECT_EQ(server_->GetMultiDisplayCaptureCapability({}, capability), MSERR_INVALID_OPERATION);
    ON_CALL(*smFlow_, QueryMultiScreenCapture(_, _)).WillByDefault(Return(DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(server_->GetMultiDisplayCaptureCapability({COV_SCREEN_ID, COV_VIRTUAL_SCREEN_ID}, capability),
        MSERR_OK);
    ON_CALL(*dmFlow_, GetAllDisplayIds(_)).WillByDefault(
        Return(std::vector<DisplayId>{COV_SCREEN_ID}));
    MirrorContext ctx;
    EXPECT_EQ(server_->ValidateMirrorDisplayIds(ctx, CaptureScene::SCREEN), MSERR_UNKNOWN);
}

// ===================== Round 7: mock variant arms =====================

HWTEST_F(ScreenCaptureServerCovDmTest, OnCaptureContentChanged_WMListVariants_001, TestSize.Level2)
{
    WindowManagerMockGuard wmGuard;
    auto recorderCb = std::make_shared<ContentChangedProbe>();
    server_->cbProxy_->SetCallback(recorderCb);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->virtualScreen_->SetSourceDisplayIds({COV_SCREEN_ID});
    server_->curWindowInDisplayId_ = COV_SCREEN_ID;
    server_->curWindowLifecycle_ = ISessionLifecycleListener::SessionLifecycleEvent::FOREGROUND;
    server_->interestWindowId_ = 45;
    server_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    g_windowManagerMockFlags.active = true;
    g_windowManagerMockFlags.listWindowInfoRet = Rosen::WMError::WM_OK;
    server_->OnCaptureContentChanged(false);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 0);
    g_windowManagerMockFlags.listWindowInfoNullFront = true;
    server_->OnCaptureContentChanged(false);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 0);
    g_windowManagerMockFlags.listWindowInfoNullFront = false;
    g_windowManagerMockFlags.listWindowInfoFill = true;
    server_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    server_->OnCaptureContentChanged(false);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 0);
}

HWTEST_F(ScreenCaptureServerCovDmTest, NotifyWindowVisible_WMListVariants_001, TestSize.Level2)
{
    WindowManagerMockGuard wmGuard;
    auto recorderCb = std::make_shared<ContentChangedProbe>();
    server_->cbProxy_->SetCallback(recorderCb);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->curWindowEvent_ = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE;
    g_windowManagerMockFlags.active = true;
    g_windowManagerMockFlags.listWindowInfoRet = Rosen::WMError::WM_OK;
    server_->NotifyWindowVisible(45);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 0);
    EXPECT_EQ(server_->curWindowEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
    g_windowManagerMockFlags.listWindowInfoNullFront = true;
    server_->NotifyWindowVisible(45);
    EXPECT_EQ(recorderCb->ContentChangedCount(), 0);
    EXPECT_EQ(server_->curWindowEvent_, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_HIDE);
}

#ifdef SUPPORT_CALL
HWTEST_F(ScreenCaptureServerCovDmTest, PrepareStartCapture_KeepDuringCall_001, TestSize.Level2)
{
    ProviderMockGuard providerGuard;
    g_providerMockFlags.inCallActive = true;
    g_providerMockFlags.isInCall = true;
    SetKeepCaptureDuringCall(*server_, true);
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->appInfo_.appUid = 0;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->PrepareStartCapture(), MSERR_OK);
    EXPECT_FLOAT_EQ(server_->density_, 2.0f);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::CREATED);
}
#endif

HWTEST_F(ScreenCaptureServerCovDmTest, StartScreenCaptureInner_AuthWindow_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->appInfo_.appUid = 100;
    server_->appInfo_.appTokenId = 4294967295;
    server_->appInfo_.appPid = getpid();
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.startAbilityRet = 0;
    server_->StartScreenCaptureInner(true);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AcquireAudioBuffer_InnerEmptyBuffers_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo,
        "CovInnerEmpty", true);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    std::shared_ptr<AudioBuffer> audioBuffer;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::ALL_PLAYBACK),
        MSERR_UNKNOWN);
    EXPECT_EQ(audioBuffer, nullptr);
    screenCaptureServer_->innerAudioCapture_ = nullptr;
    EXPECT_EQ(wrapper->captureState_, AudioCapturerWrapperState::CAPTURER_RECORDING);
}

HWTEST_F(ScreenCaptureServerCovDmTest, ValidateMirrorDisplayIds_Variants_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    ON_CALL(*dmFlow_, GetAllDisplayIds(_)).WillByDefault(Return(std::vector<DisplayId>{}));
    MirrorContext ctx;
    EXPECT_EQ(server_->ValidateMirrorDisplayIds(ctx, CaptureScene::SCREEN), MSERR_UNKNOWN);
    ctx.displayIds = {Rosen::SCREEN_ID_INVALID};
    EXPECT_EQ(server_->ValidateMirrorDisplayIds(ctx, CaptureScene::SCREEN), MSERR_UNKNOWN);
    ctx.displayIds = {COV_SCREEN_ID};
    EXPECT_EQ(server_->ValidateMirrorDisplayIds(ctx, CaptureScene::WINDOW), MSERR_OK);
    EXPECT_EQ(server_->ValidateMirrorDisplayIds(ctx, CaptureScene::SCREEN), MSERR_UNKNOWN);
    ON_CALL(*dmFlow_, GetAllDisplayIds(_)).WillByDefault(
        Return(std::vector<DisplayId>{COV_SCREEN_ID}));
    EXPECT_EQ(server_->ValidateMirrorDisplayIds(ctx, CaptureScene::SCREEN), MSERR_OK);
    server_->displayIds_.clear();
    server_->missionInfos_.clear();
    MirrorContext built = server_->BuildMirrorContext();
    EXPECT_EQ(built.displayIds, std::vector<uint64_t>({COV_SCREEN_ID}));
}

HWTEST_F(ScreenCaptureServerFunctionTest, SyncAudioCaptures_IgnoreMicStartFail_001, TestSize.Level2)
{
    AcwFlagGuard flagGuard;
    g_acwCreateMockFlags.startFail = true;
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->isMicrophoneSwitchTurnOn_.store(true);
    screenCaptureServer_->audioRendererState_.store(0);
    screenCaptureServer_->audioSource_ = std::make_shared<AudioDataSourceGeneric>(
        AudioCombinePolicy::MIX_ALL, false);
    ASSERT_EQ(screenCaptureServer_->SyncAudioCaptures(true), MSERR_OK);
    ASSERT_NE(screenCaptureServer_->micAudioCapture_, nullptr);
    EXPECT_EQ(screenCaptureServer_->micAudioCapture_->IsRecording(), false);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PauseResumeScreenCapture_NullVirtualScreen_001, TestSize.Level2)
{
    server_->virtualScreen_.reset();
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->PauseScreenCaptureInner(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_PAUSED_BY_USER),
        MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::PAUSED);
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->ResumeScreenCaptureInner(
        AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_RESUMED_BY_USER), MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::RESUMED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PostStartScreenCapture_PrivacyFirstPidFail_001, TestSize.Level2)
{
    PrivacyKitMockGuard privacyGuard;
    auto ssmMock = InjectMockSceneSessionManagerLite();
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.startUsingRet = -1;
    server_->appInfo_.appTokenId = 4294967295;
    server_->appInfo_.appPid = 34567;
    server_->appInfo_.appUid = 100;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->missionInfos_.clear();
    server_->captureState_ = AVScreenCaptureState::STARTING;
    server_->PostStartScreenCapture(MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STOPPED);
    EXPECT_EQ(server_->interestWindowId_, -1);
}

// ===================== Round 8: final targeted arms =====================

HWTEST_F(ScreenCaptureServerCovDmTest, PrepareStartCapture_InvalidMode_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->appInfo_.appUid = 0;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_INVAILD;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->PrepareStartCapture(), MSERR_INVALID_VAL);
    ASSERT_EQ(server_->StartScreenCaptureInner(false), MSERR_INVALID_VAL);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::CREATED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitRecorder_NullRecorder_001, TestSize.Level2)
{
    ProviderMockGuard providerGuard;
    g_providerMockFlags.createRecorderNull = true;
    ASSERT_EQ(screenCaptureServer_->SetOutputFile(MakeTestOutputFd()), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->InitRecorder(), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureStream_AudioStartFail_001, TestSize.Level2)
{
    AcwFlagGuard flagGuard;
    g_acwCreateMockFlags.startFail = true;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureStream(), MSERR_UNKNOWN_AUDIO_START);
}

HWTEST_F(ScreenCaptureServerCovDmTest, StartScreenCaptureStream_VirtualScreenFail_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    ON_CALL(*dmFlow_, GetDisplayById(_)).WillByDefault(Return(display));
    ON_CALL(*smFlow_, CreateVirtualScreen(_, _)).WillByDefault(Return(Rosen::SCREEN_ID_INVALID));
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->surface_ = OHOS::Surface::CreateSurfaceAsConsumer();
    EXPECT_EQ(server_->StartScreenCaptureStream(), MSERR_UNKNOWN_CREATE_VIRTUAL_SCREEN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureFile_RecorderChain_001, TestSize.Level2)
{
    auto recorder = std::make_shared<MockRecorderService>();
    ON_CALL(*recorder, SetVideoSource(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetOutputFormat(_)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetAudioDataSource(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetAudioEncoder(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetAudioSampleRate(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetAudioChannels(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetAudioEncodingBitRate(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetVideoEncoder(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetVideoSize(_, _, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetVideoFrameRate(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetVideoEncodingBitRate(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetVideoEnableBFrame(_, _)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetOutputFile(_)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, SetStabilizationMode(_)).WillByDefault(Return(MSERR_OK));
    ON_CALL(*recorder, Prepare()).WillByDefault(Return(MSERR_OK));
    screenCaptureServer_->recorder_ = recorder;
    ASSERT_EQ(screenCaptureServer_->SetOutputFile(MakeTestOutputFd()), MSERR_OK);
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    ON_CALL(*recorder, SetVideoIsHdr(_, _)).WillByDefault(Return(MSERR_INVALID_OPERATION));
    EXPECT_EQ(screenCaptureServer_->InitRecorder(), MSERR_UNKNOWN_RECORDER_INIT);
    ON_CALL(*recorder, SetVideoIsHdr(_, _)).WillByDefault(Return(MSERR_OK));
    screenCaptureServer_->recorder_ = recorder;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    AcwFlagGuard flagGuard;
    g_acwCreateMockFlags.startFail = true;
    screenCaptureServer_->audioSource_ = std::make_shared<AudioDataSourceGeneric>(
        AudioCombinePolicy::MIX_ALL, false);
    screenCaptureServer_->audioRendererState_.store(AUDIO_STATE_HEADSET_MASK);
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureFile(), MSERR_UNKNOWN);
}

// ===================== Round 9: misc-kit interposition + direct arms =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetAndCheckSaLimit_InstanceLimitFail_001, TestSize.Level2)
{
    ON_CALL(GetMockMediaUtils(), IsSACalling()).WillByDefault(Return(true));
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    std::vector<std::shared_ptr<ScreenCaptureServer>> serverList;
    UniqueIDGenerator gIdGenerator(60);
    for (int32_t i = 0; i <= ScreenCaptureServerManager::GetInstance().maxSessionPerUid_; i++) {
        auto server = MakeScreenCaptureServerShared();
        serverList.push_back(server);
        int32_t sessionId = gIdGenerator.GetNewID();
        server->sessionId_ = sessionId;
        server->appInfo_.appUid = 200;
        ScreenCaptureServerManager::GetInstance().RegisterServer(sessionId, server, 200);
    }
    OHOS::AudioStandard::AppInfo appInfo;
    appInfo.appUid = 200;
    ASSERT_EQ(screenCaptureServer_->SetAndCheckSaLimit(appInfo), MSERR_INVALID_OPERATION);
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    ScreenCaptureServerManager::GetInstance().saUidAppUidMap_.clear();
    EXPECT_EQ(screenCaptureServer_->saUid_, -1);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckCaptureStreamParams_AllValid_001, TestSize.Level2)
{
    screenCaptureServer_->surface_ = OHOS::Surface::CreateSurfaceAsConsumer();
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    ASSERT_EQ(screenCaptureServer_->CheckCaptureStreamParams(), MSERR_OK);
    screenCaptureServer_->surface_ = nullptr;
    EXPECT_EQ(screenCaptureServer_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate,
        TEST_SAMPLE_RATE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureFile_InitRecorderFail_001, TestSize.Level2)
{
    ProviderMockGuard providerGuard;
    g_providerMockFlags.createRecorderNull = true;
    ASSERT_EQ(screenCaptureServer_->SetOutputFile(MakeTestOutputFd()), MSERR_OK);
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    screenCaptureServer_->captureConfig_.audioInfo.micCapInfo.audioChannels = TEST_CHANNELS;
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureFile(), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AcquireAudioBuffer_NullOutBuffer_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    auto wrapper = CreateTestWrapper(screenCaptureServer_->captureConfig_.audioInfo.micCapInfo,
        "CovMicNullOut", false);
    wrapper->captureState_ = AudioCapturerWrapperState::CAPTURER_RECORDING;
    wrapper->availBuffers_.push_back(MakeTestCacheBuffer(AudioCaptureSourceType::MIC));
    std::shared_ptr<AudioBuffer> audioBuffer;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::MIC),
        MSERR_OK);
    ASSERT_NE(audioBuffer, nullptr);
    std::shared_ptr<AudioBuffer> nullBuffer;
    wrapper->availBuffers_.push_back(MakeTestCacheBuffer(AudioCaptureSourceType::MIC));
    screenCaptureServer_->micAudioCapture_ = nullptr;
    EXPECT_EQ(screenCaptureServer_->AcquireAudioBuffer(nullBuffer, AudioCaptureSourceType::MIC),
        MSERR_UNKNOWN);
    EXPECT_EQ(nullBuffer, nullptr);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PauseResumeScreenCapture_InvalidVirtualScreen_001, TestSize.Level2)
{
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(Rosen::SCREEN_ID_INVALID);
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->PauseScreenCaptureInner(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_PAUSED_BY_USER),
        MSERR_OK);
    ASSERT_EQ(server_->virtualScreen_->GetScreenId(), Rosen::SCREEN_ID_INVALID);
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->ResumeScreenCaptureInner(
        AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_RESUMED_BY_USER), MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::RESUMED);
}

HWTEST_F(ScreenCaptureServerFunctionTest, CreateScreenCaptureServer_SessionExhausted_001, TestSize.Level2)
{
    ScreenCaptureServerManager::GetInstance().serverMap_.clear();
    std::vector<IScreenCaptureService *> created;
    for (int32_t i = 0; i < ScreenCaptureServerManager::GetInstance().maxSessionId_ + 4; i++) {
        auto *svc = CreateScreenCaptureServer(CreateMockProviders().release());
        if (svc == nullptr) {
            break;
        }
        created.push_back(svc);
    }
    ASSERT_EQ(CreateScreenCaptureServer(CreateMockProviders().release()), nullptr);
    for (auto *svc : created) {
        DestroyScreenCaptureServer(svc);
    }
    auto *revived = CreateScreenCaptureServer(CreateMockProviders().release());
    ASSERT_NE(revived, nullptr);
    auto *server = static_cast<ScreenCaptureServer *>(revived);
    EXPECT_EQ(server->SetCanvasRotation(true), MSERR_OK);
    DestroyScreenCaptureServer(revived);
    ASSERT_NO_FATAL_FAILURE({ DestroyScreenCaptureServer(nullptr); });
}

HWTEST_F(ScreenCaptureServerCovDmTest, StartScreenCaptureInner_AuthWindowPopup_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    PrivacyKitMockGuard privacyGuard;
    MiscKitMockGuard miscGuard;
    g_privacyMockFlags.active = true;
    g_miscMockFlags.active = true;
    g_miscMockFlags.connectExtensionOk = true;
    server_->appInfo_.appUid = 100;
    server_->appInfo_.appTokenId = 4294967295;
    server_->appInfo_.appPid = getpid();
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    ASSERT_EQ(server_->StartScreenCaptureInner(true), MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::POPUP_WINDOW);
}

HWTEST_F(ScreenCaptureServerCovDmTest, StartScreenCaptureInner_StreamPostFail_001, TestSize.Level2)
{
    AcwFlagGuard flagGuard;
    g_acwCreateMockFlags.startFail = true;
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    server_->appInfo_.appUid = 0;
    server_->appInfo_.appPid = getpid();
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->captureConfig_.audioInfo.innerCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_VALID;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = TEST_SAMPLE_RATE;
    server_->captureConfig_.audioInfo.innerCapInfo.audioChannels = TEST_CHANNELS;
    server_->captureConfig_.audioInfo.micCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state =
        AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->StartScreenCaptureInner(false), MSERR_UNKNOWN_AUDIO_START);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STOPPED);
}

// ===================== Round 8: new-master scene-model branches =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureMode_SceneFromMode_Variants_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    EXPECT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_SPECIFIED_SCREEN), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::SCREEN);
    EXPECT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_SPECIFIED_WINDOW), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::WINDOW);
    EXPECT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_SPECIFIED_WINDOW_CONTENT_ONLY), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::WINDOW_CONTENT_ONLY);
    EXPECT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::EXTENDED);
    EXPECT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_HOME_SCREEN), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureScene_.load(), CaptureScene::HOME);
}

HWTEST_F(ScreenCaptureServerCovDmTest, CheckCaptureStreamParams_InnerVideoInvalid_001, TestSize.Level2)
{
    server_->captureConfig_.audioInfo.micCapInfo.state = AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.audioInfo.innerCapInfo.state = AVScreenCaptureParamValidationState::VALIDATION_INVALID;
    server_->captureConfig_.videoInfo.videoCapInfo.state = AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->CheckCaptureStreamParams(), MSERR_INVALID_VAL);
    server_->captureConfig_.audioInfo.innerCapInfo.state = AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    server_->captureConfig_.videoInfo.videoCapInfo.state = AVScreenCaptureParamValidationState::VALIDATION_INVALID;
    EXPECT_EQ(server_->CheckCaptureStreamParams(), MSERR_INVALID_VAL);
    server_->captureConfig_.videoInfo.videoCapInfo.state = AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->CheckCaptureStreamParams(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, OnStartScreenCapture_SkipWindowScene_001, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = static_cast<DataType>(99);
    screenCaptureServer_->captureScene_.store(CaptureScene::WINDOW);
    screenCaptureServer_->missionInfos_ = {{100, true}};
    EXPECT_EQ(screenCaptureServer_->OnStartScreenCapture(true), MSERR_UNSUPPORT);
    screenCaptureServer_->missionInfos_ = {{100, true}, {200, true}};
    EXPECT_EQ(screenCaptureServer_->OnStartScreenCapture(true), MSERR_UNSUPPORT);
    screenCaptureServer_->captureScene_.store(CaptureScene::HOME);
    EXPECT_EQ(screenCaptureServer_->OnStartScreenCapture(true), MSERR_UNSUPPORT);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ConvertToOutlineShape_Modes_001, TestSize.Level2)
{
    EXPECT_EQ(screenCaptureServer_->ConvertToOutlineShape(ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED),
        Rosen::OutlineShape::OUTLINE_SHAPE_RECTANGLE);
    EXPECT_EQ(screenCaptureServer_->ConvertToOutlineShape(ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CORNER_WRAP),
        Rosen::OutlineShape::OUTLINE_SHAPE_FOUR_CORNERS);
    EXPECT_EQ(screenCaptureServer_->ConvertToOutlineShape(static_cast<ScreenCaptureHighlightMode>(99)),
        Rosen::OutlineShape::OUTLINE_SHAPE_END);
}

HWTEST_F(ScreenCaptureServerFunctionTest, PostStartScreenCaptureSuccessAction_InvalidVirtualScreen_001, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(Rosen::SCREEN_ID_INVALID);
    screenCaptureServer_->PostStartScreenCaptureSuccessAction();
    EXPECT_EQ(screenCaptureServer_->captureState_.load(), AVScreenCaptureState::STARTED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PostStartScreenCapture_RegisterListenerFail_001, TestSize.Level2)
{
    auto ssmMock = InjectMockSceneSessionManagerLite();
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.startUsingRet = 0;
    g_privacyMockFlags.addRecordRet = 0;
    server_->appInfo_.appUid = 100;
    server_->appInfo_.appTokenId = 4294967295;
    server_->appInfo_.appPid = getpid();
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureState_ = AVScreenCaptureState::STARTING;
    server_->listenerManager_->eventListener_.reset();
    server_->PostStartScreenCapture(MSERR_OK);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STARTED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, FinishSelectWindow_ReselectVariants_001, TestSize.Level2)
{
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->virtualScreen_ = nullptr;
    EXPECT_EQ(server_->FinishSelectWindow(COV_SCREEN_ID), MSERR_UNKNOWN);
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    ON_CALL(*smFlow_, MakeMirror(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->displayIds_ = {COV_SCREEN_ID};
    server_->captureScene_.store(CaptureScene::SCREEN);
    server_->listenerManager_->eventListener_.reset();
    EXPECT_EQ(server_->FinishSelectWindow(COV_SCREEN_ID), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerCovDmTest, RegisterSceneListeners_MultiMissions_001, TestSize.Level2)
{
    server_->captureScene_.store(CaptureScene::WINDOW);
    server_->missionInfos_ = {{100, true}, {200, true}};
    EXPECT_EQ(server_->RegisterSceneListeners(0), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitRecorderMix_RegisterListenerFail_001, TestSize.Level2)
{
    screenCaptureServer_->listenerManager_->eventListener_.reset();
    EXPECT_EQ(screenCaptureServer_->InitRecorderMix(), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, StartScreenCaptureInner_RegisterListenerFail_001, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    screenCaptureServer_->listenerManager_->eventListener_.reset();
    EXPECT_EQ(screenCaptureServer_->StartScreenCaptureInner(false), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, InitLiveViewContent_NoPlaceholder_001, TestSize.Level2)
{
    MiscKitMockGuard miscGuard;
    g_miscMockFlags.active = true;
    g_miscMockFlags.nullResourceManager = true;
    g_miscMockFlags.invalidLanguageTag = true;
    screenCaptureServer_->callingLabel_ = "TestApp";
    screenCaptureServer_->liveViewText_ = "seed";
    screenCaptureServer_->InitLiveViewContent();
    EXPECT_NE(screenCaptureServer_->localLiveViewContent_, nullptr);
    EXPECT_EQ(screenCaptureServer_->liveViewText_, "seed");
}

HWTEST_F(ScreenCaptureServerCovDmTest, InitVirtualScreenOption_MissionIdsByScene_001, TestSize.Level2)
{
    server_->captureScene_.store(CaptureScene::WINDOW_CONTENT_ONLY);
    server_->missionInfos_ = {{100, true}};
    auto contentOnlyOption = server_->InitVirtualScreenOption(nullptr);
    EXPECT_TRUE(contentOnlyOption.missionIds_.empty());
    server_->captureScene_.store(CaptureScene::WINDOW);
    auto windowOption = server_->InitVirtualScreenOption(nullptr);
    EXPECT_EQ(windowOption.missionIds_, std::vector<uint64_t>({100}));
}

HWTEST_F(ScreenCaptureServerFunctionTest, AudioRendererStateUpdate_ModemVariants_001, TestSize.Level2)
{
    SetupAudioDataSource(AudioCombinePolicy::MIX_ALL);
    std::vector<std::shared_ptr<AudioRendererChangeInfo>> changeInfos;
    auto running = std::make_shared<AudioRendererChangeInfo>();
    running->rendererState = RendererState::RENDERER_RUNNING;
    running->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_VOICE_MODEM_COMMUNICATION;
    changeInfos.push_back(running);
    auto paused = std::make_shared<AudioRendererChangeInfo>();
    paused->rendererState = RendererState::RENDERER_PAUSED;
    paused->rendererInfo.streamUsage = AudioStandard::StreamUsage::STREAM_USAGE_VOICE_MODEM_COMMUNICATION;
    changeInfos.push_back(paused);
    screenCaptureServer_->AudioRendererStateUpdate(changeInfos);
    EXPECT_EQ(screenCaptureServer_->audioRendererState_.load() & AUDIO_STATE_TEL, AUDIO_STATE_TEL);
    screenCaptureServer_->audioRendererState_.store(0);
    screenCaptureServer_->AudioRendererStateUpdate({paused});
    EXPECT_EQ(screenCaptureServer_->audioRendererState_.load() & AUDIO_STATE_TEL, 0u);
}

HWTEST_F(ScreenCaptureServerCovDmTest, ServerInnerGuards_NullScreen_001, TestSize.Level2)
{
    server_->virtualScreen_ = nullptr;
    EXPECT_EQ(server_->SetMaxVideoFrameRateInner(30), MSERR_INVALID_VAL);
    server_->PrivacyProtected();
    server_->captureState_ = AVScreenCaptureState::STARTED;
    std::shared_ptr<AudioBuffer> audioBuffer;
    EXPECT_EQ(server_->AcquireAudioBuffer(audioBuffer, AudioCaptureSourceType::MIC), MSERR_UNKNOWN);
    EXPECT_EQ(audioBuffer, nullptr);
}

HWTEST_F(ScreenCaptureServerCovDmTest, StartScreenRecording_StateArms_001, TestSize.Level2)
{
    server_->captureState_ = AVScreenCaptureState::STARTED;
    EXPECT_EQ(server_->StartScreenRecording(true), MSERR_INVALID_OPERATION);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::STARTED);
    server_->captureState_ = AVScreenCaptureState::CREATED;
    EXPECT_EQ(server_->StartScreenCaptureWithSurface(nullptr, true), MSERR_INVALID_OPERATION);
    EXPECT_EQ(server_->captureState_.load(), AVScreenCaptureState::CREATED);
}

HWTEST_F(ScreenCaptureServerCovDmTest, PrepareVirtualScreenMirror_ExtendedScene_001, TestSize.Level2)
{
    auto mainDisplay = MakeMockDisplay(COV_SCREEN_ID, 720, 1280);
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    auto screen = MakeMockScreen(COV_VIRTUAL_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    ON_CALL(*dmFlow_, GetDisplayById(_)).WillByDefault(Return(mainDisplay));
    ON_CALL(*smFlow_, GetScreenById(_)).WillByDefault(Return(screen));
    ON_CALL(*smFlow_, SetVirtualMirrorScreenScaleMode(_, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, SetVirtualScreenMaxRefreshRate(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*dmFlow_, ConvertScreenIdToRsScreenId(_, _)).WillByDefault(Return(true));
    ON_CALL(*smFlow_, SetMultiScreenMode(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, SetMultiScreenRelativePosition(_, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*dmFlow_, SetVirtualScreenSecurityExemption(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN;
    server_->captureScene_.store(CaptureScene::EXTENDED);
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->displayIds_ = {COV_SCREEN_ID};
    server_->canvasRotation_ = false;
    EXPECT_EQ(server_->PrepareVirtualScreenMirror(), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerCovDmTest, OnReceiveUserPrivacyAuthority_ReselectListenerFail_001, TestSize.Level2)
{
    auto display = MakeMockDisplay(COV_SCREEN_ID);
    ON_CALL(*dmFlow_, GetDefaultDisplaySync(_, _)).WillByDefault(Return(display));
    ON_CALL(*dmFlow_, GetDisplayById(_)).WillByDefault(Return(display));
    auto screen = MakeMockScreen(COV_VIRTUAL_SCREEN_ID);
    ON_CALL(*smFlow_, CreateVirtualScreen(_, _)).WillByDefault(Return(COV_VIRTUAL_SCREEN_ID));
    ON_CALL(*smFlow_, SetVirtualScreenAutoRotation(_, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, SetScreenSkipProtectedWindow(_, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, SetScreenPrivacyWindowTagSwitch(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, GetScreenById(_)).WillByDefault(Return(screen));
    ON_CALL(*smFlow_, SetVirtualMirrorScreenScaleMode(_, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, SetVirtualScreenMaxRefreshRate(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*smFlow_, MakeMirror(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    ON_CALL(*dmFlow_, SetVirtualScreenSecurityExemption(_, _, _)).WillByDefault(Return(DMError::DM_OK));
    server_->surface_ = OHOS::Surface::CreateSurfaceAsConsumer();
    ASSERT_NE(server_->surface_, nullptr);
    server_->displayIds_ = {COV_SCREEN_ID};
    server_->captureState_ = AVScreenCaptureState::STARTED;
    server_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    server_->captureConfig_.captureMode = CaptureMode::CAPTURE_HOME_SCREEN;
    server_->listenerManager_->eventListener_.reset();
    EXPECT_EQ(server_->OnReceiveUserPrivacyAuthority(true), MSERR_INVALID_OPERATION);
    EXPECT_EQ(server_->virtualScreen_->GetScreenId(), COV_VIRTUAL_SCREEN_ID);
}

// ===================== Round 9: active-mode permission arms (dlsym removed) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, CheckScreenCapturePermission_GrantedByMock_001, TestSize.Level2)
{
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.perPermission = true;
    g_privacyMockFlags.grantedPerms = {"ohos.permission.CAPTURE_SCREEN"};
    EXPECT_TRUE(screenCaptureServer_->CheckScreenCapturePermission());
    g_privacyMockFlags.grantedPerms = {};
    EXPECT_FALSE(screenCaptureServer_->CheckScreenCapturePermission());
}

HWTEST_F(ScreenCaptureServerFunctionTest, CheckPrivacyWindowSkipPermission_GrantedByMock_001, TestSize.Level2)
{
    PrivacyKitMockGuard privacyGuard;
    g_privacyMockFlags.active = true;
    g_privacyMockFlags.perPermission = true;
    g_privacyMockFlags.grantedPerms = {"ohos.permission.EXEMPT_CAPTURE_SCREEN_AUTHORIZE"};
    EXPECT_TRUE(screenCaptureServer_->CheckPrivacyWindowSkipPermission());
    g_privacyMockFlags.grantedPerms = {};
    EXPECT_FALSE(screenCaptureServer_->CheckPrivacyWindowSkipPermission());
}

HWTEST_F(ScreenCaptureServerCovDmTest, InitAudioCap_SourceDispatch_001, TestSize.Level2)
{
    server_->captureState_ = AVScreenCaptureState::CREATED;
    server_->captureConfig_.audioInfo.micCapInfo.audioSampleRate = 777;
    server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate = 888;
    AudioCaptureInfo micInfo;
    micInfo.audioSource = AudioCaptureSourceType::MIC;
    micInfo.audioSampleRate = TEST_SAMPLE_RATE;
    micInfo.audioChannels = TEST_CHANNELS;
    micInfo.state = AVScreenCaptureParamValidationState::VALIDATION_VALID;
    EXPECT_EQ(server_->InitAudioCap(micInfo), MSERR_OK);
    EXPECT_EQ(server_->captureConfig_.audioInfo.micCapInfo.audioSampleRate, TEST_SAMPLE_RATE);
    AudioCaptureInfo unknownInfo;
    unknownInfo.audioSource = AudioCaptureSourceType::SOURCE_INVALID;
    unknownInfo.audioSampleRate = 0;
    unknownInfo.audioChannels = 0;
    unknownInfo.state = AVScreenCaptureParamValidationState::VALIDATION_IGNORE;
    EXPECT_EQ(server_->InitAudioCap(unknownInfo), MSERR_OK);
    EXPECT_EQ(server_->captureConfig_.audioInfo.micCapInfo.audioSampleRate, TEST_SAMPLE_RATE);
    EXPECT_EQ(server_->captureConfig_.audioInfo.innerCapInfo.audioSampleRate, 888);
}

HWTEST_F(ScreenCaptureServerCovDmTest, HandleAppLifecycleEvent_WhitelistVariants_001, TestSize.Level2)
{
    server_->missionInfos_.clear();
    server_->virtualScreen_ = nullptr;
    server_->HandleAppLifecycleEvent(100, Rosen::SessionState::STATE_FOREGROUND);
    EXPECT_EQ(server_->missionInfos_.size(), 1u);
    EXPECT_EQ(server_->missionInfos_.front().missionId, 100u);
    ON_CALL(*smFlow_, AddVirtualScreenWhiteList(_, _)).WillByDefault(Return(DMError::DM_ERROR_INVALID_PARAM));
    ON_CALL(*smFlow_, RemoveVirtualScreenWhiteList(_, _)).WillByDefault(
        Return(DMError::DM_ERROR_INVALID_PARAM));
    server_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(COV_VIRTUAL_SCREEN_ID);
    server_->displayIds_ = {COV_SCREEN_ID};
    server_->HandleAppLifecycleEvent(200, Rosen::SessionState::STATE_FOREGROUND);
    EXPECT_EQ(server_->missionInfos_.size(), 2u);
    EXPECT_EQ(server_->missionInfos_.back().missionId, 200u);
    server_->HandleAppLifecycleEvent(200, Rosen::SessionState::STATE_BACKGROUND);
    EXPECT_EQ(server_->missionInfos_.size(), 2u);
    EXPECT_EQ(server_->missionInfos_.back().isForeground, false);
    server_->HandleAppLifecycleEvent(100, Rosen::SessionState::STATE_DISCONNECT);
    EXPECT_EQ(server_->missionInfos_.size(), 1u);
    EXPECT_EQ(server_->missionInfos_.front().missionId, 200u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, UpdateLiveViewPrivacy_States_001, TestSize.Level2)
{
    screenCaptureServer_->localLiveViewContent_ = nullptr;
    screenCaptureServer_->liveViewSubText_ = "seed";
    screenCaptureServer_->UpdateLiveViewPrivacy();
    EXPECT_EQ(screenCaptureServer_->liveViewSubText_, "seed");
    screenCaptureServer_->localLiveViewContent_ =
        std::make_shared<Notification::NotificationLocalLiveViewContent>();
    screenCaptureServer_->localLiveViewContent_->SetText("old");
    screenCaptureServer_->liveViewSubText_ = "seed";
    screenCaptureServer_->systemPrivacyProtectionSwitch_.store(true);
    screenCaptureServer_->UpdateLiveViewPrivacy();
    EXPECT_TRUE(screenCaptureServer_->liveViewSubText_.empty());
    EXPECT_EQ(screenCaptureServer_->localLiveViewContent_->GetText(), screenCaptureServer_->liveViewSubText_);
    screenCaptureServer_->localLiveViewContent_->SetText("old");
    screenCaptureServer_->liveViewSubText_ = "seed";
    screenCaptureServer_->systemPrivacyProtectionSwitch_.store(false);
    screenCaptureServer_->appPrivacyProtectionSwitch_.store(true);
    screenCaptureServer_->UpdateLiveViewPrivacy();
    EXPECT_TRUE(screenCaptureServer_->liveViewSubText_.empty());
    EXPECT_EQ(screenCaptureServer_->localLiveViewContent_->GetText(), screenCaptureServer_->liveViewSubText_);
    screenCaptureServer_->localLiveViewContent_->SetText("old");
    screenCaptureServer_->liveViewSubText_ = "seed";
    screenCaptureServer_->appPrivacyProtectionSwitch_.store(false);
    screenCaptureServer_->UpdateLiveViewPrivacy();
    EXPECT_TRUE(screenCaptureServer_->liveViewSubText_.empty());
    EXPECT_EQ(screenCaptureServer_->localLiveViewContent_->GetText(), screenCaptureServer_->liveViewSubText_);
}

} // namespace Media
} // namespace OHOS
