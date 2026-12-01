/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "i_standard_screen_capture_service.h"
#include "screen_capture_client.h"
#include "screen_capture_listener_stub.h"
#include <gtest/gtest.h>
#include <set>

using namespace std;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
namespace ScreenCaptureIpcUT {

namespace {
constexpr int32_t TEST_CANVAS_WIDTH = 720;
constexpr int32_t TEST_CANVAS_HEIGHT = 1280;
constexpr int32_t TEST_WATERMARK_COUNT = 77;
constexpr int32_t TEST_OUTPUT_FD = 1;
constexpr int32_t TEST_AREA_SIZE = 100;
constexpr ScreenCaptureErrorType TEST_UNKNOWN_ERROR_TYPE = static_cast<ScreenCaptureErrorType>(999);

enum ConfigMethod {
    CFG_CAPTURE_MODE,
    CFG_DATA_TYPE,
    CFG_RECORDER_INFO,
    CFG_OUTPUT_FILE,
    CFG_CHECK_LIMIT,
    CFG_AUDIO_ENC,
    CFG_AUDIO_CAP,
    CFG_VIDEO_ENC,
    CFG_VIDEO_CAP,
    CFG_CHECK_SA_LIMIT,
};
enum SettingsMethod {
    SET_MIC,
    SET_CANVAS_ROTATION,
    SET_CONTENT_ROTATION,
    SET_SHOW_CURSOR,
    SET_RESIZE_CANVAS,
    SET_SKIP_PRIVACY,
    SET_MAX_FRAME_RATE,
    SET_EXCLUDE_CONTENT,
    SET_ADD_WHITELIST,
    SET_REMOVE_WHITELIST,
    SET_AREA_HIGHLIGHT,
    SET_EXCLUDE_PICKER,
    SET_PICKER_MODE,
    SET_STRATEGY,
    SET_CAPTURE_AREA,
    SET_MULTI_DISPLAY,
    SET_PAUSE,
    SET_RESUME,
};

class TestScreenCaptureService : public IStandardScreenCaptureService {
public:
    sptr<IRemoteObject> AsObject() override
    {
        return nullptr;
    }
    void Release() override
    {
        released_ = true;
    }
    int32_t DestroyStub() override
    {
        return MSERR_OK;
    }
    int32_t SetCaptureMode(CaptureMode captureMode) override
    {
        configCalls_.insert(CFG_CAPTURE_MODE);
        lastMode_ = captureMode;
        return MSERR_OK;
    }
    int32_t SetDataType(DataType dataType) override
    {
        configCalls_.insert(CFG_DATA_TYPE);
        lastDataType_ = dataType;
        return MSERR_OK;
    }
    int32_t SetRecorderInfo(RecorderInfo recorderInfo) override
    {
        configCalls_.insert(CFG_RECORDER_INFO);
        return MSERR_OK;
    }
    int32_t SetOutputFile(int32_t fd) override
    {
        configCalls_.insert(CFG_OUTPUT_FILE);
        lastFd_ = fd;
        return MSERR_OK;
    }
    int32_t SetAndCheckLimit() override
    {
        configCalls_.insert(CFG_CHECK_LIMIT);
        return MSERR_OK;
    }
    int32_t SetAndCheckSaLimit(OHOS::AudioStandard::AppInfo &appInfo) override
    {
        configCalls_.insert(CFG_CHECK_SA_LIMIT);
        return MSERR_OK;
    }
    int32_t InitAudioEncInfo(AudioEncInfo audioEncInfo) override
    {
        configCalls_.insert(CFG_AUDIO_ENC);
        return MSERR_OK;
    }
    int32_t InitAudioCap(AudioCaptureInfo audioInfo) override
    {
        configCalls_.insert(CFG_AUDIO_CAP);
        return MSERR_OK;
    }
    int32_t InitVideoEncInfo(VideoEncInfo videoEncInfo) override
    {
        configCalls_.insert(CFG_VIDEO_ENC);
        return MSERR_OK;
    }
    int32_t InitVideoCap(VideoCaptureInfo videoInfo) override
    {
        configCalls_.insert(CFG_VIDEO_CAP);
        return MSERR_OK;
    }
    int32_t StartScreenRecording(bool isPrivacyAuthorityEnabled = false) override
    {
        lastPrivacy_ = isPrivacyAuthorityEnabled;
        if (started_) {
            return MSERR_INVALID_OPERATION;
        }
        started_ = true;
        return MSERR_OK;
    }
    int32_t StartScreenCaptureWithSurface(sptr<Surface> surface, bool isPrivacyAuthorityEnabled = false) override
    {
        ++startCalls_;
        lastSurface_ = surface;
        if (failStart_) {
            return MSERR_INVALID_VAL;
        }
        if (started_) {
            return MSERR_INVALID_OPERATION;
        }
        started_ = true;
        return MSERR_OK;
    }
    int32_t StopScreenCapture() override
    {
        ++stopCalls_;
        started_ = false;
        return MSERR_OK;
    }
    int32_t PresentPicker() override
    {
        ++presentCalls_;
        return MSERR_OK;
    }
    int32_t SetMicrophoneEnabled(bool isMicrophone) override
    {
        settingsCalls_.insert(SET_MIC);
        return MSERR_OK;
    }
    int32_t SetCanvasRotation(bool canvasRotation) override
    {
        settingsCalls_.insert(SET_CANVAS_ROTATION);
        return MSERR_OK;
    }
    int32_t SetContentAutoRotation(bool contentAutoRotation) override
    {
        settingsCalls_.insert(SET_CONTENT_ROTATION);
        return MSERR_OK;
    }
    int32_t ShowCursor(bool showCursor) override
    {
        settingsCalls_.insert(SET_SHOW_CURSOR);
        return MSERR_OK;
    }
    int32_t ResizeCanvas(int32_t width, int32_t height) override
    {
        settingsCalls_.insert(SET_RESIZE_CANVAS);
        lastWidth_ = width;
        lastHeight_ = height;
        return MSERR_OK;
    }
    int32_t SkipPrivacyMode(const std::vector<uint64_t> &windowIDsVec) override
    {
        settingsCalls_.insert(SET_SKIP_PRIVACY);
        return MSERR_OK;
    }
    int32_t SetMaxVideoFrameRate(int32_t frameRate) override
    {
        settingsCalls_.insert(SET_MAX_FRAME_RATE);
        return MSERR_OK;
    }
    int32_t SetListenerObject(const sptr<IRemoteObject> &object) override
    {
        ++setListenerCalls_;
        lastListenerObject_ = object;
        return MSERR_OK;
    }
    int32_t AcquireAudioBuffer(std::shared_ptr<AudioBuffer> &audioBuffer, AudioCaptureSourceType type) override
    {
        ++acquireAudioCalls_;
        return MSERR_OK;
    }
    int32_t ReleaseAudioBuffer(AudioCaptureSourceType type) override
    {
        ++releaseAudioCalls_;
        return MSERR_OK;
    }
    int32_t ExcludeContent(ScreenCaptureContentFilter &contentFilter) override
    {
        settingsCalls_.insert(SET_EXCLUDE_CONTENT);
        return MSERR_OK;
    }
    int32_t AddWhiteListWindows(const std::vector<uint64_t> &windowIDsVec) override
    {
        settingsCalls_.insert(SET_ADD_WHITELIST);
        return MSERR_OK;
    }
    int32_t RemoveWhiteListWindows(const std::vector<uint64_t> &windowIDsVec) override
    {
        settingsCalls_.insert(SET_REMOVE_WHITELIST);
        return MSERR_OK;
    }
    int32_t SetCaptureAreaHighlight(AVScreenCaptureHighlightConfig config) override
    {
        settingsCalls_.insert(SET_AREA_HIGHLIGHT);
        return MSERR_OK;
    }
    int32_t ExcludePickerWindows(const std::vector<int32_t> &windowIDsVec) override
    {
        settingsCalls_.insert(SET_EXCLUDE_PICKER);
        return MSERR_OK;
    }
    int32_t SetPickerMode(PickerMode pickerMode) override
    {
        settingsCalls_.insert(SET_PICKER_MODE);
        return MSERR_OK;
    }
    int32_t SetScreenCaptureStrategy(const ScreenCaptureStrategy &strategy) override
    {
        settingsCalls_.insert(SET_STRATEGY);
        return MSERR_OK;
    }
    int32_t UpdateSurface(sptr<Surface> surface) override
    {
        return MSERR_OK;
    }
    int32_t SetCaptureArea(uint64_t displayId, OHOS::Rect area) override
    {
        settingsCalls_.insert(SET_CAPTURE_AREA);
        return MSERR_OK;
    }
    int32_t GetMultiDisplayCaptureCapability(const std::vector<uint64_t> &displayIds,
        MultiDisplayCapability &capability) override
    {
        settingsCalls_.insert(SET_MULTI_DISPLAY);
        return MSERR_OK;
    }
    int32_t PauseScreenCapture() override
    {
        settingsCalls_.insert(SET_PAUSE);
        return MSERR_OK;
    }
    int32_t ResumeScreenCapture() override
    {
        settingsCalls_.insert(SET_RESUME);
        return MSERR_OK;
    }
    int32_t AddWatermark(std::shared_ptr<AVBuffer> &watermarkBuffer, int32_t width, int32_t height,
        int32_t &watermarkCount) override
    {
        watermarkCount = TEST_WATERMARK_COUNT;
        return MSERR_OK;
    }

public:
    bool started_ = false;
    bool failStart_ = false;
    std::set<int> configCalls_;
    std::set<int> settingsCalls_;
    CaptureMode lastMode_ = CAPTURE_INVAILD;
    DataType lastDataType_ = ORIGINAL_STREAM;
    int32_t lastFd_ = -1;
    int32_t lastWidth_ = 0;
    int32_t lastHeight_ = 0;
    bool lastPrivacy_ = false;
    bool released_ = false;
    sptr<Surface> lastSurface_;
    int32_t startCalls_ = 0;
    int32_t stopCalls_ = 0;
    int32_t presentCalls_ = 0;
    int32_t acquireAudioCalls_ = 0;
    int32_t releaseAudioCalls_ = 0;
    int32_t setListenerCalls_ = 0;
    sptr<IRemoteObject> lastListenerObject_;
};
} // namespace

class TestScreenCaptureCallBack : public ScreenCaptureCallBack {
public:
    ScreenCaptureErrorType lastErrorType_ = TEST_UNKNOWN_ERROR_TYPE;
    int32_t lastErrorCode_ = 0;
    void OnError(ScreenCaptureErrorType errorType, int32_t errorCode) override
    {
        lastErrorType_ = errorType;
        lastErrorCode_ = errorCode;
    }
    void OnAudioBufferAvailable(bool isReady, AudioCaptureSourceType type) override {}
    void OnVideoBufferAvailable(bool isReady) override {}
    void OnStateChange(AVScreenCaptureStateCode stateCode) override {}
    void OnCaptureContentChanged(AVScreenCaptureContentChangedEvent event, ScreenCaptureRect *area) override {}
    void OnDisplaySelected(uint64_t displayId) override {}
    void OnUserSelected(ScreenCaptureUserSelectionInfo selectionInfo) override {}
    void OnPrivacyProtect(AVScreenCapturePrivacyProtect privacyProtect) override {}
};

class ScreenCaptureClientUnitTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp(void) {}
    void TearDown(void) {}
};

/* ==================== Success path tests with mock proxy ==================== */

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_ConfigMethods_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    ASSERT_NE(svc, nullptr);
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->SetCaptureMode(CaptureMode::CAPTURE_HOME_SCREEN));
    EXPECT_EQ(MSERR_OK, client->SetDataType(DataType::ENCODED_STREAM));
    RecorderInfo ri;
    EXPECT_EQ(MSERR_OK, client->SetRecorderInfo(ri));
    OHOS::AudioStandard::AppInfo appInfo;
    EXPECT_EQ(MSERR_OK, client->SetAndCheckSaLimit(appInfo));
    EXPECT_EQ(MSERR_OK, client->SetOutputFile(TEST_OUTPUT_FD));
    EXPECT_EQ(MSERR_OK, client->SetAndCheckLimit());
    AudioEncInfo aei;
    EXPECT_EQ(MSERR_OK, client->InitAudioEncInfo(aei));
    AudioCaptureInfo aci;
    EXPECT_EQ(MSERR_OK, client->InitAudioCap(aci));
    VideoEncInfo vei;
    EXPECT_EQ(MSERR_OK, client->InitVideoEncInfo(vei));
    VideoCaptureInfo vci;
    EXPECT_EQ(MSERR_OK, client->InitVideoCap(vci));
    EXPECT_EQ(static_cast<size_t>(CFG_CHECK_SA_LIMIT + 1), svc->configCalls_.size());
    EXPECT_EQ(1, svc->setListenerCalls_);
    EXPECT_NE(svc->lastListenerObject_, nullptr);
    EXPECT_EQ(CaptureMode::CAPTURE_HOME_SCREEN, svc->lastMode_);
    EXPECT_EQ(DataType::ENCODED_STREAM, svc->lastDataType_);
    EXPECT_EQ(TEST_OUTPUT_FD, svc->lastFd_);
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_CaptureMethods_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    EXPECT_EQ(MSERR_OK, client->StopScreenCapture());
    EXPECT_EQ(MSERR_OK, client->PresentPicker());
    std::shared_ptr<AudioBuffer> ab;
    EXPECT_EQ(MSERR_OK, client->AcquireAudioBuffer(ab, AudioCaptureSourceType::MIC));
    EXPECT_EQ(MSERR_OK, client->ReleaseAudioBuffer(AudioCaptureSourceType::MIC));
    EXPECT_EQ(1, svc->startCalls_);
    EXPECT_EQ(1, svc->stopCalls_);
    EXPECT_EQ(1, svc->presentCalls_);
    EXPECT_EQ(1, svc->acquireAudioCalls_);
    EXPECT_EQ(1, svc->releaseAudioCalls_);
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StartCaptureBusy_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    client->starting_.store(true);
    EXPECT_EQ(MSERR_INVALID_OPERATION, client->StartScreenCapture(false));
    EXPECT_EQ(0, svc->startCalls_);
    client->starting_.store(false);
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StartCaptureProxyFail_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    svc->failStart_ = true;
    EXPECT_EQ(MSERR_INVALID_VAL, client->StartScreenCapture(false));
    svc->failStart_ = false;
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StartRecording_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenRecording(true));
    EXPECT_TRUE(svc->lastPrivacy_);
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StopStartReuse_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    auto cb = std::make_shared<TestScreenCaptureCallBack>();
    EXPECT_EQ(MSERR_OK, client->SetScreenCaptureCallback(cb));
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    auto localSurface = client->localSurface_;
    ASSERT_NE(localSurface, nullptr);
    auto newCb = std::make_shared<TestScreenCaptureCallBack>();
    EXPECT_EQ(MSERR_OK, client->SetScreenCaptureCallback(newCb));
    EXPECT_EQ(newCb, localSurface->surfaceCb_->ctx_->callback);
    EXPECT_EQ(MSERR_OK, client->StopScreenCapture());
    EXPECT_EQ(nullptr, localSurface->GetProducerSurface());
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    ASSERT_NE(localSurface->GetProducerSurface(), nullptr);
    EXPECT_EQ(localSurface->GetProducerSurface(), svc->lastSurface_);
    EXPECT_EQ(MSERR_OK, client->StopScreenCapture());
    EXPECT_EQ(nullptr, localSurface->GetProducerSurface());
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_SettingsMethods_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->SetMicrophoneEnabled(true));
    EXPECT_EQ(MSERR_OK, client->SetCanvasRotation(true));
    EXPECT_EQ(MSERR_OK, client->ShowCursor(true));
    EXPECT_EQ(MSERR_OK, client->ResizeCanvas(TEST_CANVAS_WIDTH, TEST_CANVAS_HEIGHT));
    EXPECT_EQ(MSERR_OK, client->SkipPrivacyMode({1, 2, 3}));
    EXPECT_EQ(MSERR_OK, client->SetMaxVideoFrameRate(30));
    ScreenCaptureContentFilter filter;
    EXPECT_EQ(MSERR_OK, client->ExcludeContent(filter));
    EXPECT_EQ(MSERR_OK, client->AddWhiteListWindows({1, 2, 3}));
    EXPECT_EQ(MSERR_OK, client->RemoveWhiteListWindows({1, 2, 3}));
    EXPECT_EQ(MSERR_OK, client->ExcludePickerWindows({1, 2, 3}));
    EXPECT_EQ(MSERR_OK, client->SetPickerMode(PickerMode::MIN_VAL));
    ScreenCaptureStrategy strategy;
    EXPECT_EQ(MSERR_OK, client->SetScreenCaptureStrategy(strategy));
    AVScreenCaptureHighlightConfig hlc;
    EXPECT_EQ(MSERR_OK, client->SetCaptureAreaHighlight(hlc));
    OHOS::Rect area = {0, 0, TEST_AREA_SIZE, TEST_AREA_SIZE};
    EXPECT_EQ(MSERR_OK, client->SetCaptureArea(0, area));
    MultiDisplayCapability cap;
    EXPECT_EQ(MSERR_OK, client->GetMultiDisplayCaptureCapability({0, 1}, cap));
    EXPECT_EQ(MSERR_OK, client->PauseScreenCapture());
    EXPECT_EQ(MSERR_OK, client->ResumeScreenCapture());
    EXPECT_EQ(MSERR_OK, client->SetContentAutoRotation(true));
    EXPECT_EQ(static_cast<size_t>(SET_RESUME + 1), svc->settingsCalls_.size());
    EXPECT_EQ(TEST_CANVAS_WIDTH, svc->lastWidth_);
    EXPECT_EQ(TEST_CANVAS_HEIGHT, svc->lastHeight_);
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_AcquireAfterStop_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    EXPECT_EQ(MSERR_OK, client->StopScreenCapture());
    sptr<OHOS::SurfaceBuffer> sb;
    int32_t fence = 0;
    int64_t ts = 0;
    OHOS::Rect damage;
    EXPECT_EQ(MSERR_INVALID_OPERATION, client->AcquireVideoBuffer(sb, fence, ts, damage));
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StopScreenCapture_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    EXPECT_EQ(MSERR_OK, client->StopScreenCapture());
    EXPECT_EQ(1, svc->stopCalls_);
    EXPECT_EQ(nullptr, client->localSurface_->GetProducerSurface());
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_AudioBuffers_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    std::shared_ptr<AudioBuffer> ab;
    EXPECT_EQ(MSERR_OK, client->AcquireAudioBuffer(ab, AudioCaptureSourceType::MIC));
    EXPECT_EQ(MSERR_OK, client->ReleaseAudioBuffer(AudioCaptureSourceType::MIC));
    EXPECT_EQ(1, svc->acquireAudioCalls_);
    EXPECT_EQ(1, svc->releaseAudioCalls_);
    EXPECT_EQ(MSERR_OK, client->PresentPicker());
    EXPECT_EQ(1, svc->presentCalls_);
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StartedVideoBuffer_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    sptr<OHOS::SurfaceBuffer> sb;
    int32_t fence = 0;
    int64_t ts = 0;
    OHOS::Rect damage;
    EXPECT_EQ(MSERR_UNKNOWN, client->AcquireVideoBuffer(sb, fence, ts, damage));
    EXPECT_EQ(MSERR_INVALID_OPERATION, client->ReleaseVideoBuffer());
    auto localSurface = client->localSurface_;
    EXPECT_EQ(MSERR_OK, client->StopScreenCapture());
    EXPECT_EQ(nullptr, localSurface->GetProducerSurface());
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_StartWithSurface_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    sptr<Surface> surface = Surface::CreateSurfaceAsConsumer();
    ASSERT_NE(surface, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenCaptureWithSurface(surface, false));
    EXPECT_EQ(surface, svc->lastSurface_);
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_Release_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    auto localSurface = client->localSurface_;
    ASSERT_NE(localSurface, nullptr);
    client->Release();
    EXPECT_TRUE(svc->released_);
    EXPECT_EQ(nullptr, client->localSurface_);
    EXPECT_EQ(nullptr, localSurface->GetProducerSurface());
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_SetCallback_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    EXPECT_EQ(MSERR_NO_MEMORY, client->SetScreenCaptureCallback(nullptr));
    auto cb = std::make_shared<TestScreenCaptureCallBack>();
    EXPECT_EQ(MSERR_OK, client->SetScreenCaptureCallback(cb));
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_MediaServerDied_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    auto cb = std::make_shared<TestScreenCaptureCallBack>();
    EXPECT_EQ(MSERR_OK, client->SetScreenCaptureCallback(cb));
    EXPECT_EQ(MSERR_OK, client->StartScreenCapture(false));
    client->MediaServerDied();
    EXPECT_EQ(SCREEN_CAPTURE_ERROR_INTERNAL, cb->lastErrorType_);
    EXPECT_EQ(MSERR_SERVICE_DIED, cb->lastErrorCode_);
    EXPECT_EQ(nullptr, client->listenerStub_);
    EXPECT_EQ(nullptr, client->localSurface_);
    EXPECT_EQ(MSERR_NO_MEMORY, client->SetScreenCaptureCallback(cb));
}

HWTEST_F(ScreenCaptureClientUnitTest, MockProxy_AddWatermark_001, TestSize.Level2)
{
    auto svc = sptr<TestScreenCaptureService>::MakeSptr();
    auto client = ScreenCaptureClient::Create(svc);
    ASSERT_NE(client, nullptr);
    std::shared_ptr<AVBuffer> buffer;
    int32_t count = 0;
    EXPECT_EQ(MSERR_OK, client->AddWatermark(buffer, 100, 100, count));
    EXPECT_EQ(TEST_WATERMARK_COUNT, count);
}

} // namespace ScreenCaptureIpcUT
} // namespace Media
} // namespace OHOS
