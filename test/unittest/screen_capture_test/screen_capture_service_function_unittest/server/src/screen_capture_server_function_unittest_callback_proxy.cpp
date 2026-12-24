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

#include "screen_capture_callback_proxy.h"
#include "gtest/gtest.h"
#include <gmock/gmock.h>
#include <memory>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Media {

class MockScreenCaptureCallBack : public ScreenCaptureCallBack {
public:
    MOCK_METHOD(void, OnError, (ScreenCaptureErrorType errorType, int32_t errorCode), (override));
    MOCK_METHOD(void, OnAudioBufferAvailable, (bool isReady, AudioCaptureSourceType type), (override));
    MOCK_METHOD(void, OnVideoBufferAvailable, (bool isReady), (override));
    MOCK_METHOD(void, OnStateChange, (AVScreenCaptureStateCode stateCode), (override));
    MOCK_METHOD(void, OnDisplaySelected, (uint64_t displayId), (override));
    MOCK_METHOD(void, OnCaptureContentChanged, (AVScreenCaptureContentChangedEvent event, ScreenCaptureRect *area),
        (override));
    MOCK_METHOD(void, OnUserSelected, (ScreenCaptureUserSelectionInfo selectionInfo), (override));
    MOCK_METHOD(void, OnPrivacyProtect, (AVScreenCapturePrivacyProtect privacyProtect), (override));
};

class ScreenCaptureCallbackProxyTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp(void) override
    {
        proxy_ = std::make_shared<ScreenCaptureCallbackProxy>();
        ASSERT_NE(proxy_, nullptr);
    }
    void TearDown(void) override
    {
        proxy_ = nullptr;
    }

protected:
    std::shared_ptr<ScreenCaptureCallbackProxy> proxy_;
    std::shared_ptr<MockScreenCaptureCallBack> mockCb_ = std::make_shared<MockScreenCaptureCallBack>();
};

/**
 * @tc.name    : OnError_NullCb_001
 * @tc.number  : OnError_NullCb_001
 * @tc.desc    : Test OnError when screenCaptureCb_ is nullptr (null branch), 
 *               then verify args forwarding after SetCallback
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnError_NullCb_001, TestSize.Level1)
{
    EXPECT_CALL(*mockCb_, OnError(_, _)).Times(0);
    proxy_->OnError(ScreenCaptureErrorType::SCREEN_CAPTURE_ERROR_INTERNAL, 100);
    ScreenCaptureErrorType outType = ScreenCaptureErrorType::SCREEN_CAPTURE_ERROR_EXTEND_START;
    int32_t outCode = -1;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnError(_, _)).Times(1).WillOnce(
        DoAll(SaveArg<0>(&outType), SaveArg<1>(&outCode)));
    proxy_->OnError(ScreenCaptureErrorType::SCREEN_CAPTURE_ERROR_INTERNAL, 100);
    EXPECT_EQ(outType, ScreenCaptureErrorType::SCREEN_CAPTURE_ERROR_INTERNAL);
    EXPECT_EQ(outCode, 100);
}

/**
 * @tc.name    : OnAudioBufferAvailable_NullCb_001
 * @tc.number  : OnAudioBufferAvailable_NullCb_001
 * @tc.desc    : Test OnAudioBufferAvailable when screenCaptureCb_ is nullptr (null branch), 
 *               then verify args forwarding
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnAudioBufferAvailable_NullCb_001, TestSize.Level1)
{
    proxy_->SetBufferActive(true);
    EXPECT_CALL(*mockCb_, OnAudioBufferAvailable(_, _)).Times(0);
    proxy_->OnAudioBufferAvailable(true, AudioCaptureSourceType::SOURCE_DEFAULT);
    bool outReady = false;
    AudioCaptureSourceType outType = AudioCaptureSourceType::SOURCE_INVALID;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnAudioBufferAvailable(_, _)).Times(1).WillOnce(
        DoAll(SaveArg<0>(&outReady), SaveArg<1>(&outType)));
    proxy_->OnAudioBufferAvailable(true, AudioCaptureSourceType::SOURCE_DEFAULT);
    EXPECT_EQ(outReady, true);
    EXPECT_EQ(outType, AudioCaptureSourceType::SOURCE_DEFAULT);
}

/**
 * @tc.name    : OnStateChange_NullCb_001
 * @tc.number  : OnStateChange_NullCb_001
 * @tc.desc    : Test OnStateChange when screenCaptureCb_ is nullptr (null branch), 
 *               then verify state forwarding
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnStateChange_NullCb_001, TestSize.Level1)
{
    EXPECT_CALL(*mockCb_, OnStateChange(_)).Times(0);
    proxy_->OnStateChange(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STARTED);
    AVScreenCaptureStateCode outState = AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_INVALID;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnStateChange(_)).Times(1).WillOnce(SaveArg<0>(&outState));
    proxy_->OnStateChange(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STARTED);
    EXPECT_EQ(outState, AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STARTED);
}

/**
 * @tc.name    : OnDisplaySelected_NullCb_001
 * @tc.number  : OnDisplaySelected_NullCb_001
 * @tc.desc    : Test OnDisplaySelected when screenCaptureCb_ is nullptr (null branch), 
 *               then verify displayId forwarding
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnDisplaySelected_NullCb_001, TestSize.Level1)
{
    EXPECT_CALL(*mockCb_, OnDisplaySelected(_)).Times(0);
    proxy_->OnDisplaySelected(1);
    uint64_t outDisplayId = 0;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnDisplaySelected(_)).Times(1).WillOnce(SaveArg<0>(&outDisplayId));
    proxy_->OnDisplaySelected(1);
    EXPECT_EQ(outDisplayId, 1U);
}

/**
 * @tc.name    : OnCaptureContentChanged_NullCb_001
 * @tc.number  : OnCaptureContentChanged_NullCb_001
 * @tc.desc    : Test OnCaptureContentChanged when screenCaptureCb_ is nullptr (null branch), 
 *               then verify event forwarding
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnCaptureContentChanged_NullCb_001, TestSize.Level1)
{
    EXPECT_CALL(*mockCb_, OnCaptureContentChanged(_, _)).Times(0);
    proxy_->OnCaptureContentChanged(AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE, nullptr);
    AVScreenCaptureContentChangedEvent outEvent = AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnCaptureContentChanged(_, _)).Times(1).WillOnce(SaveArg<0>(&outEvent));
    proxy_->OnCaptureContentChanged(AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE, nullptr);
    EXPECT_EQ(outEvent, AVScreenCaptureContentChangedEvent::SCREEN_CAPTURE_CONTENT_VISIBLE);
}

/**
 * @tc.name    : OnUserSelected_NullCb_001
 * @tc.number  : OnUserSelected_NullCb_001
 * @tc.desc    : Test OnUserSelected when screenCaptureCb_ is nullptr (null branch), 
 *               then verify selectionInfo forwarding
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnUserSelected_NullCb_001, TestSize.Level1)
{
    ScreenCaptureUserSelectionInfo info;
    info.selectType = 1;
    EXPECT_CALL(*mockCb_, OnUserSelected(_)).Times(0);
    proxy_->OnUserSelected(info);
    ScreenCaptureUserSelectionInfo outInfo{};
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnUserSelected(_)).Times(1).WillOnce(SaveArg<0>(&outInfo));
    proxy_->OnUserSelected(info);
    EXPECT_EQ(outInfo.selectType, 1);
}

/**
 * @tc.name    : OnPrivacyProtect_NullCb_001
 * @tc.number  : OnPrivacyProtect_NullCb_001
 * @tc.desc    : Test OnPrivacyProtect when screenCaptureCb_ is nullptr (null branch), 
 *               then verify privacyProtect forwarding
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnPrivacyProtect_NullCb_001, TestSize.Level1)
{
    AVScreenCapturePrivacyProtect privacy{};
    privacy.appPrivacyProtection = true;
    privacy.systemPrivacyProtection = false;
    EXPECT_CALL(*mockCb_, OnPrivacyProtect(_)).Times(0);
    proxy_->OnPrivacyProtect(privacy);
    AVScreenCapturePrivacyProtect outPrivacy{};
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnPrivacyProtect(_)).Times(1).WillOnce(SaveArg<0>(&outPrivacy));
    proxy_->OnPrivacyProtect(privacy);
    EXPECT_EQ(outPrivacy.appPrivacyProtection, privacy.appPrivacyProtection);
    EXPECT_EQ(outPrivacy.systemPrivacyProtection, privacy.systemPrivacyProtection);
}

/**
 * @tc.name    : OnAudioBufferAvailable_BufferInactive_001
 * @tc.number  : OnAudioBufferAvailable_BufferInactive_001
 * @tc.desc    : Test OnAudioBufferAvailable when bufferActive_ is false (early return branch), verify no callback fired
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnAudioBufferAvailable_BufferInactive_001, TestSize.Level1)
{
    int32_t callCount = 0;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnAudioBufferAvailable(_, _)).Times(AnyNumber()).WillRepeatedly(
        Invoke([&callCount]() { callCount++; }));
    proxy_->SetBufferActive(false);
    proxy_->OnAudioBufferAvailable(true, AudioCaptureSourceType::SOURCE_DEFAULT);
    EXPECT_EQ(callCount, 0);
    // Contrast: reactivate buffer, callback should be forwarded and counted
    proxy_->SetBufferActive(true);
    proxy_->OnAudioBufferAvailable(true, AudioCaptureSourceType::SOURCE_DEFAULT);
    EXPECT_EQ(callCount, 1);
}

/**
 * @tc.name    : OnStateChange_InvalidState_001
 * @tc.number  : OnStateChange_InvalidState_001
 * @tc.desc    : Test OnStateChange with SCREEN_CAPTURE_STATE_INVALID (early return branch), verify no callback fired
 */
HWTEST_F(ScreenCaptureCallbackProxyTest, OnStateChange_InvalidState_001, TestSize.Level1)
{
    AVScreenCaptureStateCode outState = AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_INVALID;
    proxy_->SetCallback(mockCb_);
    EXPECT_CALL(*mockCb_, OnStateChange(_)).Times(1).WillOnce(SaveArg<0>(&outState));
    proxy_->OnStateChange(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STARTED);
    EXPECT_EQ(outState, AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STARTED);
    EXPECT_CALL(*mockCb_, OnStateChange(_)).Times(0);
    proxy_->OnStateChange(AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_INVALID);
    EXPECT_EQ(outState, AVScreenCaptureStateCode::SCREEN_CAPTURE_STATE_STARTED);
}

} // namespace Media
} // namespace OHOS
