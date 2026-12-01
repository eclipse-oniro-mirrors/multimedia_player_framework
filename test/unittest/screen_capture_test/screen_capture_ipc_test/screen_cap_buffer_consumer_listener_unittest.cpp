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

#include "screen_cap_buffer_consumer_listener.h"
#include "screen_capture.h"
#include "gtest/gtest.h"
#include <atomic>
#include <future>
#include <gmock/gmock.h>
#include <memory>
#include <surface.h>
#include <surface_type.h>
#include <thread>

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Media {

namespace {
constexpr int32_t TEST_BUFFER_WIDTH = 64;
constexpr int32_t TEST_BUFFER_HEIGHT = 64;
constexpr int32_t TEST_BUFFER_STRIDE = 4;
} // namespace

class MockScreenCaptureCallBack : public ScreenCaptureCallBack {
public:
    MOCK_METHOD(void, OnError, (ScreenCaptureErrorType errorType, int32_t errorCode), (override));
    MOCK_METHOD(void, OnAudioBufferAvailable, (bool isReady, AudioCaptureSourceType type), (override));
    MOCK_METHOD(void, OnVideoBufferAvailable, (bool isReady), (override));
};

class ScreenCapBufferConsumerListenerTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp(void) override
    {
        mockCb_ = std::make_shared<NiceMock<MockScreenCaptureCallBack>>();
        listener_ = new ScreenCapBufferConsumerListener(nullptr, mockCb_);
        ASSERT_NE(listener_, nullptr);
    }
    void TearDown(void) override
    {
        listener_ = nullptr;
        mockCb_ = nullptr;
    }

protected:
    struct RealSurfaceEnv {
        sptr<Surface> consumer;
        sptr<Surface> producerSurface;
        sptr<ScreenCapBufferConsumerListener> listener;
    };
    RealSurfaceEnv CreateRealSurfaceEnv()
    {
        RealSurfaceEnv env;
        env.consumer = Surface::CreateSurfaceAsConsumer();
        if (env.consumer == nullptr) {
            return env;
        }
        env.consumer->SetDefaultUsage(BUFFER_USAGE_CPU_READ | BUFFER_USAGE_MEM_MMZ_CACHE);
        env.consumer->SetDefaultWidthAndHeight(TEST_BUFFER_WIDTH, TEST_BUFFER_HEIGHT);
        env.listener = new ScreenCapBufferConsumerListener(env.consumer, mockCb_);
        if (env.listener == nullptr) {
            return env;
        }
        sptr<IBufferConsumerListener> ibl = env.listener;
        env.consumer->RegisterConsumerListener(ibl);
        env.listener->StartBufferThread();
        auto producer = env.consumer->GetProducer();
        env.producerSurface = Surface::CreateSurfaceAsProducer(producer);
        return env;
    }
    void FlushOneBuffer(const sptr<Surface> &producer)
    {
        if (producer == nullptr) {
            return;
        }
        BufferRequestConfig config;
        config.width = TEST_BUFFER_WIDTH;
        config.height = TEST_BUFFER_HEIGHT;
        config.strideAlignment = TEST_BUFFER_STRIDE;
        config.format = GRAPHIC_PIXEL_FMT_RGBA_8888;
        config.usage = BUFFER_USAGE_CPU_READ | BUFFER_USAGE_CPU_WRITE | BUFFER_USAGE_MEM_MMZ_CACHE;
        config.timeout = 0;
        sptr<SurfaceBuffer> buf;
        int32_t fence = -1;
        GSError err = producer->RequestBuffer(buf, fence, config);
        if (err != GSERROR_OK) {
            return;
        }
        BufferFlushConfig flushConfig;
        flushConfig.damage = {0, 0, 64, 64};
        producer->FlushBuffer(buf, fence, flushConfig);
    }
    std::shared_ptr<MockScreenCaptureCallBack> mockCb_;
    sptr<ScreenCapBufferConsumerListener> listener_;
};

/**
 * @tc.name    : AcquireVideoBuffer_NullConsumer_001
 * @tc.desc    : AcquireVideoBuffer with null consumer returns MSERR_INVALID_OPERATION
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, AcquireVideoBuffer_NullConsumer_001, TestSize.Level2)
{
    sptr<SurfaceBuffer> buf;
    int32_t fence = 0;
    int64_t timestamp = 0;
    OHOS::Rect damage;
    int32_t ret = listener_->AcquireVideoBuffer(buf, fence, timestamp, damage);
    ASSERT_EQ(ret, MSERR_INVALID_OPERATION);
}

/**
 * @tc.name    : OnBufferAvailable_TriggersNotify_001
 * @tc.desc    : OnBufferAvailable triggers notify thread to call OnVideoBufferAvailable on callback
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, OnBufferAvailable_TriggersNotify_001, TestSize.Level2)
{
    ASSERT_EQ(listener_->StartBufferThread(), MSERR_OK);
    std::promise<void> promise;
    auto future = promise.get_future();
    EXPECT_CALL(*mockCb_, OnVideoBufferAvailable(true)).WillOnce(::testing::InvokeWithoutArgs([&promise]() {
        promise.set_value();
    }));
    listener_->OnBufferAvailable();
    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_TRUE(Mock::VerifyAndClearExpectations(mockCb_.get()));
    listener_->Stop();
    EXPECT_FALSE(listener_->ctx_->IsRunning());
}

/**
 * @tc.name    : SetCallback_SwitchCallback_001
 * @tc.desc    : SetCallback switches callback; new callback receives OnVideoBufferAvailable
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, SetCallback_SwitchCallback_001, TestSize.Level2)
{
    listener_->StartBufferThread();
    auto newCb = std::make_shared<NiceMock<MockScreenCaptureCallBack>>();
    listener_->SetCallback(newCb);
    ASSERT_EQ(listener_->ctx_->callback.get(), newCb.get());
    std::promise<void> promise;
    auto future = promise.get_future();
    EXPECT_CALL(*newCb, OnVideoBufferAvailable(true)).WillOnce(::testing::InvokeWithoutArgs([&promise]() {
        promise.set_value();
    }));
    listener_->OnBufferAvailable();
    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_TRUE(Mock::VerifyAndClearExpectations(newCb.get()));
}

/**
 * @tc.name    : Stop_001
 * @tc.desc    : After Stop, OnBufferAvailable does not invoke callback
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, Stop_001, TestSize.Level2)
{
    listener_->StartBufferThread();
    std::promise<void> promise;
    auto future = promise.get_future();
    EXPECT_CALL(*mockCb_, OnVideoBufferAvailable(_))
        .Times(AtMost(1))
        .WillOnce(::testing::InvokeWithoutArgs([&promise]() { promise.set_value(); }));
    listener_->Stop();
    listener_->OnBufferAvailable();
    ASSERT_EQ(future.wait_for(std::chrono::milliseconds(500)), std::future_status::timeout);
    ASSERT_TRUE(Mock::VerifyAndClearExpectations(mockCb_.get()));
}

/**
 * @tc.name    : Stop_ThenStartRejected_001
 * @tc.desc    : Stop is terminal; StartBufferThread after Stop returns invalid
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, Stop_ThenStartRejected_001, TestSize.Level2)
{
    ASSERT_EQ(listener_->StartBufferThread(), MSERR_OK);
    EXPECT_NE(listener_->ctx_->thread, nullptr);
    ASSERT_EQ(listener_->StartBufferThread(), MSERR_OK);
    listener_->Stop();
    ASSERT_FALSE(listener_->ctx_->IsRunning());
    ASSERT_EQ(listener_->StartBufferThread(), MSERR_INVALID_OPERATION);
}

/**
 * @tc.name    : StopFromNotifyThread_001
 * @tc.desc    : Stop called from the notify callback returns without freezing and stops further callbacks
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, StopFromNotifyThread_001, TestSize.Level2)
{
    auto env = CreateRealSurfaceEnv();
    ASSERT_NE(env.listener, nullptr);
    ASSERT_NE(env.producerSurface, nullptr);

    std::promise<void> callbackDone;
    auto future = callbackDone.get_future();
    std::atomic<int32_t> callCount{0};
    std::atomic<bool> stopReturned{false};
    EXPECT_CALL(*mockCb_, OnVideoBufferAvailable(true)).Times(1).WillOnce(::testing::InvokeWithoutArgs([&]() {
        ++callCount;
        env.listener->Stop();
        stopReturned.store(true);
        callbackDone.set_value();
    }));

    FlushOneBuffer(env.producerSurface);
    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);
    ASSERT_TRUE(stopReturned.load());
    env.listener->Stop();
    ASSERT_EQ(callCount.load(), 1);
}

/**
 * @tc.name    : AcquireVideoBuffer_AfterStop_001
 * @tc.desc    : AcquireVideoBuffer returns MSERR_INVALID_OPERATION after Stop even with queued buffer
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, AcquireVideoBuffer_AfterStop_001, TestSize.Level2)
{
    auto env = CreateRealSurfaceEnv();
    ASSERT_NE(env.listener, nullptr);
    ASSERT_NE(env.producerSurface, nullptr);
    FlushOneBuffer(env.producerSurface);
    env.listener->Stop();
    sptr<SurfaceBuffer> buf;
    int32_t fence = 0;
    int64_t timestamp = 0;
    OHOS::Rect damage;
    EXPECT_EQ(env.listener->AcquireVideoBuffer(buf, fence, timestamp, damage), MSERR_INVALID_OPERATION);
    EXPECT_EQ(buf, nullptr);
    EXPECT_EQ(fence, 0);
}

/**
 * @tc.name    : OnBufferAvailable_QueueFull_001
 * @tc.desc    : OnBufferAvailable drops notification when pending count reaches the queue cap
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, OnBufferAvailable_QueueFull_001, TestSize.Level2)
{
    listener_->SetCallback(nullptr);
    ASSERT_EQ(listener_->StartBufferThread(), MSERR_OK);
    for (int i = 0; i < 20; i++) {
        listener_->OnBufferAvailable();
    }
    EXPECT_LE(listener_->ctx_->pendingCount, static_cast<uint64_t>(5));
    listener_->Stop();
    EXPECT_EQ(listener_->ctx_->pendingCount, 0);
}

/**
 * @tc.name    : ConcurrentStop_001
 * @tc.desc    : Two threads calling Stop concurrently neither hang nor double join/detach
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, ConcurrentStop_001, TestSize.Level2)
{
    auto env = CreateRealSurfaceEnv();
    ASSERT_NE(env.listener, nullptr);
    ASSERT_NE(env.producerSurface, nullptr);

    std::promise<void> callbackDone;
    auto future = callbackDone.get_future();
    EXPECT_CALL(*mockCb_, OnVideoBufferAvailable(true))
        .WillOnce(::testing::InvokeWithoutArgs([&callbackDone]() { callbackDone.set_value(); }))
        .RetiresOnSaturation();
    FlushOneBuffer(env.producerSurface);
    ASSERT_EQ(future.wait_for(std::chrono::seconds(2)), std::future_status::ready);

    auto stopFn = [&env]() { env.listener->Stop(); };
    std::thread first(stopFn);
    std::thread second(stopFn);
    first.join();
    second.join();
    EXPECT_FALSE(env.listener->ctx_->IsRunning());
}

/**
 * @tc.name    : AcquireVideoBuffer_SuccessPath_001
 * @tc.desc    : AcquireVideoBuffer succeeds with real consumer and producer buffer
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, AcquireVideoBuffer_SuccessPath_001, TestSize.Level2)
{
    auto env = CreateRealSurfaceEnv();
    ASSERT_NE(env.listener, nullptr);
    ASSERT_NE(env.producerSurface, nullptr);
    FlushOneBuffer(env.producerSurface);
    sptr<SurfaceBuffer> buf;
    int32_t fence = 0;
    int64_t timestamp = 0;
    OHOS::Rect damage;
    int32_t ret = env.listener->AcquireVideoBuffer(buf, fence, timestamp, damage);
    ASSERT_EQ(ret, MSERR_OK);
    ASSERT_NE(buf, nullptr);
    ret = env.listener->ReleaseVideoBuffer();
    ASSERT_EQ(ret, MSERR_OK);
    EXPECT_EQ(env.listener->ctx_->currentBuffer, nullptr);
}

/**
 * @tc.name    : AcquireVideoBuffer_AutoReleaseOld_001
 * @tc.desc    : AcquireVideoBuffer auto-releases previous currentBuffer_ before acquiring new
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, AcquireVideoBuffer_AutoReleaseOld_001, TestSize.Level2)
{
    auto env = CreateRealSurfaceEnv();
    ASSERT_NE(env.listener, nullptr);
    ASSERT_NE(env.producerSurface, nullptr);
    FlushOneBuffer(env.producerSurface);
    sptr<SurfaceBuffer> buf1;
    int32_t fence1 = 0;
    int64_t ts1 = 0;
    OHOS::Rect damage1;
    int32_t ret = env.listener->AcquireVideoBuffer(buf1, fence1, ts1, damage1);
    ASSERT_EQ(ret, MSERR_OK);
    ASSERT_NE(buf1, nullptr);
    FlushOneBuffer(env.producerSurface);
    sptr<SurfaceBuffer> buf2;
    int32_t fence2 = 0;
    int64_t ts2 = 0;
    OHOS::Rect damage2;
    ret = env.listener->AcquireVideoBuffer(buf2, fence2, ts2, damage2);
    ASSERT_EQ(ret, MSERR_OK);
    ASSERT_NE(buf2, nullptr);
    ASSERT_EQ(env.listener->ctx_->currentBuffer, buf2);
    EXPECT_NE(buf1, buf2);
    EXPECT_EQ(fence2, -1);
}

/**
 * @tc.name    : AcquireVideoBuffer_NoBuffer_001
 * @tc.desc    : AcquireVideoBuffer returns MSERR_UNKNOWN when consumer has no buffer to acquire
 */
HWTEST_F(ScreenCapBufferConsumerListenerTest, AcquireVideoBuffer_NoBuffer_001, TestSize.Level2)
{
    auto env = CreateRealSurfaceEnv();
    ASSERT_NE(env.listener, nullptr);
    sptr<SurfaceBuffer> buf;
    int32_t fence = 0;
    int64_t timestamp = 0;
    OHOS::Rect damage;
    int32_t ret = env.listener->AcquireVideoBuffer(buf, fence, timestamp, damage);
    ASSERT_EQ(ret, MSERR_UNKNOWN);
}

} // namespace Media
} // namespace OHOS
