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

#include "screen_cap_buffer_consumer_listener.h"
#include "media_errors.h"
#include "media_log.h"
#include <pthread.h>
#include <sync_fence.h>
#include <utility>

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "ScreenCapBufferConsumerListener"};
constexpr int64_t RELEASE_BUFFER_NO_FENCE = -1;
} // namespace

namespace OHOS::Media {
ScreenCapBufferConsumerListener::ScreenCapBufferConsumerListener(sptr<Surface> consumer,
    const std::shared_ptr<ScreenCaptureCallBack> &screenCaptureCb)
    : consumer_(consumer)
{
    std::lock_guard<std::mutex> lock(ctx_->mtx);
    ctx_->callback = screenCaptureCb;
}

void ScreenCapBufferConsumerListener::OnBufferAvailable()
{
    std::shared_ptr<NotifyContext> ctx = ctx_;
    {
        std::lock_guard<std::mutex> lock(ctx->mtx);
        if (!ctx->IsRunning()) {
            return;
        }
        if (ctx->pendingCount >= MAX_MESSAGE_QUEUE_SIZE) {
            MEDIA_LOGE("notify queue full, skip");
            return;
        }
        ++ctx->pendingCount;
    }
    ctx->cv.notify_one();
}

void ScreenCapBufferConsumerListener::NotifyThreadRun(std::shared_ptr<NotifyContext> ctx)
{
    pthread_setname_np(pthread_self(), "OS_SCBufNotify");
    {
        std::lock_guard<std::mutex> lock(ctx->mtx);
        ctx->notifyThreadId = std::this_thread::get_id();
    }
    while (true) {
        std::shared_ptr<ScreenCaptureCallBack> cb;
        {
            std::unique_lock<std::mutex> lock(ctx->mtx);
            ctx->cv.wait(lock, [&ctx] {
                return ctx->state == NotifyContext::State::EXITING || (ctx->IsRunning() && ctx->pendingCount > 0);
            });
            if (ctx->state == NotifyContext::State::EXITING) {
                break;
            }
            --ctx->pendingCount;
            cb = ctx->callback;
        }
        if (cb != nullptr) {
            cb->OnVideoBufferAvailable(true);
        }
    }
    {
        std::lock_guard<std::mutex> lock(ctx->mtx);
        if (ctx->thread != nullptr && ctx->thread->get_id() == std::this_thread::get_id()) {
            ctx->thread->detach();
            ctx->thread = nullptr;
        }
        ctx->notifyThreadId = std::thread::id();
    }
    MEDIA_LOGD("ScreenCapBufferConsumerListener::NotifyThreadRun End.");
}

int32_t ScreenCapBufferConsumerListener::StartBufferThread()
{
    std::shared_ptr<NotifyContext> ctx = ctx_;
    std::lock_guard<std::mutex> lock(ctx->mtx);
    if (ctx->state == NotifyContext::State::EXITING) {
        return MSERR_INVALID_OPERATION;
    }
    if (ctx->thread != nullptr) {
        return MSERR_OK;
    }
    auto thread = std::make_unique<std::thread>([ctx]() { NotifyThreadRun(ctx); });
    ctx->thread = std::move(thread);
    ctx->state = NotifyContext::State::RUNNING;
    ctx->pendingCount = 0;
    MEDIA_LOGI("StartBufferThread started.");
    return MSERR_OK;
}

void ScreenCapBufferConsumerListener::Stop()
{
    bool fromNotifyThread = false;
    {
        std::lock_guard<std::mutex> lock(ctx_->mtx);
        fromNotifyThread = (ctx_->notifyThreadId == std::this_thread::get_id());
    }

    std::unique_ptr<std::thread> thread;
    {
        std::lock_guard<std::mutex> lock(ctx_->mtx);
        if (ctx_->state == NotifyContext::State::EXITING && (fromNotifyThread || ctx_->thread == nullptr)) {
            return;
        }
        ctx_->callback = nullptr;
        ctx_->state = NotifyContext::State::EXITING;
        ctx_->pendingCount = 0;
        if (!fromNotifyThread) {
            thread = std::move(ctx_->thread);
        }
    }
    ctx_->cv.notify_all();
    if (thread != nullptr && thread->joinable()) {
        thread->join();
    }
    if (consumer_ != nullptr) {
        consumer_->UnregisterConsumerListener();
    }
}

sptr<OHOS::SurfaceBuffer> ScreenCapBufferConsumerListener::TakeCurrentBuffer()
{
    std::lock_guard<std::mutex> lock(ctx_->mtx);
    return std::exchange(ctx_->currentBuffer, nullptr);
}

void ScreenCapBufferConsumerListener::ReleaseBufferQuietly(sptr<OHOS::SurfaceBuffer> buffer)
{
    if (buffer == nullptr || consumer_ == nullptr) {
        return;
    }
    int32_t ret = consumer_->ReleaseBuffer(buffer, RELEASE_BUFFER_NO_FENCE);
    if (ret != GSERROR_OK) {
        MEDIA_LOGW("ReleaseBuffer current buffer failed, ret:%{public}d", ret);
    }
}

void ScreenCapBufferConsumerListener::ReleaseCurrentBufferQuietly()
{
    ReleaseBufferQuietly(TakeCurrentBuffer());
}

void ScreenCapBufferConsumerListener::SetCallback(const std::shared_ptr<ScreenCaptureCallBack> &screenCaptureCb)
{
    std::lock_guard<std::mutex> lock(ctx_->mtx);
    ctx_->callback = screenCaptureCb;
}

ScreenCapBufferConsumerListener::~ScreenCapBufferConsumerListener()
{
    MEDIA_LOGD("Destroy.");
    Stop();
    ReleaseCurrentBufferQuietly();
}

int32_t ScreenCapBufferConsumerListener::AcquireVideoBuffer(sptr<OHOS::SurfaceBuffer> &surfaceBuffer, int32_t &fence,
    int64_t &timestamp, OHOS::Rect &damage)
{
    CHECK_AND_RETURN_RET_LOG(consumer_ != nullptr, MSERR_INVALID_OPERATION, "consumer is nullptr");
    {
        std::lock_guard<std::mutex> lock(ctx_->mtx);
        CHECK_AND_RETURN_RET_LOG(ctx_->IsRunning(), MSERR_INVALID_OPERATION, "buffer notify thread is stopped");
    }
    sptr<SyncFence> acquireFence = SyncFence::INVALID_FENCE;
    int32_t ret = consumer_->AcquireBuffer(surfaceBuffer, acquireFence, timestamp, damage);
    CHECK_AND_RETURN_RET_LOG(ret == GSERROR_OK, MSERR_UNKNOWN, "AcquireBuffer failed, ret:%{public}d", ret);
    CHECK_AND_RETURN_RET_LOG(surfaceBuffer != nullptr, MSERR_UNKNOWN, "AcquireBuffer returns null buffer");

    int32_t flushFence = -1;
    if (acquireFence != nullptr && acquireFence != SyncFence::INVALID_FENCE) {
        acquireFence->Wait(FENCE_WAIT_MS);
        flushFence = acquireFence->Get();
    }
    if ((surfaceBuffer->GetUsage() & BUFFER_USAGE_MEM_MMZ_CACHE) != 0) {
        surfaceBuffer->InvalidateCache();
    }
    fence = flushFence;
    sptr<OHOS::SurfaceBuffer> oldBuffer;
    bool running = false;
    {
        std::lock_guard<std::mutex> lock(ctx_->mtx);
        running = ctx_->IsRunning();
        if (running) {
            oldBuffer = std::exchange(ctx_->currentBuffer, surfaceBuffer);
        }
    }
    if (!running) {
        ReleaseBufferQuietly(surfaceBuffer);
        surfaceBuffer = nullptr;
        fence = -1;
        return MSERR_INVALID_OPERATION;
    }
    ReleaseBufferQuietly(oldBuffer);
    MEDIA_LOGD("AcquireVideoBuffer end, size:%{public}u", surfaceBuffer->GetSize());
    return MSERR_OK;
}

int32_t ScreenCapBufferConsumerListener::ReleaseVideoBuffer()
{
    sptr<OHOS::SurfaceBuffer> buf = TakeCurrentBuffer();
    CHECK_AND_RETURN_RET_LOG(buf != nullptr, MSERR_INVALID_OPERATION, "no video frame to release");
    CHECK_AND_RETURN_RET_LOG(consumer_ != nullptr, MSERR_INVALID_OPERATION, "consumer is nullptr");
    int32_t ret = consumer_->ReleaseBuffer(buf, RELEASE_BUFFER_NO_FENCE);
    CHECK_AND_RETURN_RET_LOG(ret == GSERROR_OK, MSERR_UNKNOWN, "ReleaseBuffer failed, ret:%{public}d", ret);
    return MSERR_OK;
}
} // namespace OHOS::Media
