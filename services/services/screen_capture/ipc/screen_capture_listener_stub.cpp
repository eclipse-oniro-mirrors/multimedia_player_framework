/*
 * Copyright (C) 2023 Huawei Device Co., Ltd.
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

#include "screen_capture_listener_stub.h"
#include "media_log.h"
#include "media_errors.h"

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "ScreenCaptureListenerStub"};
}

namespace OHOS {
namespace Media {
ScreenCaptureListenerStub::ScreenCaptureListenerStub()
{
    MEDIA_LOGD("%{public}" PRIu64 " Instances create", uniqueId_);
}

ScreenCaptureListenerStub::~ScreenCaptureListenerStub()
{
    MEDIA_LOGD("%{public}" PRIu64 " Instances destroy", uniqueId_);
}

int32_t ScreenCaptureListenerStub::OnCaptureContentChangedStub(MessageParcel &data, MessageParcel &reply)
{
    (void) reply;
    AVScreenCaptureContentChangedEvent event =
        static_cast<AVScreenCaptureContentChangedEvent>(data.ReadInt32());
    bool isAreaExist = data.ReadBool();
    if (isAreaExist) {
        ScreenCaptureRect area = { 0, 0, 0, 0 };
        MEDIA_LOGD("ScreenCaptureListenerStub::OnCaptureContentChangedStub area exist");
        area.x = data.ReadInt32();
        area.y = data.ReadInt32();
        area.width = data.ReadInt32();
        area.height = data.ReadInt32();
        OnCaptureContentChanged(event, &area);
    } else {
        MEDIA_LOGD("ScreenCaptureListenerStub::OnCaptureContentChangedStub area not exist");
        OnCaptureContentChanged(event, nullptr);
    }
    return MSERR_OK;
}

int32_t ScreenCaptureListenerStub::OnUserSelectedStub(MessageParcel &data, MessageParcel &reply)
{
    (void) reply;
    MEDIA_LOGI("ScreenCaptureListenerStub::OnUserSelectedStub start");
    ScreenCaptureUserSelectionInfo selectionInfo;
    CHECK_AND_RETURN_RET_LOG(data.ReadInt32(selectionInfo.selectType) &&
        data.ReadUInt64Vector(&selectionInfo.displayIds), MSERR_UNKNOWN, "Failed to read selectionInfo");
    CHECK_AND_RETURN_RET_LOG(selectionInfo.selectType >= 0, MSERR_INVALID_VAL,
        "OnUserSelected selectType invalid");
    OnUserSelected(selectionInfo);
    return MSERR_OK;
}

int32_t ScreenCaptureListenerStub::OnPrivacyProtectStub(MessageParcel &data, MessageParcel &reply)
{
    (void) reply;
    MEDIA_LOGI("ScreenCaptureListenerStub::OnPrivacyProtectStub start");
    AVScreenCapturePrivacyProtect privacyProtect;
    CHECK_AND_RETURN_RET_LOG(data.ReadBool(privacyProtect.appPrivacyProtection) &&
        data.ReadBool(privacyProtect.systemPrivacyProtection), MSERR_UNKNOWN, "Failed to read privacyProtect");
    OnPrivacyProtect(privacyProtect);
    return MSERR_OK;
}

int ScreenCaptureListenerStub::OnRemoteRequest(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    MEDIA_LOGD("%{public}" PRIu64 " Instances OnRemoteRequest code:%{public}u", uniqueId_, code);
    auto remoteDescriptor = data.ReadInterfaceToken();
    if (ScreenCaptureListenerStub::GetDescriptor() != remoteDescriptor) {
        MEDIA_LOGE("Invalid descriptor");
        return MSERR_INVALID_OPERATION;
    }
    switch (code) {
        case ScreenCaptureListenerMsg::ON_ERROR: {
            int errorType = data.ReadInt32();
            int errorCode = data.ReadInt32();
            OnError(static_cast<ScreenCaptureErrorType>(errorType), errorCode);
            return MSERR_OK;
        }
        case ScreenCaptureListenerMsg::ON_AUDIO_AVAILABLE: {
            bool isReady = data.ReadBool();
            int32_t typeValue = data.ReadInt32();
            CHECK_AND_RETURN_RET_LOG(typeValue >= static_cast<int32_t>(AudioCaptureSourceType::SOURCE_INVALID) &&
                typeValue <= static_cast<int32_t>(AudioCaptureSourceType::APP_PLAYBACK),
                MSERR_INVALID_VAL, "OnAudioBufferAvailable type invalid");
            AudioCaptureSourceType type = static_cast<AudioCaptureSourceType>(typeValue);
            OnAudioBufferAvailable(isReady, type);
            return MSERR_OK;
        }
        case ScreenCaptureListenerMsg::ON_STAGE_CHANGE: {
            AVScreenCaptureStateCode stateCode = static_cast<AVScreenCaptureStateCode>(data.ReadInt32());
            OnStateChange(stateCode);
            return MSERR_OK;
        }
        case ScreenCaptureListenerMsg::ON_DISPLAY_SELECTED: {
            uint64_t displayId = data.ReadUint64();
            OnDisplaySelected(displayId);
            return MSERR_OK;
        }
        default: {
            return OnRemoteRequestInner(code, data, reply, option);
        }
    }
}

int ScreenCaptureListenerStub::OnRemoteRequestInner(uint32_t code, MessageParcel &data, MessageParcel &reply,
    MessageOption &option)
{
    switch (code) {
        case ScreenCaptureListenerMsg::ON_CONTENT_CHANGED: {
            MEDIA_LOGD("ScreenCaptureListenerMsg::ON_CONTENT_CHANGED");
            return OnCaptureContentChangedStub(data, reply);
        }
        case ScreenCaptureListenerMsg::ON_USER_SELECTED: {
            return OnUserSelectedStub(data, reply);
        }
        case ScreenCaptureListenerMsg::ON_PRIVACY_PROTECT: {
            return OnPrivacyProtectStub(data, reply);
        }
        default: {
            MEDIA_LOGE("default case, need check ScreenCaptureListenerStub");
            return IPCObjectStub::OnRemoteRequest(code, data, reply, option);
        }
    }
}

void ScreenCaptureListenerStub::OnError(ScreenCaptureErrorType errorType, int32_t errorCode)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnError(errorType, errorCode);
    }
}

void ScreenCaptureListenerStub::SetScreenCaptureCallback(const std::shared_ptr<ScreenCaptureCallBack> &callback)
{
    std::lock_guard<std::mutex> lock(mutex_);
    callback_ = callback;
}

void ScreenCaptureListenerStub::OnAudioBufferAvailable(bool isReady, AudioCaptureSourceType type)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnAudioBufferAvailable(isReady, type);
    }
}

void ScreenCaptureListenerStub::OnStateChange(AVScreenCaptureStateCode stateCode)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnStateChange(stateCode);
    }
}

void ScreenCaptureListenerStub::OnDisplaySelected(uint64_t displayId)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnDisplaySelected(displayId);
    }
}

void ScreenCaptureListenerStub::OnCaptureContentChanged(AVScreenCaptureContentChangedEvent event,
    ScreenCaptureRect* area)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnCaptureContentChanged(event, area);
    }
}

void ScreenCaptureListenerStub::OnUserSelected(ScreenCaptureUserSelectionInfo selectionInfo)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnUserSelected(selectionInfo);
    }
}

void ScreenCaptureListenerStub::OnPrivacyProtect(AVScreenCapturePrivacyProtect privacyProtect)
{
    std::shared_ptr<ScreenCaptureCallBack> cb;
    {
        std::lock_guard<std::mutex> lock(mutex_);
        cb = callback_;
    }
    if (cb != nullptr) {
        cb->OnPrivacyProtect(privacyProtect);
    }
}
} // namespace Media
} // namespace OHOS
