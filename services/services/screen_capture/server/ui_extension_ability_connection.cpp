/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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
#include "ui_extension_ability_connection.h"
#include "ability_connect_callback_interface.h"
#include "ability_manager_client.h"
#include "media_log.h"
#include "media_utils.h"

constexpr int32_t SIGNAL_NUM = 3;
constexpr int32_t CLOSE_CONNECTION = 3;

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "UIExtensionAbilityConnection"};
}

namespace OHOS {
namespace Media {

void UIExtensionAbilityConnection::OnAbilityConnectDone(const AppExecFwk::ElementName &element,
    const sptr<IRemoteObject> &remoteObject, int32_t resultCode)
{
    CHECK_AND_RETURN_LOG(remoteObject != nullptr, "remoteObject is nullptr");
    ConnectStatus expected = ConnectStatus::UNKNOWN;
    CHECK_AND_RETURN_LOG(status_.compare_exchange_strong(expected, ConnectStatus::STARTING), "status is not UNKNOWN");
    remoteObject_ = remoteObject;
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInt32(SIGNAL_NUM);
    data.WriteString16(u"bundleName");
    data.WriteString16(
        Str8ToStr16(GetScreenCaptureSystemParam()["const.multimedia.screencapture.screenrecorderbundlename"]));
    data.WriteString16(u"abilityName");
    data.WriteString16(
        Str8ToStr16(GetScreenCaptureSystemParam()["const.multimedia.screencapture.screenrecorderabilityname"]));
    data.WriteString16(u"parameters");
    data.WriteString16(Str8ToStr16(commandStr_));
    MEDIA_LOGI("OnAbilityConnectDone start");
    auto ret = remoteObject->SendRequest(IAbilityConnection::ON_ABILITY_CONNECT_DONE, data, reply, option);
    CHECK_AND_RETURN_LOG(ret == MSERR_OK, "on ability connect done failed, error: %{public}d", ret);
    expected = ConnectStatus::STARTING;
    if (status_.compare_exchange_strong(expected, ConnectStatus::STARTED)) {
        MEDIA_LOGI("OnAbilityConnectDone end");
        return;
    }
    expected = ConnectStatus::CLOSING;
    if (status_.compare_exchange_strong(expected, ConnectStatus::STARTED)) {
        CloseDialog();
    }
    MEDIA_LOGI("OnAbilityConnectDone end");
}

void UIExtensionAbilityConnection::OnAbilityDisconnectDone(const AppExecFwk::ElementName &element, int32_t resultCode)
{
    MEDIA_LOGI("OnAbilityDisconnectDone start");
}

bool UIExtensionAbilityConnection::CloseDialog()
{
    ConnectStatus expected = ConnectStatus::STARTED;
    if (!status_.compare_exchange_strong(expected, ConnectStatus::CLOSING) &&
        (expected == ConnectStatus::UNKNOWN || expected == ConnectStatus::STARTING)) {
        status_.compare_exchange_strong(expected, ConnectStatus::CLOSING);
    }
    if (expected != ConnectStatus::STARTED) {
        MEDIA_LOGI("CloseDialog status is not STARTED");
        return true;
    }
    if (remoteObject_ == nullptr) {
        return true;
    }
    MEDIA_LOGI("CloseDialog send close request.");
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    int32_t ret = remoteObject_->SendRequest(CLOSE_CONNECTION, data, reply, option);
    status_.store(ConnectStatus::CLOSED);
    CHECK_AND_RETURN_RET_LOG(ret == MSERR_OK, false, "CloseDialog SendRequest failed.");
    return reply.ReadInt32() == 0;
}
} // namespace Media
} // namespace OHOS
