/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024-2024. All rights reserved.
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

#include "incall_observer.h"

#include "call_manager_client.h"
#include "hisysevent.h"
#include "media_errors.h"
#include "media_log.h"
#include "media_telephony_listener.h"
#include "telephony_errors.h"
#include "telephony_observer_client.h"
#include "telephony_types.h"
#include <functional>
#include <unistd.h>

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "InCallObserver"};
}

using namespace OHOS;
using namespace OHOS::Telephony;
namespace OHOS {
namespace Media {

InCallObserver &InCallObserver::GetInstance()
{
    static InCallObserver instance;
    return instance;
}

InCallObserver::InCallObserver()
{
    Init();
    MEDIA_LOGI("%{public}" PRIu64 " Instances create", uniqueId_);
}

InCallObserver::~InCallObserver()
{
    UnRegisterObserver();
    MEDIA_LOGI("%{public}" PRIu64 " Instances destroy", uniqueId_);
}

bool InCallObserver::IsInCall(bool refreshState)
{
    if (refreshState) {
        UnRegisterObserver();
        RegisterObserver();
    }
    MEDIA_LOGI("InCallObserver is inCall: %{public}d", inCall_.load());
    return inCall_.load();
}

bool InCallObserver::RegisterInCallObserverCallBack(std::weak_ptr<InCallObserverCallBack> callback)
{
    MEDIA_LOGI("InCallObserver::RegisterInCallObserverCallBack START.");
    std::unique_lock<std::mutex> lock(mutex_);
    auto callbackPtr = callback.lock();
    if (callbackPtr) {
        inCallObserverCallBacks_.push_back(callback);
        MEDIA_LOGI("InCallObserver::RegisterInCallObserverCallBack vecSize: %{public}d",
            static_cast<int32_t>(inCallObserverCallBacks_.size()));
        return true;
    }
    MEDIA_LOGI("%{public}" PRIu64 "InCallObserver CallBack is null", uniqueId_);
    return false;
}

void InCallObserver::UnregisterInCallObserverCallBack(std::weak_ptr<InCallObserverCallBack> callback)
{
    MEDIA_LOGI("InCallObserver::UnregisterInCallObserverCallBack START.");
    std::unique_lock<std::mutex> lock(mutex_);
    auto unregisterCallBack = callback.lock();
    CHECK_AND_RETURN(unregisterCallBack != nullptr);
    for (auto iter = inCallObserverCallBacks_.begin(); iter != inCallObserverCallBacks_.end();) {
        auto iterCallback = iter->lock();
        if (iterCallback == unregisterCallBack || iterCallback == nullptr) {
            uint64_t callbackId = (iterCallback != nullptr) ? iterCallback->uniqueId() : 0;
            MEDIA_LOGD("%{public}" PRIu64 "UnregisterAccountObserverCallBack", callbackId);
            iter = inCallObserverCallBacks_.erase(iter);
        } else {
            iter++;
        }
    }
    MEDIA_LOGI("UnregisterInCallObserverCallBack END. inCallObserverCallBacks_.size(): %{public}d",
        static_cast<int32_t>(inCallObserverCallBacks_.size()));
}

bool InCallObserver::OnCallStateUpdated(bool inCall)
{
    MEDIA_LOGD("InCallObserver::OnCallStateUpdated START.");
    std::unique_lock<std::mutex> lock(mutex_);
    if (inCall_.load() == inCall) {
        return true;
    }
    MEDIA_LOGI("Update InCall Status %{public}d", static_cast<int32_t>(inCall));
    inCall_.store(inCall);
    bool ret = true;
    for (auto iter = inCallObserverCallBacks_.begin(); iter != inCallObserverCallBacks_.end(); iter++) {
        auto callbackPtr = iter->lock();
        if (callbackPtr) {
            MEDIA_LOGD("%{public}" PRIu64 "OnCallStateUpdated", callbackPtr->uniqueId_);
            ret &= callbackPtr->OnTelCallStateUpdated(inCall);
            MEDIA_LOGD("OnCallStateUpdated OnTelCallStateUpdated ret: %{public}d.", ret);
        }
    }
    return ret;
}

bool InCallObserver::Init()
{
    MEDIA_LOGI("%{public}" PRIu64 " InCallObserver Init, Register Observer", uniqueId_);
    UnRegisterObserver();
    RegisterObserver();
    return true;
}

bool InCallObserver::RegisterObserver()
{
    MEDIA_LOGI("InCallObserver Register InCall Listener");
    std::unique_lock<std::mutex> lock(mutex_);
    auto telephonyObserver = sptr<MediaTelephonyListener>::MakeSptr();
    auto ret = TelephonyObserverClient::GetInstance().AddStateObserver(telephonyObserver, -1,
        TelephonyObserverBroker::OBSERVER_MASK_CALL_STATE, true);
    CHECK_AND_RETURN_RET_LOG(ret == OHOS::Telephony::TELEPHONY_SUCCESS, false,
        "InCallObserver Register Listener observer ret:%{public}d", ret);
    return true;
}

void InCallObserver::UnRegisterObserver()
{
    MEDIA_LOGI("UnRegister InCall Listener");
    std::unique_lock<std::mutex> lock(mutex_);
    TelephonyObserverClient::GetInstance().RemoveStateObserver(-1, TelephonyObserverBroker::OBSERVER_MASK_CALL_STATE);
}
} // namespace Media
} // namespace OHOS
