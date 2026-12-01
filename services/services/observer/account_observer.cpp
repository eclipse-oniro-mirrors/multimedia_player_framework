/*
 * Copyright (c) Huawei Technologies Co., Ltd. 2024. All rights reserved.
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

#include "account_observer.h"
#include "media_errors.h"
#include "media_log.h"
#include "os_account_manager.h"

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "AccountObserver"};
}
using namespace OHOS;
namespace OHOS {
namespace Media {

AccountObserver &AccountObserver::GetInstance()
{
    static AccountObserver instance;
    instance.Init();
    return instance;
}

AccountObserver::AccountObserver()
{
    MEDIA_LOGI("%{public}" PRIu64 " Instances create", uniqueId_);
}

AccountObserver::~AccountObserver()
{
    UnregisterObserver();
    MEDIA_LOGI("%{public}" PRIu64 " Instances destroy", uniqueId_);
}

bool AccountObserver::RegisterAccountObserverCallBack(std::weak_ptr<AccountObserverCallBack> callback)
{
    MEDIA_LOGI("AccountObserver::RegisterAccountObserverCallBack START.");
    std::unique_lock<std::mutex> lock(mutex_);
    auto callbackPtr = callback.lock();
    if (callbackPtr) {
        accountObserverCallBacks_.push_back(callback);
        MEDIA_LOGI("AccountObserver::RegisterAccountObserverCallBack vecSize: %{public}d",
            static_cast<int32_t>(accountObserverCallBacks_.size()));
        return true;
    }
    MEDIA_LOGI("%{public}" PRIu64 "AccountObserver CallBack is null", uniqueId_);
    return false;
}

void AccountObserver::UnregisterAccountObserverCallBack(std::weak_ptr<AccountObserverCallBack> callback)
{
    MEDIA_LOGI("AccountObserver::UnregisterAccountObserverCallBack START.");
    std::unique_lock<std::mutex> lock(mutex_);
    auto unregisterCallBack = callback.lock();
    CHECK_AND_RETURN(unregisterCallBack != nullptr);
    for (auto iter = accountObserverCallBacks_.begin(); iter != accountObserverCallBacks_.end();) {
        auto iterCallback = iter->lock();
        if (iterCallback == unregisterCallBack || iterCallback == nullptr) {
            uint64_t callbackId = (iterCallback != nullptr) ? iterCallback->uniqueId() : 0;
            MEDIA_LOGD("%{public}" PRIu64 "UnregisterAccountObserverCallBack", callbackId);
            iter = accountObserverCallBacks_.erase(iter);
        } else {
            iter++;
        }
    }
    MEDIA_LOGD("UnregisterAccountObserverCallBack END. accountObserverCallBacks_.size(): %{public}d",
        static_cast<int32_t>(accountObserverCallBacks_.size()));
}

bool AccountObserver::OnAccountsSwitch()
{
    MEDIA_LOGI("OnAccountsSwitch START.");
    std::unique_lock<std::mutex> lock(mutex_);
    bool ret = true;
    for (auto iter = accountObserverCallBacks_.begin(); iter != accountObserverCallBacks_.end(); iter++) {
        auto callbackPtr = iter->lock();
        if (callbackPtr) {
            MEDIA_LOGD("%{public}" PRIu64 "OnAccountsSwitch", callbackPtr->uniqueId_);
            ret &= callbackPtr->OnAccountsSwitch();
            MEDIA_LOGD("OnAccountsSwitch ret: %{public}d", ret);
        }
    }
    return ret;
}

bool AccountObserver::Init()
{
    if (isAccountListenerDied_.load()) {
        MEDIA_LOGI("%{public}" PRIu64 " AccountObserver Init, Register Observer", uniqueId_);
        UnregisterObserver();
        if (RegisterObserver()) {
            isAccountListenerDied_.store(false);
        }
    } else {
        MEDIA_LOGI("AccountObserver exist : %{public}d", isAccountListenerDied_.load());
    }
    return true;
}

bool AccountObserver::RegisterObserver()
{
    MEDIA_LOGI("AccountObserver Register");
    std::unique_lock<std::mutex> lock(mutex_);
    AccountSA::OsAccountSubscribeInfo osAccountSubscribeInfo;
    osAccountSubscribeInfo.SetOsAccountSubscribeType(AccountSA::OS_ACCOUNT_SUBSCRIBE_TYPE::SWITCHED);
    osAccountSubscribeInfo.SetName("ScreenCaptureAccountSubscriber");
    accountListener_ = std::make_shared<AccountListener>(osAccountSubscribeInfo);
    ErrCode errCode = AccountSA::OsAccountManager::SubscribeOsAccount(accountListener_);
    CHECK_AND_RETURN_RET_LOG(errCode == ERR_OK, false, "subscribe failed, error code: %{public}d", errCode);

    return true;
}

void AccountObserver::UnregisterObserver()
{
    MEDIA_LOGI("AccountObserver Unregister");
    std::unique_lock<std::mutex> lock(mutex_);
    if (accountListener_) {
        AccountSA::OsAccountManager::UnsubscribeOsAccount(accountListener_);
    }
    isAccountListenerDied_.store(true);
}
} // namespace Media
} // namespace OHOS
