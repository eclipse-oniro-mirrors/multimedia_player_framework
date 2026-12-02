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

#ifndef MOCK_OS_ACCOUNT_MANAGER_H
#define MOCK_OS_ACCOUNT_MANAGER_H

#include "os_account_manager.h"
#include "os_account_subscriber.h"
#include <gmock/gmock.h>
#include <memory>

namespace OHOS {
namespace AccountSA {

class MockOsAccountManagerActions {
public:
    inline static MockOsAccountManagerActions *current = nullptr;

    MockOsAccountManagerActions()
    {
        current = this;
    }
    ~MockOsAccountManagerActions()
    {
        current = nullptr;
    }

    MOCK_METHOD(ErrCode, SubscribeOsAccount, (const std::shared_ptr<OsAccountSubscriber> &subscriber));
    MOCK_METHOD(ErrCode, UnsubscribeOsAccount, (const std::shared_ptr<OsAccountSubscriber> &subscriber));
};

} // namespace AccountSA
} // namespace OHOS

#endif // MOCK_OS_ACCOUNT_MANAGER_H
