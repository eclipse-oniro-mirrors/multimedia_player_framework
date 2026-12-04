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

#include "account_observer.h"
#include "account_observer_callback.h"
#include "media_errors.h"
#include "mock/mock_os_account_manager.h"
#include "screen_capture_server_function_unittest.h"
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <memory>

using namespace testing::ext;
using namespace OHOS::Media;
using testing::Return;

namespace OHOS {
namespace Media {

class MockAccountObserverCallBack : public AccountObserverCallBack {
public:
    MOCK_METHOD(bool, OnAccountsSwitch, (), (override));
};

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_RegisterNullCallback_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    std::weak_ptr<AccountObserverCallBack> nullCb;
    EXPECT_FALSE(observer.RegisterAccountObserverCallBack(nullCb));
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_RegisterValidCallback_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_UnregisterNullCallback_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    std::weak_ptr<AccountObserverCallBack> nullCb;
    observer.UnregisterAccountObserverCallBack(nullCb);
    ASSERT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_UnregisterMatchAndExpired_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb1 = std::make_shared<MockAccountObserverCallBack>();
    auto cb2 = std::make_shared<MockAccountObserverCallBack>();
    observer.RegisterAccountObserverCallBack(cb1);
    observer.RegisterAccountObserverCallBack(cb2);
    cb2.reset();
    observer.UnregisterAccountObserverCallBack(cb1);
    // Also unregister expired cb2 -> exercises nullptr erase path again
    std::weak_ptr<AccountObserverCallBack> expiredCb;
    observer.UnregisterAccountObserverCallBack(expiredCb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_OnAccountsSwitch_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_CALL(*cb, OnAccountsSwitch()).WillOnce(Return(true));
    observer.RegisterAccountObserverCallBack(cb);
    std::weak_ptr<AccountObserverCallBack> expired;
    observer.accountObserverCallBacks_.push_back(expired);
    bool ret = observer.OnAccountsSwitch();
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_TRUE(ret);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_OnAccountsSwitch_False_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_CALL(*cb, OnAccountsSwitch()).WillOnce(Return(false));
    observer.RegisterAccountObserverCallBack(cb);
    bool ret = observer.OnAccountsSwitch();
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_FALSE(ret);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_Register_CreateListener_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    observer.accountListener_ = nullptr;
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    bool ret = observer.RegisterAccountObserverCallBack(cb);
    EXPECT_TRUE(ret);
    EXPECT_NE(observer.accountListener_, nullptr);
    observer.UnregisterAccountObserverCallBack(cb);
    observer.accountListener_ = nullptr;
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_Register_ListenerKept_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    AccountSA::OsAccountSubscribeInfo subscribeInfo;
    observer.accountListener_ = std::make_shared<AccountListener>(subscribeInfo);
    auto expectedListener = observer.accountListener_;
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    bool ret = observer.RegisterAccountObserverCallBack(cb);
    EXPECT_TRUE(ret);
    EXPECT_EQ(observer.accountListener_, expectedListener);
    observer.UnregisterAccountObserverCallBack(cb);
    observer.accountListener_ = nullptr;
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_Register_SubscribeFail_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(1));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    observer.accountListener_ = nullptr;
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    bool ret = observer.RegisterAccountObserverCallBack(cb);
    EXPECT_TRUE(ret);
    EXPECT_EQ(observer.accountListener_, nullptr);
    observer.UnregisterAccountObserverCallBack(cb);
}

HWTEST_F(ScreenCaptureServerFunctionTest, AccountObserver_UnregisterObserver_UnsubscribeCalled_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    AccountSA::OsAccountSubscribeInfo subscribeInfo;
    observer.accountListener_ = std::make_shared<AccountListener>(subscribeInfo);
    observer.UnregisterObserver();
    EXPECT_EQ(observer.accountListener_, nullptr);
}

} // namespace Media
} // namespace OHOS
