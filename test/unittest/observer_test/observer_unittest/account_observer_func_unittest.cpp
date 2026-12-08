/*
 * Copyright (C) 2024 Huawei Device Co., Ltd.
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
#include "mock_os_account_manager.h"
#include <cstdlib>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <memory>
#include <string>

using namespace std;
using namespace testing;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
namespace AccountObserverFuncUT {

class AccountObserverInnerUnitTest : public testing::Test {
public:
    static void SetUpTestCase(void);

    static void TearDownTestCase(void);

    void SetUp(void);

    void TearDown(void);
};

void AccountObserverInnerUnitTest::SetUpTestCase(void) {}

void AccountObserverInnerUnitTest::TearDownTestCase(void) {}

void AccountObserverInnerUnitTest::SetUp(void)
{
    std::cout << "[SetUp]: SetUp!!!, test: " << std::endl;
}

void AccountObserverInnerUnitTest::TearDown(void)
{
    std::cout << "[TearDown]: over!!!" << std::endl;
}

class MockAccountObserverCallBack : public AccountObserverCallBack {
public:
    MOCK_METHOD(bool, OnAccountsSwitch, (), (override));
};

class MockAccountListener : public AccountSA::OsAccountSubscriber {
public:
    MOCK_METHOD(void, OnAccountsChanged, (const int &id), (override));
    MOCK_METHOD(void, OnAccountsSwitch, (const int &newId, const int &oldId), (override));
};

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_RegisterNullCallback_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    std::weak_ptr<AccountObserverCallBack> nullCb;
    EXPECT_FALSE(observer.RegisterAccountObserverCallBack(nullCb));
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_RegisterValidCallback_001, TestSize.Level2)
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

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_UnregisterNullCallback_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    std::weak_ptr<AccountObserverCallBack> nullCb;
    observer.UnregisterAccountObserverCallBack(nullCb);
    ASSERT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_UnregisterMatchAndExpired_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb1 = std::make_shared<MockAccountObserverCallBack>();
    auto cb2 = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb1));
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb2));
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 2u);
    cb2.reset();
    observer.UnregisterAccountObserverCallBack(cb1);
    std::weak_ptr<AccountObserverCallBack> expiredCb;
    observer.UnregisterAccountObserverCallBack(expiredCb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_OnAccountsSwitch_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_CALL(*cb, OnAccountsSwitch()).WillOnce(Return(true));
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    std::weak_ptr<AccountObserverCallBack> expired;
    observer.accountObserverCallBacks_.push_back(expired);
    bool ret = observer.OnAccountsSwitch();
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_TRUE(ret);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_OnAccountsSwitch_False_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).WillRepeatedly(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_CALL(*cb, OnAccountsSwitch()).WillOnce(Return(false));
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 1u);
    EXPECT_FALSE(observer.OnAccountsSwitch());
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_Register_CreateListener_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).Times(1).WillOnce(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    observer.accountListener_ = nullptr;
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    EXPECT_NE(observer.accountListener_, nullptr);
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_Register_ListenerKept_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).Times(1).WillOnce(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    observer.accountListener_ = nullptr;
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    observer.accountListener_ = std::make_shared<MockAccountListener>();
    auto expectedListener = observer.accountListener_;
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 2u);
    EXPECT_EQ(observer.accountListener_, expectedListener);
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_Register_SubscribeFail_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, SubscribeOsAccount(testing::_)).Times(1).WillOnce(Return(1));
    auto &observer = AccountObserver::GetInstance();
    observer.accountListener_ = nullptr;
    auto cb = std::make_shared<MockAccountObserverCallBack>();
    EXPECT_TRUE(observer.RegisterAccountObserverCallBack(cb));
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 1u);
    EXPECT_EQ(observer.accountListener_, nullptr);
    observer.UnregisterAccountObserverCallBack(cb);
    EXPECT_EQ(observer.accountObserverCallBacks_.size(), 0u);
    EXPECT_EQ(observer.accountListener_, nullptr);
}

HWTEST_F(AccountObserverInnerUnitTest, AccountObserver_UnregisterObserver_UnsubscribeCalled_001, TestSize.Level2)
{
    AccountSA::MockOsAccountManagerActions mockActions;
    EXPECT_CALL(mockActions, UnsubscribeOsAccount(testing::_)).Times(1).WillOnce(Return(ERR_OK));
    auto &observer = AccountObserver::GetInstance();
    observer.accountListener_ = std::make_shared<MockAccountListener>();
    observer.UnregisterObserver();
    EXPECT_EQ(observer.accountListener_, nullptr);
}
} // namespace AccountObserverFuncUT
} // namespace Media
} // namespace OHOS
