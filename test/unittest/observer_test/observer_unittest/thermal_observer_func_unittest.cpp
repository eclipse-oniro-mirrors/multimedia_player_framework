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

#include "thermal_observer.h"
#include "mock_thermal_mgr_client.h"
#include <gtest/gtest.h>

using namespace std;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
namespace ThermalObserverFuncUT {

class ThermalObserverTestCallBack : public ThermalObserverCallBack {
public:
    ThermalObserverTestCallBack() {}
    ~ThermalObserverTestCallBack() {}
    void OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel level) override
    {
        lastLevel_ = level;
        callCount_++;
    }
    OHOS::PowerMgr::ThermalLevel lastLevel_ = OHOS::PowerMgr::ThermalLevel::COOL;
    int32_t callCount_ = 0;
};

class ThermalObserverInnerUnitTest : public testing::Test {
public:
    void SetUp() override
    {
        ResetThermalClientMock();
    }
    void TearDown() override
    {
        // Unregister everything so the singleton releases its thermal listener.
        for (auto &cb : registeredCbs_) {
            ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb);
        }
        registeredCbs_.clear();
        ResetThermalClientMock();
    }

    std::shared_ptr<ThermalObserverTestCallBack> RegisterCb()
    {
        auto cb = std::make_shared<ThermalObserverTestCallBack>();
        registeredCbs_.push_back(cb);
        return cb;
    }

private:
    std::vector<std::shared_ptr<ThermalObserverTestCallBack>> registeredCbs_;
};

HWTEST_F(ThermalObserverInnerUnitTest, RegisterThermalObserverCallBack_001, TestSize.Level1)
{
    auto cb = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb));
    // first registration must subscribe the thermal service listener
    ASSERT_EQ(GetThermalSubscribeCount(), 1);
    ASSERT_NE(GetMockThermalListener(), nullptr);
    ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb);
    ASSERT_EQ(GetThermalUnsubscribeCount(), 1);
}

HWTEST_F(ThermalObserverInnerUnitTest, RegisterThermalObserverCallBack_002, TestSize.Level1)
{
    std::weak_ptr<ThermalObserverCallBack> cb;
    ASSERT_FALSE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb));
    ASSERT_EQ(GetThermalSubscribeCount(), 0);
}

HWTEST_F(ThermalObserverInnerUnitTest, RegisterThermalObserverCallBack_SubscribeFail, TestSize.Level1)
{
    g_thermalClientMockFlags.subscribeFail = true;
    auto cb = RegisterCb();
    // callback is still registered even though the service subscribe failed
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb));
    ASSERT_EQ(GetThermalSubscribeCount(), 1);
    ASSERT_EQ(GetMockThermalListener(), nullptr);
    // no listener was kept, so unregister must not call the service
    ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb);
    ASSERT_EQ(GetThermalUnsubscribeCount(), 0);
}

HWTEST_F(ThermalObserverInnerUnitTest, RegisterThermalObserverCallBack_OnlyOnce, TestSize.Level1)
{
    auto cb1 = RegisterCb();
    auto cb2 = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb1));
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb2));
    // the second registration reuses the existing listener
    ASSERT_EQ(GetThermalSubscribeCount(), 1);
    // after all callbacks are gone the listener is released, and the next
    // registration subscribes again
    ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb1);
    ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb2);
    ASSERT_EQ(GetThermalUnsubscribeCount(), 1);
    auto cb3 = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb3));
    ASSERT_EQ(GetThermalSubscribeCount(), 2);
}

HWTEST_F(ThermalObserverInnerUnitTest, OnThermalLevelChanged_001, TestSize.Level1)
{
    auto cb = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb));
    // drive the level change through the real ThermalLevelListener captured
    // by the mocked thermal service client
    auto listener = GetMockThermalListener();
    ASSERT_NE(listener, nullptr);
    ASSERT_TRUE(listener->OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::HOT));
    ASSERT_EQ(cb->callCount_, 1);
    ASSERT_EQ(cb->lastLevel_, OHOS::PowerMgr::ThermalLevel::HOT);
}

HWTEST_F(ThermalObserverInnerUnitTest, OnThermalLevelChanged_002, TestSize.Level1)
{
    auto cb1 = RegisterCb();
    auto cb2 = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb1));
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb2));
    auto listener = GetMockThermalListener();
    ASSERT_NE(listener, nullptr);
    ASSERT_TRUE(listener->OnAsyncThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::WARM));
    ASSERT_EQ(cb1->callCount_, 1);
    ASSERT_EQ(cb2->callCount_, 1);
    ASSERT_EQ(cb1->lastLevel_, OHOS::PowerMgr::ThermalLevel::WARM);
}

HWTEST_F(ThermalObserverInnerUnitTest, OnThermalLevelChanged_NoCallback, TestSize.Level1)
{
    ASSERT_TRUE(ThermalObserver::GetInstance().OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::HOT));
}

HWTEST_F(ThermalObserverInnerUnitTest, UnregisterThermalObserverCallBack_001, TestSize.Level1)
{
    auto cb = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb));
    ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb);
    ASSERT_TRUE(ThermalObserver::GetInstance().OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::HOT));
    ASSERT_EQ(cb->callCount_, 0);
}

HWTEST_F(ThermalObserverInnerUnitTest, UnregisterThermalObserverCallBack_002, TestSize.Level1)
{
    auto cb = RegisterCb();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cb));
    auto cbExpired = std::make_shared<ThermalObserverTestCallBack>();
    ASSERT_TRUE(ThermalObserver::GetInstance().RegisterThermalObserverCallBack(cbExpired));
    cbExpired.reset();
    ThermalObserver::GetInstance().UnregisterThermalObserverCallBack(cb);
    ASSERT_TRUE(ThermalObserver::GetInstance().OnThermalLevelChanged(OHOS::PowerMgr::ThermalLevel::HOT));
    ASSERT_EQ(cb->callCount_, 0);
}
} // namespace ThermalObserverFuncUT
} // namespace Media
} // namespace OHOS
