/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#ifndef PLAYER_LISTENER_TEST_H
#define PLAYER_LISTENER_TEST_H

#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include <string>
#include <memory>
#include <vector>
#include "i_standard_player_listener.h"
#include "iremote_object.h"
#include "player_listener_stub.h"
#include "player_listener_proxy.h"

namespace OHOS {
namespace Media {

class MockListenerRemoteObject : public PlayerListenerStub {
public:
    MOCK_METHOD(int, SendRequest, (uint32_t code, MessageParcel &data,
        MessageParcel &reply, MessageOption &option), (override));
};

class PlayerListenerTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp(void) override
    {
        mockRemote_ = new MockListenerRemoteObject();
        proxy_ = new PlayerListenerProxy(mockRemote_);
    }
    void TearDown(void) override
    {
        delete proxy_;
        proxy_ = nullptr;
        mockRemote_ = nullptr;
    }

protected:
    sptr<MockListenerRemoteObject> mockRemote_;
    PlayerListenerProxy *proxy_ = nullptr;
};

} // namespace Media
} // namespace OHOS

#endif // PLAYER_LISTENER_TEST_H
