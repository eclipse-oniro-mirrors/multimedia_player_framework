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

#ifndef SA_MEDIA_IPC_UNIT_TEST_H
#define SA_MEDIA_IPC_UNIT_TEST_H

#include "gtest/gtest.h"
#include "gmock/gmock.h"
#include "i_standard_media_reply.h"
#include "i_standard_media_listener.h"
#include "i_standard_media_service.h"
#include "media_reply_proxy.h"
#include "media_reply_stub.h"
#include "media_listener_proxy.h"
#include "media_listener_stub.h"
#include "media_service_proxy.h"
#include "media_errors.h"

namespace OHOS {
namespace Media {
class MockReplyRemoteObject : public IRemoteStub<IStandardMediaReply> {
public:
    MockReplyRemoteObject() = default;
    ~MockReplyRemoteObject() override = default;
    MOCK_METHOD(int, SendRequest, (uint32_t code, MessageParcel &data,
        MessageParcel &reply, MessageOption &option), (override));
    MOCK_METHOD(int32_t, SendSubSystemAbilityAync, (sptr<IRemoteObject> &subSystemAbility), (override));
};

class MockListenerRemoteObject : public IRemoteStub<IStandardMediaListener> {
public:
    MockListenerRemoteObject() = default;
    ~MockListenerRemoteObject() override = default;
    MOCK_METHOD(int, SendRequest, (uint32_t code, MessageParcel &data,
        MessageParcel &reply, MessageOption &option), (override));
};

class MockServiceRemoteObject : public IRemoteStub<IStandardMediaService> {
public:
    MockServiceRemoteObject() = default;
    ~MockServiceRemoteObject() override = default;
    MOCK_METHOD(int, SendRequest, (uint32_t code, MessageParcel &data,
        MessageParcel &reply, MessageOption &option), (override));
    MOCK_METHOD(sptr<IRemoteObject>, GetSubSystemAbility,
        (IStandardMediaService::MediaSystemAbility subSystemId, const sptr<IRemoteObject> &listener), (override));
    MOCK_METHOD(sptr<IRemoteObject>, GetSubSystemAbilityWithTimeOut,
        (IStandardMediaService::MediaSystemAbility subSystemId, const sptr<IRemoteObject> &listener,
         uint32_t timeoutMs), (override));
    MOCK_METHOD(void, ReleaseClientListener, (), (override));
    MOCK_METHOD(bool, CanKillMediaService, (), (override));
    MOCK_METHOD(std::vector<pid_t>, GetPlayerPids, (), (override));
    MOCK_METHOD(int32_t, FreezeStubForPids, (const std::set<int32_t> &pidList, bool isProxy), (override));
    MOCK_METHOD(int32_t, ResetAllProxy, (), (override));
    MOCK_METHOD(int32_t, GetLppCapacity, (LppAvCapabilityInfo &lppAvCapability), (override));
};

class SaMediaIpcUnitTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp(void) override
    {
        replyRemote_ = new MockReplyRemoteObject();
        replyProxy_ = new MediaReplyProxy(replyRemote_);
        listenerRemote_ = new MockListenerRemoteObject();
        listenerProxy_ = new MediaListenerProxy(listenerRemote_);
        serviceRemote_ = new MockServiceRemoteObject();
        serviceProxy_ = new MediaServiceProxy(serviceRemote_);
    }
    void TearDown(void) override
    {
        delete replyProxy_;
        replyProxy_ = nullptr;
        delete listenerProxy_;
        listenerProxy_ = nullptr;
        delete serviceProxy_;
        serviceProxy_ = nullptr;
        replyRemote_ = nullptr;
        listenerRemote_ = nullptr;
        serviceRemote_ = nullptr;
    }

protected:
    sptr<MockReplyRemoteObject> replyRemote_ = nullptr;
    MediaReplyProxy *replyProxy_ = nullptr;
    sptr<MockListenerRemoteObject> listenerRemote_ = nullptr;
    MediaListenerProxy *listenerProxy_ = nullptr;
    sptr<MockServiceRemoteObject> serviceRemote_ = nullptr;
    MediaServiceProxy *serviceProxy_ = nullptr;
};
} // namespace Media
} // namespace OHOS

#endif // SA_MEDIA_IPC_UNIT_TEST_H
