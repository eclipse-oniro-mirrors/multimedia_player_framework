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

#include "sa_media_ipc_unit_test.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Media {

/**
 * @tc.name: SendSubSystemAbilityAync_001
 * @tc.number: SaMediaIpc_SendSubSystemAbilityAync_001
 * @tc.desc: Test SendSubSystemAbilityAync success path
 */
HWTEST_F(SaMediaIpcUnitTest, SendSubSystemAbilityAync_001, TestSize.Level0)
{
    sptr<IRemoteObject> subAbility = new MockReplyRemoteObject();
    ASSERT_NE(subAbility, nullptr);
    EXPECT_CALL(*replyRemote_, SendRequest(IStandardMediaReply::ON_SEND_SUB_SYSTEM_ABILITY_ASYNC, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto token = data.ReadInterfaceToken();
            EXPECT_EQ(token, MediaReplyProxy::GetDescriptor());
            auto obj = data.ReadRemoteObject();
            EXPECT_NE(obj, nullptr);
            return MSERR_OK;
        }));
    int32_t ret = replyProxy_->SendSubSystemAbilityAync(subAbility);
    EXPECT_EQ(ret, MSERR_OK);
}

/**
 * @tc.name: SendSubSystemAbilityAync_002
 * @tc.number: SaMediaIpc_SendSubSystemAbilityAync_002
 * @tc.desc: Test SendSubSystemAbilityAync when SendRequest fails
 */
HWTEST_F(SaMediaIpcUnitTest, SendSubSystemAbilityAync_002, TestSize.Level0)
{
    sptr<IRemoteObject> subAbility = new MockReplyRemoteObject();
    ASSERT_NE(subAbility, nullptr);
    EXPECT_CALL(*replyRemote_, SendRequest(IStandardMediaReply::ON_SEND_SUB_SYSTEM_ABILITY_ASYNC, _, _, _))
        .WillOnce(Return(-1));
    int32_t ret = replyProxy_->SendSubSystemAbilityAync(subAbility);
    EXPECT_EQ(ret, MSERR_INVALID_OPERATION);
}

/**
 * @tc.name: SendSubSystemAbilityAync_003
 * @tc.number: SaMediaIpc_SendSubSystemAbilityAync_003
 * @tc.desc: Test SendSubSystemAbilityAync with null subAbility
 */
HWTEST_F(SaMediaIpcUnitTest, SendSubSystemAbilityAync_003, TestSize.Level0)
{
    sptr<IRemoteObject> subAbility = nullptr;
    EXPECT_CALL(*replyRemote_, SendRequest(IStandardMediaReply::ON_SEND_SUB_SYSTEM_ABILITY_ASYNC, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto obj = data.ReadRemoteObject();
            EXPECT_EQ(obj, nullptr);
            return MSERR_OK;
        }));
    int32_t ret = replyProxy_->SendSubSystemAbilityAync(subAbility);
    EXPECT_EQ(ret, MSERR_OK);
}

/**
 * @tc.name: MediaListenerProxy_Construct_001
 * @tc.number: SaMediaIpc_MediaListenerProxy_Construct_001
 * @tc.desc: Test MediaListenerProxy construction and destruction
 */
HWTEST_F(SaMediaIpcUnitTest, MediaListenerProxy_Construct_001, TestSize.Level0)
{
    ASSERT_NE(listenerProxy_, nullptr);
    EXPECT_NE(listenerRemote_, nullptr);
}

/**
 * @tc.name: MediaListenerStub_Construct_001
 * @tc.number: SaMediaIpc_MediaListenerStub_Construct_001
 * @tc.desc: Test MediaListenerStub construction and destruction
 */
HWTEST_F(SaMediaIpcUnitTest, MediaListenerStub_Construct_001, TestSize.Level0)
{
    auto stub = new MediaListenerStub();
    ASSERT_NE(stub, nullptr);
    EXPECT_NE(stub->uniqueId_, 0);
    delete stub;
    stub = nullptr;
}

/**
 * @tc.name: MediaReplyProxy_Construct_001
 * @tc.number: SaMediaIpc_MediaReplyProxy_Construct_001
 * @tc.desc: Test MediaReplyProxy construction and destruction
 */
HWTEST_F(SaMediaIpcUnitTest, MediaReplyProxy_Construct_001, TestSize.Level0)
{
    sptr<MockReplyRemoteObject> remote = new MockReplyRemoteObject();
    auto proxy = new MediaReplyProxy(remote);
    ASSERT_NE(proxy, nullptr);
    delete proxy;
    proxy = nullptr;
}

/**
 * @tc.name: MediaReplyStub_OnRemoteRequest_001
 * @tc.number: SaMediaIpc_MediaReplyStub_OnRemoteRequest_001
 * @tc.desc: Test MediaReplyStub OnRemoteRequest with valid descriptor and code
 */
HWTEST_F(SaMediaIpcUnitTest, MediaReplyStub_OnRemoteRequest_001, TestSize.Level0)
{
    auto stub = new MediaReplyStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(MediaReplyStub::GetDescriptor());
    sptr<IRemoteObject> obj = new MockReplyRemoteObject();
    data.WriteRemoteObject(obj);
    int ret = stub->OnRemoteRequest(IStandardMediaReply::ON_SEND_SUB_SYSTEM_ABILITY_ASYNC, data, reply, option);
    EXPECT_EQ(ret, MSERR_OK);
    delete stub;
    stub = nullptr;
}

/**
 * @tc.name: MediaReplyStub_OnRemoteRequest_002
 * @tc.number: SaMediaIpc_MediaReplyStub_OnRemoteRequest_002
 * @tc.desc: Test MediaReplyStub OnRemoteRequest with invalid descriptor
 */
HWTEST_F(SaMediaIpcUnitTest, MediaReplyStub_OnRemoteRequest_002, TestSize.Level0)
{
    auto stub = new MediaReplyStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(u"InvalidDescriptor");
    int ret = stub->OnRemoteRequest(IStandardMediaReply::ON_SEND_SUB_SYSTEM_ABILITY_ASYNC, data, reply, option);
    EXPECT_EQ(ret, MSERR_INVALID_OPERATION);
    delete stub;
    stub = nullptr;
}

/**
 * @tc.name: MediaReplyStub_OnRemoteRequest_003
 * @tc.number: SaMediaIpc_MediaReplyStub_OnRemoteRequest_003
 * @tc.desc: Test MediaReplyStub OnRemoteRequest with unsupported code
 */
HWTEST_F(SaMediaIpcUnitTest, MediaReplyStub_OnRemoteRequest_003, TestSize.Level0)
{
    auto stub = new MediaReplyStub();
    ASSERT_NE(stub, nullptr);
    MessageParcel data;
    MessageParcel reply;
    MessageOption option;
    data.WriteInterfaceToken(MediaReplyStub::GetDescriptor());
    (void)stub->OnRemoteRequest(9999, data, reply, option);
    delete stub;
    stub = nullptr;
}

/**
 * @tc.name: MediaReplyStub_WaitForAsyncSubSystemAbility_001
 * @tc.number: SaMediaIpc_MediaReplyStub_WaitFor_001
 * @tc.desc: Test WaitForAsyncSubSystemAbility returns nullptr on timeout
 */
HWTEST_F(SaMediaIpcUnitTest, MediaReplyStub_WaitForAsyncSubSystemAbility_001, TestSize.Level0)
{
    auto stub = new MediaReplyStub();
    ASSERT_NE(stub, nullptr);
    sptr<IRemoteObject> result = stub->WaitForAsyncSubSystemAbility(10);
    EXPECT_EQ(result, nullptr);
    delete stub;
    stub = nullptr;
}

/**
 * @tc.name: MediaReplyStub_WaitForAsyncSubSystemAbility_002
 * @tc.number: SaMediaIpc_MediaReplyStub_WaitFor_002
 * @tc.desc: Test WaitForAsyncSubSystemAbility returns object after SendSubSystemAbilityAync
 */
HWTEST_F(SaMediaIpcUnitTest, MediaReplyStub_WaitForAsyncSubSystemAbility_002, TestSize.Level0)
{
    auto stub = new MediaReplyStub();
    ASSERT_NE(stub, nullptr);
    sptr<IRemoteObject> obj = new MockReplyRemoteObject();
    ASSERT_NE(obj, nullptr);
    EXPECT_EQ(stub->SendSubSystemAbilityAync(obj), MSERR_OK);
    sptr<IRemoteObject> result = stub->WaitForAsyncSubSystemAbility(1000);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(result.GetRefPtr(), obj.GetRefPtr());
    delete stub;
    stub = nullptr;
}

/**
 * @tc.name: MediaServiceProxy_GetSubSystemAbility_001
 * @tc.number: SaMediaIpc_GetSubSystemAbility_001
 * @tc.desc: Test GetSubSystemAbility success path
 */
HWTEST_F(SaMediaIpcUnitTest, GetSubSystemAbility_001, TestSize.Level0)
{
    sptr<MockListenerRemoteObject> listener = new MockListenerRemoteObject();
    sptr<IRemoteObject> expectedObj = new MockReplyRemoteObject();
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::GET_SUBSYSTEM, _, _, _))
        .WillOnce(Invoke([&expectedObj](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto token = data.ReadInterfaceToken();
            EXPECT_EQ(token, MediaServiceProxy::GetDescriptor());
            EXPECT_EQ(data.ReadInt32(), static_cast<int32_t>(IStandardMediaService::MEDIA_PLAYER));
            auto obj = data.ReadRemoteObject();
            EXPECT_NE(obj, nullptr);
            reply.WriteRemoteObject(expectedObj);
            return MSERR_OK;
        }));
    auto result = serviceProxy_->GetSubSystemAbility(IStandardMediaService::MEDIA_PLAYER, listener);
    EXPECT_NE(result, nullptr);
    EXPECT_EQ(result.GetRefPtr(), expectedObj.GetRefPtr());
}

/**
 * @tc.name: MediaServiceProxy_GetSubSystemAbility_002
 * @tc.number: SaMediaIpc_GetSubSystemAbility_002
 * @tc.desc: Test GetSubSystemAbility with null listener
 */
HWTEST_F(SaMediaIpcUnitTest, GetSubSystemAbility_002, TestSize.Level0)
{
    sptr<IRemoteObject> nullListener = nullptr;
    auto result = serviceProxy_->GetSubSystemAbility(IStandardMediaService::MEDIA_PLAYER, nullListener);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: MediaServiceProxy_GetSubSystemAbility_003
 * @tc.number: SaMediaIpc_GetSubSystemAbility_003
 * @tc.desc: Test GetSubSystemAbility when SendRequest fails
 */
HWTEST_F(SaMediaIpcUnitTest, GetSubSystemAbility_003, TestSize.Level0)
{
    sptr<MockListenerRemoteObject> listener = new MockListenerRemoteObject();
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::GET_SUBSYSTEM, _, _, _))
        .WillOnce(Return(-1));
    auto result = serviceProxy_->GetSubSystemAbility(IStandardMediaService::MEDIA_PLAYER, listener);
    EXPECT_EQ(result, nullptr);
}

/**
 * @tc.name: MediaServiceProxy_ReleaseClientListener_001
 * @tc.number: SaMediaIpc_ReleaseClientListener_001
 * @tc.desc: Test ReleaseClientListener success path
 */
HWTEST_F(SaMediaIpcUnitTest, ReleaseClientListener_001, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::RELEASE_CLIENT_LISTENER, _, _, _))
        .WillOnce(Return(MSERR_OK));
    serviceProxy_->ReleaseClientListener();
}

/**
 * @tc.name: MediaServiceProxy_GetPlayerPids_001
 * @tc.number: SaMediaIpc_GetPlayerPids_001
 * @tc.desc: Test GetPlayerPids success path
 */
HWTEST_F(SaMediaIpcUnitTest, GetPlayerPids_001, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::GET_PLAYER_PIDS, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto token = data.ReadInterfaceToken();
            EXPECT_EQ(token, MediaServiceProxy::GetDescriptor());
            reply.WriteInt64(2);
            reply.WriteInt64(1000);
            reply.WriteInt64(2000);
            return MSERR_OK;
        }));
    auto pids = serviceProxy_->GetPlayerPids();
    EXPECT_EQ(pids.size(), 2u);
    EXPECT_EQ(pids[0], 1000);
    EXPECT_EQ(pids[1], 2000);
}

/**
 * @tc.name: MediaServiceProxy_GetPlayerPids_002
 * @tc.number: SaMediaIpc_GetPlayerPids_002
 * @tc.desc: Test GetPlayerPids when SendRequest fails
 */
HWTEST_F(SaMediaIpcUnitTest, GetPlayerPids_002, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::GET_PLAYER_PIDS, _, _, _))
        .WillOnce(Return(-1));
    auto pids = serviceProxy_->GetPlayerPids();
    EXPECT_TRUE(pids.empty());
}

/**
 * @tc.name: MediaServiceProxy_GetPlayerPids_003
 * @tc.number: SaMediaIpc_GetPlayerPids_003
 * @tc.desc: Test GetPlayerPids with invalid vecSize
 */
HWTEST_F(SaMediaIpcUnitTest, GetPlayerPids_003, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::GET_PLAYER_PIDS, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            reply.WriteInt64(-1);
            return MSERR_OK;
        }));
    auto pids = serviceProxy_->GetPlayerPids();
    EXPECT_TRUE(pids.empty());
}

/**
 * @tc.name: MediaServiceProxy_CanKillMediaService_001
 * @tc.number: SaMediaIpc_CanKillMediaService_001
 * @tc.desc: Test CanKillMediaService success path
 */
HWTEST_F(SaMediaIpcUnitTest, CanKillMediaService_001, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::CAN_KILL_MEDIA_SERVICE, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto token = data.ReadInterfaceToken();
            EXPECT_EQ(token, MediaServiceProxy::GetDescriptor());
            reply.WriteBool(true);
            return MSERR_OK;
        }));
    bool result = serviceProxy_->CanKillMediaService();
    EXPECT_TRUE(result);
}

/**
 * @tc.name: MediaServiceProxy_CanKillMediaService_002
 * @tc.number: SaMediaIpc_CanKillMediaService_002
 * @tc.desc: Test CanKillMediaService when SendRequest fails
 */
HWTEST_F(SaMediaIpcUnitTest, CanKillMediaService_002, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::CAN_KILL_MEDIA_SERVICE, _, _, _))
        .WillOnce(Return(-1));
    bool result = serviceProxy_->CanKillMediaService();
    EXPECT_FALSE(result);
}

/**
 * @tc.name: MediaServiceProxy_FreezeStubForPids_001
 * @tc.number: SaMediaIpc_FreezeStubForPids_001
 * @tc.desc: Test FreezeStubForPids success path
 */
HWTEST_F(SaMediaIpcUnitTest, FreezeStubForPids_001, TestSize.Level0)
{
    std::set<int32_t> pidList = {100, 200, 300};
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::FREEZE, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto token = data.ReadInterfaceToken();
            EXPECT_EQ(token, MediaServiceProxy::GetDescriptor());
            EXPECT_TRUE(data.ReadBool());
            int32_t size = data.ReadInt32();
            EXPECT_EQ(size, 3);
            for (int32_t i = 0; i < size; i++) {
                data.ReadInt32();
            }
            reply.WriteInt32(MSERR_OK);
            return MSERR_OK;
        }));
    int32_t ret = serviceProxy_->FreezeStubForPids(pidList, true);
    EXPECT_EQ(ret, MSERR_OK);
}

/**
 * @tc.name: MediaServiceProxy_FreezeStubForPids_002
 * @tc.number: SaMediaIpc_FreezeStubForPids_002
 * @tc.desc: Test FreezeStubForPids with empty pidList
 */
HWTEST_F(SaMediaIpcUnitTest, FreezeStubForPids_002, TestSize.Level0)
{
    std::set<int32_t> emptyList;
    int32_t ret = serviceProxy_->FreezeStubForPids(emptyList, true);
    EXPECT_EQ(ret, MSERR_INVALID_VAL);
}

/**
 * @tc.name: MediaServiceProxy_ResetAllProxy_001
 * @tc.number: SaMediaIpc_ResetAllProxy_001
 * @tc.desc: Test ResetAllProxy success path
 */
HWTEST_F(SaMediaIpcUnitTest, ResetAllProxy_001, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::RESET_ALL_PROXY, _, _, _))
        .WillOnce(Invoke([](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            auto token = data.ReadInterfaceToken();
            EXPECT_EQ(token, MediaServiceProxy::GetDescriptor());
            reply.WriteInt32(MSERR_OK);
            return MSERR_OK;
        }));
    int32_t ret = serviceProxy_->ResetAllProxy();
    EXPECT_EQ(ret, MSERR_OK);
}

/**
 * @tc.name: MediaServiceProxy_ResetAllProxy_002
 * @tc.number: SaMediaIpc_ResetAllProxy_002
 * @tc.desc: Test ResetAllProxy when SendRequest fails
 */
HWTEST_F(SaMediaIpcUnitTest, ResetAllProxy_002, TestSize.Level0)
{
    EXPECT_CALL(*serviceRemote_, SendRequest(IStandardMediaService::RESET_ALL_PROXY, _, _, _))
        .WillOnce(Return(-1));
    int32_t ret = serviceProxy_->ResetAllProxy();
    EXPECT_EQ(ret, MSERR_INVALID_OPERATION);
}

} // namespace Media
} // namespace OHOS
