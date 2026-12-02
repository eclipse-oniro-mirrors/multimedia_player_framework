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

#include "player_listener_test.h"

using namespace testing;
using namespace testing::ext;

namespace OHOS {
namespace Media {
namespace {
constexpr int32_t TEST_ERROR_TYPE_CODE = 1001;
constexpr int32_t TEST_ERROR_MSG_CODE = 1002;
constexpr int32_t TEST_ERROR_EMPTY_CODE = 1003;
constexpr int32_t TEST_INFO_EXTRA_SEEK = 0;
constexpr int32_t TEST_INFO_EXTRA_EOS = 1;
constexpr int32_t TEST_INFO_EXTRA_BUFFERING = 50;
constexpr int32_t TEST_SEND_TIMES_THREE = 3;
const std::string TEST_ERROR_MSG = "Test error message";
}

static int32_t ReadErrorParcel(uint32_t code, MessageParcel &data, int32_t &errorCode, std::string &errorMsg)
{
    (void)data.ReadInterfaceToken();
    errorCode = data.ReadInt32();
    errorMsg = data.ReadString();
    return static_cast<int32_t>(code);
}

static int32_t ReadInfoParcel(uint32_t code, MessageParcel &data, int32_t &type, int32_t &extra)
{
    (void)data.ReadInterfaceToken();
    type = data.ReadInt32();
    extra = data.ReadInt32();
    return static_cast<int32_t>(code);
}

HWTEST_F(PlayerListenerTest, OnError_WithType_001, TestSize.Level0)
{
    int32_t capturedCode = -1;
    int32_t capturedErrorCode = -1;
    std::string capturedMsg;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedCode = ReadErrorParcel(code, data, capturedErrorCode, capturedMsg);
            return 0;
        }));
    proxy_->OnError(TEST_ERROR_TYPE_CODE, TEST_ERROR_MSG);
    EXPECT_EQ(capturedCode, IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG);
    EXPECT_EQ(capturedErrorCode, TEST_ERROR_TYPE_CODE);
    EXPECT_EQ(capturedMsg, TEST_ERROR_MSG);
}

HWTEST_F(PlayerListenerTest, OnError_WithMsg_001, TestSize.Level0)
{
    int32_t capturedCode = -1;
    int32_t capturedErrorCode = -1;
    std::string capturedMsg;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedCode = ReadErrorParcel(code, data, capturedErrorCode, capturedMsg);
            return 0;
        }));
    proxy_->OnError(TEST_ERROR_MSG_CODE, "player listener error");
    EXPECT_EQ(capturedCode, IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG);
    EXPECT_EQ(capturedErrorCode, TEST_ERROR_MSG_CODE);
    EXPECT_EQ(capturedMsg, std::string("player listener error"));
}

HWTEST_F(PlayerListenerTest, OnInfo_001, TestSize.Level0)
{
    int32_t capturedCode = -1;
    int32_t capturedType = -1;
    int32_t capturedExtra = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_INFO, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedCode = ReadInfoParcel(code, data, capturedType, capturedExtra);
            return 0;
        }));
    Format infoBody;
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_SEEKDONE, TEST_INFO_EXTRA_SEEK, infoBody);
    EXPECT_EQ(capturedCode, IStandardPlayerListener::PlayerListenerMsg::ON_INFO);
    EXPECT_EQ(capturedType, static_cast<int32_t>(PlayerOnInfoType::INFO_TYPE_SEEKDONE));
    EXPECT_EQ(capturedExtra, TEST_INFO_EXTRA_SEEK);
}

HWTEST_F(PlayerListenerTest, SetFreezeFlag_True_001, TestSize.Level0)
{
    int32_t capturedFlags = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedFlags = option.GetFlags();
            return 0;
        }));
    proxy_->SetFreezeFlag(true);
    proxy_->OnError(TEST_ERROR_TYPE_CODE, TEST_ERROR_MSG);
    EXPECT_EQ(capturedFlags, MessageOption::TF_ASYNC | MessageOption::TF_ASYNC_WAKEUP_LATER);
}

HWTEST_F(PlayerListenerTest, SetFreezeFlag_False_001, TestSize.Level0)
{
    int32_t capturedFlags = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedFlags = option.GetFlags();
            return 0;
        }));
    proxy_->SetFreezeFlag(false);
    proxy_->OnError(TEST_ERROR_MSG_CODE, TEST_ERROR_MSG);
    EXPECT_EQ(capturedFlags, MessageOption::TF_ASYNC);
}

HWTEST_F(PlayerListenerTest, SetInterruptListenerFlag_True_001, TestSize.Level0)
{
    proxy_->SetFreezeFlag(true);
    proxy_->SetInterruptListenerFlag(true);
    int32_t capturedFlags = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_INFO, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedFlags = option.GetFlags();
            return 0;
        }));
    Format infoBody;
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_INTERRUPT_EVENT, TEST_INFO_EXTRA_SEEK, infoBody);
    EXPECT_EQ(capturedFlags, MessageOption::TF_ASYNC);
}

HWTEST_F(PlayerListenerTest, SetInterruptListenerFlag_False_001, TestSize.Level0)
{
    proxy_->SetFreezeFlag(true);
    proxy_->SetInterruptListenerFlag(false);
    int32_t capturedFlags = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_INFO, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedFlags = option.GetFlags();
            return 0;
        }));
    Format infoBody;
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_INTERRUPT_EVENT, TEST_INFO_EXTRA_SEEK, infoBody);
    EXPECT_EQ(capturedFlags, MessageOption::TF_ASYNC | MessageOption::TF_ASYNC_WAKEUP_LATER);
}

HWTEST_F(PlayerListenerTest, OnInfo_WithErrorMsg_001, TestSize.Level0)
{
    int32_t capturedCode = -1;
    int32_t capturedErrorCode = -1;
    std::string capturedMsg;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedCode = ReadErrorParcel(code, data, capturedErrorCode, capturedMsg);
            return 0;
        }));
    Format infoBody;
    infoBody.PutIntValue(PlayerKeys::PLAYER_ERROR_TYPE, TEST_ERROR_TYPE_CODE);
    infoBody.PutStringValue(PlayerKeys::PLAYER_ERROR_MSG, TEST_ERROR_MSG);
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_ERROR_MSG, TEST_INFO_EXTRA_SEEK, infoBody);
    EXPECT_EQ(capturedCode, IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG);
    EXPECT_EQ(capturedErrorCode, TEST_ERROR_TYPE_CODE);
    EXPECT_EQ(capturedMsg, TEST_ERROR_MSG);
}

HWTEST_F(PlayerListenerTest, OnInfo_Eos_001, TestSize.Level0)
{
    int32_t capturedCode = -1;
    int32_t capturedType = -1;
    int32_t capturedExtra = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_INFO, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedCode = ReadInfoParcel(code, data, capturedType, capturedExtra);
            return 0;
        }));
    Format infoBody;
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_EOS, TEST_INFO_EXTRA_EOS, infoBody);
    EXPECT_EQ(capturedCode, IStandardPlayerListener::PlayerListenerMsg::ON_INFO);
    EXPECT_EQ(capturedType, static_cast<int32_t>(PlayerOnInfoType::INFO_TYPE_EOS));
    EXPECT_EQ(capturedExtra, TEST_INFO_EXTRA_EOS);
}

HWTEST_F(PlayerListenerTest, MultipleCallbacks_001, TestSize.Level0)
{
    int32_t sendCount = 0;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_INFO, _, _, _))
        .Times(TEST_SEND_TIMES_THREE)
        .WillRepeatedly(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            sendCount++;
            return 0;
        }));
    Format infoBody;
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_POSITION_UPDATE, TEST_INFO_EXTRA_SEEK, infoBody);
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_POSITION_UPDATE, TEST_INFO_EXTRA_SEEK, infoBody);
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_POSITION_UPDATE, TEST_INFO_EXTRA_SEEK, infoBody);
    EXPECT_EQ(sendCount, TEST_SEND_TIMES_THREE);
}

HWTEST_F(PlayerListenerTest, OnError_WithEmptyMsg_001, TestSize.Level0)
{
    int32_t capturedErrorCode = -1;
    std::string capturedMsg = "placeholder";
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_ERROR_MSG, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            (void)ReadErrorParcel(code, data, capturedErrorCode, capturedMsg);
            return 0;
        }));
    proxy_->OnError(TEST_ERROR_EMPTY_CODE, "");
    EXPECT_EQ(capturedErrorCode, TEST_ERROR_EMPTY_CODE);
    EXPECT_TRUE(capturedMsg.empty());
}

HWTEST_F(PlayerListenerTest, OnInfo_WithExtra_001, TestSize.Level0)
{
    int32_t capturedCode = -1;
    int32_t capturedType = -1;
    int32_t capturedExtra = -1;
    EXPECT_CALL(*mockRemote_, SendRequest(IStandardPlayerListener::PlayerListenerMsg::ON_INFO, _, _, _))
        .WillOnce(Invoke([&](uint32_t code, MessageParcel &data, MessageParcel &reply,
            MessageOption &option) -> int {
            capturedCode = ReadInfoParcel(code, data, capturedType, capturedExtra);
            return 0;
        }));
    Format infoBody;
    proxy_->OnInfo(PlayerOnInfoType::INFO_TYPE_BUFFERING_UPDATE, TEST_INFO_EXTRA_BUFFERING, infoBody);
    EXPECT_EQ(capturedCode, IStandardPlayerListener::PlayerListenerMsg::ON_INFO);
    EXPECT_EQ(capturedType, static_cast<int32_t>(PlayerOnInfoType::INFO_TYPE_BUFFERING_UPDATE));
    EXPECT_EQ(capturedExtra, TEST_INFO_EXTRA_BUFFERING);
}

} // namespace Media
} // namespace OHOS
