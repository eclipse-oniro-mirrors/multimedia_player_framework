/*
 * Copyright (c) 2024-2025 Huawei Device Co., Ltd.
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

#include "player_server_unittest.h"
#include <unistd.h>
#include <securec.h>
#include "media_errors.h"
#include "audio_effect.h"
#include "av_common.h"
#include "meta/video_types.h"
#include "meta/format.h"
#include "scoped_hap_token.h"

using namespace std;
using namespace testing::ext;
using namespace OHOS::Media::PlayerTestParam;

namespace OHOS {
namespace Media {
namespace {
constexpr int32_t EXPECTED_ENGINE_CALL_COUNT = 1;
constexpr int32_t TEST_MAX_VIDEO_BITRATE = 4096;
constexpr size_t EXPECTED_LANGUAGE_COUNT = 1;
constexpr int32_t TEST_POSITION_SENTINEL = 777;
constexpr int32_t TEST_ERROR_SCENARIO_COUNT = 17;
constexpr bool TEST_COMMAND_SUPPORTED = true;
constexpr bool TEST_COMMAND_NOT_SUPPORTED = false;
}

class TrackSelectionFilterPlayerEngineMock : public PlayerEngineMock {
public:
    int32_t PrepareAsync() override
    {
        ++prepareAsyncCallCount_;
        return PlayerEngineMock::PrepareAsync();
    }

    int32_t SetTrackSelectionFilter(AVPlayTrackSelectionFilter trackFilter) override
    {
        ++setTrackSelectionFilterCallCount_;
        trackFilter_ = trackFilter;
        return MSERR_OK;
    }

    int32_t prepareAsyncCallCount_ = 0;
    int32_t setTrackSelectionFilterCallCount_ = 0;
    AVPlayTrackSelectionFilter trackFilter_;
};

// Mock engine for CheckSupportPlaybackCommand: allows controlling
// IsDolbyStream and IsLiveSeek return values.
class PlaybackCmdPlayerEngineMock : public PlayerEngineMock {
public:
    bool isDolbyStream_ = false;
    bool isLiveSeek_ = false;
 
    bool IsDolbyStream() override
    {
        return isDolbyStream_;
    }
    bool IsLiveSeek() override
    {
        return isLiveSeek_;
    }
};

void PlayerServerUnitTest::SetUpTestCase(void)
{
}

void PlayerServerUnitTest::TearDownTestCase(void)
{
    std::cout << "sleep one second to protect PlayerEngine safely exit." << endl;
    sleep(1); //let PlayEngine safe exit.
}

void PlayerServerUnitTest::SetUp(void)
{
    callback_ = std::make_shared<PlayerCallbackTest>();
    ASSERT_NE(nullptr, callback_);
    player_ = std::make_shared<PlayerServerMock>(callback_);
    ASSERT_NE(nullptr, player_);
    EXPECT_TRUE(player_->CreatePlayer());
    EXPECT_EQ(MSERR_OK, player_->SetPlayerCallback(callback_));
}

void PlayerServerUnitTest::TearDown(void)
{
    if (player_ != nullptr) {
        player_->Release();
    }
}

/**
 * @tc.name  : Test HandlePrepare
 * @tc.number: Player_HandlePrepare_001
 * @tc.desc  : Test Player HandlePrepare applies track selection filter config
 */
HWTEST_F(PlayerServerUnitTest, Player_HandlePrepare_001, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);

    auto mockEngine = std::make_unique<TrackSelectionFilterPlayerEngineMock>();
    auto mockEnginePtr = mockEngine.get();
    playerServer->playerEngine_ = std::move(mockEngine);
    ASSERT_NE(playerServer->playerEngine_, nullptr);

    playerServer->isInterruptNeeded_ = false;
    playerServer->config_.hasTrackSelectionFilter = true;
    playerServer->config_.trackSelectionFilter_.maxVideoBitrate = TEST_MAX_VIDEO_BITRATE;
    playerServer->config_.trackSelectionFilter_.preferredAudioLanguages = {"zh-CN"};
    playerServer->config_.leftVolume = 1.0f;
    playerServer->config_.rightVolume = 1.0f;
    playerServer->config_.looping = false;
    playerServer->config_.speedMode = SPEED_FORWARD_1_00_X;
    playerServer->config_.effectMode = OHOS::AudioStandard::AudioEffectMode::EFFECT_DEFAULT;

    ASSERT_EQ(MSERR_OK, playerServer->HandlePrepare());
    EXPECT_EQ(EXPECTED_ENGINE_CALL_COUNT, mockEnginePtr->prepareAsyncCallCount_);
    EXPECT_EQ(EXPECTED_ENGINE_CALL_COUNT, mockEnginePtr->setTrackSelectionFilterCallCount_);
    EXPECT_EQ(TEST_MAX_VIDEO_BITRATE, mockEnginePtr->trackFilter_.maxVideoBitrate);
    ASSERT_EQ(EXPECTED_LANGUAGE_COUNT, mockEnginePtr->trackFilter_.preferredAudioLanguages.size());
    EXPECT_EQ("zh-CN", mockEnginePtr->trackFilter_.preferredAudioLanguages[0]);
}

/**
 * @tc.name  : Test SetSource API
 * @tc.number: Player_SetSource_008
 * @tc.desc  : Test Player SetSource interface
 */
HWTEST_F(PlayerServerUnitTest, Player_SetSource_008, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->appTokenId_ = 0;
    ASSERT_EQ(MSERR_INVALID_OPERATION, player_->SetSource(MEDIA_URL));
}

/**
 * @tc.name  : Test SetSource API
 * @tc.number: Player_SetSource_010
 * @tc.desc  : Test SetSource with empty url returns MSERR_INVALID_VAL
 */
HWTEST_F(PlayerServerUnitTest, Player_SetSource_010, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    ASSERT_EQ(MSERR_INVALID_VAL, server_->SetSource(""));
}

/**
 * @tc.name  : Test SetSource API
 * @tc.number: Player_SetSource_011
 * @tc.desc  : Test SetSource fd interface in PLAYER_STATE_ERROR state keeps state unchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_SetSource_011, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_STATE_ERROR;
    playerServer->uriHelper_ = std::make_unique<UriHelper>(0, 0, 0);
    ASSERT_EQ(MSERR_INVALID_OPERATION, player_->SetSource(0, 0, 0));
    playerServer->uriHelper_.reset();
    ASSERT_EQ(MSERR_INVALID_OPERATION, player_->SetSource(0, 0, 0));
    EXPECT_EQ(PLAYER_STATE_ERROR, playerServer->lastOpStatus_.load());
}

/**
 * @tc.name  : Test OnPlay
 * @tc.number: Player_OnPlay_001
 * @tc.desc  : Test OnPlay with null engine in PLAYER_PLAYBACK_COMPLETE state returns MSERR_NO_MEMORY
 */
HWTEST_F(PlayerServerUnitTest, Player_OnPlay_001, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_PLAYBACK_COMPLETE;
    playerServer->dataSrc_ = std::make_shared<PlayerMediaDataSourceMock>(-1);
    ASSERT_NE(playerServer->dataSrc_, nullptr);
    ASSERT_EQ(MSERR_NO_MEMORY, player_->Play());
}

/**
 * @tc.name  : Test OnPlay
 * @tc.number: Player_OnPlay_002
 * @tc.desc  : Test Play in PLAYER_STATE_ERROR state returns MSERR_INVALID_OPERATION
 */
HWTEST_F(PlayerServerUnitTest, Player_OnPlay_002, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->lastOpStatus_ = PlayerStates::PLAYER_STATE_ERROR;
    ASSERT_EQ(MSERR_INVALID_OPERATION, server_->Play());
}

/**
 * @tc.name  : Test HandleFreeze
 * @tc.number: Player_HandleFreeze_001
 * @tc.desc  : Test Player HandleFreeze interface
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleFreeze_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(server_, nullptr);
    server_->playerEngine_ = std::make_unique<PlayerEngineMock>();
    ASSERT_NE(server_->playerEngine_, nullptr);
    ASSERT_EQ(MSERR_OK, server_->HandleFreeze());
}

/**
 * @tc.name  : Test HandleUnFreeze
 * @tc.number: Player_HandleUnFreeze_001
 * @tc.desc  : Test Player HandleUnFreeze interface
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleUnFreeze_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(server_, nullptr);
    server_->playerEngine_ = std::make_unique<PlayerEngineMock>();
    ASSERT_NE(server_->playerEngine_, nullptr);
    ASSERT_EQ(MSERR_OK, server_->HandleUnFreeze());
}

/**
 * @tc.name  : Test SetVolumeMode API
 * @tc.number: Player_SetVolumeMode_002
 * @tc.desc  : Test SetVolumeMode in PLAYER_STATE_ERROR state returns MSERR_INVALID_OPERATION
 */
HWTEST_F(PlayerServerUnitTest, Player_SetVolumeMode_002, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->lastOpStatus_ = PlayerStates::PLAYER_STATE_ERROR;
    ASSERT_EQ(MSERR_INVALID_OPERATION, server_->SetVolumeMode(0));
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_001
 * @tc.desc  : Test GetPlaybackPosition in PLAYER_IDLE state returns MSERR_INVALID_OPERATION
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->lastOpStatus_ = PlayerStates::PLAYER_IDLE;
    int32_t mockPosition {0};
    ASSERT_EQ(MSERR_INVALID_OPERATION, server_->GetPlaybackPosition(mockPosition));
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_002
 * @tc.desc  : Test GetPlaybackPosition in PLAYER_STATE_ERROR state keeps position unchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_002, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_STATE_ERROR;
    int32_t mockPosition = TEST_POSITION_SENTINEL;
    ASSERT_EQ(MSERR_INVALID_OPERATION, player_->GetPlaybackPosition(mockPosition));
    EXPECT_EQ(TEST_POSITION_SENTINEL, mockPosition);
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_003
 * @tc.desc  : Test Player GetPlaybackPosition interface
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_003, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_PREPARED;
    int32_t mockPosition {0};
    playerServer->playerEngine_.reset();
    ASSERT_EQ(MSERR_OK, player_->GetPlaybackPosition(mockPosition));
    EXPECT_EQ(PLAYER_PREPARED, playerServer->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_004
 * @tc.desc  : Test Player GetPlaybackPosition interface
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_004, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_STARTED;
    int32_t mockPosition {0};
    playerServer->playerEngine_.reset();
    ASSERT_EQ(MSERR_OK, player_->GetPlaybackPosition(mockPosition));
    EXPECT_EQ(PLAYER_STARTED, playerServer->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_005
 * @tc.desc  : Test Player GetPlaybackPosition interface
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_005, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_PAUSED;
    int32_t mockPosition {0};
    playerServer->playerEngine_.reset();
    ASSERT_EQ(MSERR_OK, player_->GetPlaybackPosition(mockPosition));
    EXPECT_EQ(PLAYER_PAUSED, playerServer->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_006
 * @tc.desc  : Test Player GetPlaybackPosition interface
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_006, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_PLAYBACK_COMPLETE;
    int32_t mockPosition {0};
    playerServer->playerEngine_.reset();
    ASSERT_EQ(MSERR_OK, player_->GetPlaybackPosition(mockPosition));
    EXPECT_EQ(PLAYER_PLAYBACK_COMPLETE, playerServer->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetPlaybackPosition API
 * @tc.number: Player_GetPlaybackPosition_007
 * @tc.desc  : Test Player GetPlaybackPosition interface
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlaybackPosition_007, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_PREPARING;
    int32_t mockPosition = TEST_POSITION_SENTINEL;
    playerServer->playerEngine_.reset();
    ASSERT_EQ(MSERR_OK, player_->GetPlaybackPosition(mockPosition));
    EXPECT_EQ(0, mockPosition);
    EXPECT_EQ(PLAYER_PREPARING, playerServer->lastOpStatus_.load());
}

/**
 * @tc.name  : Test SetPlaybackRate API
 * @tc.number: Player_SetPlaybackRate_006
 * @tc.desc  : Test Player SetPlaybackRate interface
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackRate_006, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->lastOpStatus_ = PlayerStates::PLAYER_STARTED;
    playerServer->isLiveStream_ = true;
    ASSERT_EQ(MSERR_INVALID_OPERATION, player_->SetPlaybackRate(0.0));
    EXPECT_EQ(playerServer->lastOpStatus_.load(), PLAYER_STARTED);
}

/**
 * @tc.name  : Test SetPlaybackSpeed API
 * @tc.number: Player_SetPlaybackSpeed_007
 * @tc.desc  : Test SetPlaybackSpeed when state is PLAYER_IDLE
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackSpeed_007, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_IDLE;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->SetPlaybackSpeed(SPEED_FORWARD_1_00_X));
    EXPECT_EQ(PLAYER_IDLE, server_->lastOpStatus_.load());
}
/**
 * @tc.name  : Test SetPlaybackSpeed API
 * @tc.number: Player_SetPlaybackSpeed_008
 * @tc.desc  : Test SetPlaybackSpeed when state is PLAYER_INITIALIZED
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackSpeed_008, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_INITIALIZED;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->SetPlaybackSpeed(SPEED_FORWARD_1_00_X));
    EXPECT_EQ(PLAYER_INITIALIZED, server_->lastOpStatus_.load());
}
/**
 * @tc.name  : Test SetPlaybackSpeed API
 * @tc.number: Player_SetPlaybackSpeed_009
 * @tc.desc  : Test SetPlaybackSpeed when state is PLAYER_PREPARING
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackSpeed_009, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PREPARING;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->SetPlaybackSpeed(SPEED_FORWARD_1_00_X));
    EXPECT_EQ(PLAYER_PREPARING, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test SetPlaybackSpeed API
 * @tc.number: Player_SetPlaybackSpeed_010
 * @tc.desc  : Test SetPlaybackSpeed when state is PLAYER_STOPPED
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackSpeed_010, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STOPPED;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->SetPlaybackSpeed(SPEED_FORWARD_1_00_X));
    EXPECT_EQ(PLAYER_STOPPED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test SetPlaybackSpeed API
 * @tc.number: Player_SetPlaybackSpeed_011
 * @tc.desc  : Test SetPlaybackSpeed when state is PLAYER_STATE_ERROR
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackSpeed_011, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STATE_ERROR;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->SetPlaybackSpeed(SPEED_FORWARD_1_00_X));
    EXPECT_EQ(PLAYER_STATE_ERROR, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test SetPlaybackSpeed API
 * @tc.number: Player_SetPlaybackSpeed_012
 * @tc.desc  : Test SetPlaybackSpeed when isLiveStream_ is true and IsLiveSeek returns false
 */
HWTEST_F(PlayerServerUnitTest, Player_SetPlaybackSpeed_012, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STARTED;
    server_->isLiveStream_ = true;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->SetPlaybackSpeed(SPEED_FORWARD_1_00_X));
    EXPECT_EQ(PLAYER_STARTED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test SetMediaSource API
 * @tc.number: Player_SetMediaSource_007
 * @tc.desc  : Test SetMediaSource in PLAYER_STARTED state returns MSERR_INVALID_OPERATION
 */
HWTEST_F(PlayerServerUnitTest, Player_SetMediaSource_007, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    std::map<std::string, std::string> header = {};
    struct AVPlayStrategy strategy = {1080, 920, 10000, false};
    std::string mockUrl = "fd://-?offset=";
    std::shared_ptr<AVMediaSource> mediaSource = std::make_shared<AVMediaSource>(mockUrl, header);
    mediaSource->mimeType_ = AVMimeType::APPLICATION_M3U8;
    server_->lastOpStatus_ = PlayerStates::PLAYER_STARTED;
    ASSERT_EQ(MSERR_INVALID_OPERATION, server_->SetMediaSource(mediaSource, strategy));
}

/**
 * @tc.name  : Test SetMediaSource API
 * @tc.number: Player_SetMediaSource_008
 * @tc.desc  : Test SetMediaSource with invalid m3u8 fd uri returns MSERR_INVALID_VAL
 */
HWTEST_F(PlayerServerUnitTest, Player_SetMediaSource_008, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    ScopedHapToken internetToken({"ohos.permission.INTERNET"});
    SyncPlayerServerToken(server_);
    std::map<std::string, std::string> header = {};
    struct AVPlayStrategy strategy = {1080, 920, 10000, false};
    std::string mockUrl = "?fd://offset=&";
    std::shared_ptr<AVMediaSource> mediaSource = std::make_shared<AVMediaSource>(mockUrl, header);
    mediaSource->mimeType_ = AVMimeType::APPLICATION_M3U8;
    ASSERT_EQ(MSERR_INVALID_VAL, server_->SetMediaSource(mediaSource, strategy));
}

/**
 * @tc.name  : Test HandleAudioDeviceChangeEvent
 * @tc.number: Player_HandleAudioDeviceChangeEvent_001
 * @tc.desc  : Test Player HandleAudioDeviceChangeEvent interface
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleAudioDeviceChangeEvent_001, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->audioDeviceChangeState_ = PLAYER_IDLE;
    playerServer->deviceChangeCallbackflag_ = true;
    Format infoBody;
    playerServer->HandleAudioDeviceChangeEvent(infoBody);
    ASSERT_EQ(PLAYER_IDLE, playerServer->audioDeviceChangeState_);
}

/**
 * @tc.name  : Test HandleAudioDeviceChangeEvent
 * @tc.number: Player_HandleAudioDeviceChangeEvent_002
 * @tc.desc  : Test HandleAudioDeviceChangeEvent with unknown reason keeps state unchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleAudioDeviceChangeEvent_002, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->audioDeviceChangeState_ = PLAYER_STARTED;
    playerServer->deviceChangeCallbackflag_ = false;
    Format infoBody;
    int32_t mockValue = -1;
    (void)infoBody.PutIntValue(PlayerKeys::AUDIO_DEVICE_CHANGE_REASON, mockValue);
    playerServer->HandleAudioDeviceChangeEvent(infoBody);
    ASSERT_EQ(PLAYER_STARTED, playerServer->audioDeviceChangeState_);
}

/**
 * @tc.name  : Test HandleAudioDeviceChangeEvent
 * @tc.number: Player_HandleAudioDeviceChangeEvent_003
 * @tc.desc  : Test HandleAudioDeviceChangeEvent with pause not required keeps state unchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleAudioDeviceChangeEvent_003, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->audioDeviceChangeState_ = PLAYER_PLAYBACK_COMPLETE;
    playerServer->deviceChangeCallbackflag_ = false;
    Format infoBody;
    (void)infoBody.PutIntValue(PlayerKeys::AUDIO_DEVICE_CHANGE_REASON,
        static_cast<int32_t>(OHOS::AudioStandard::AudioStreamDeviceChangeReason::OLD_DEVICE_UNAVALIABLE));
    playerServer->isStreamUsagePauseRequired_ = false;
    playerServer->HandleAudioDeviceChangeEvent(infoBody);
    ASSERT_EQ(PLAYER_PLAYBACK_COMPLETE, playerServer->audioDeviceChangeState_);
}

/**
 * @tc.name  : Test HandleAudioDeviceChangeEvent
 * @tc.number: Player_HandleAudioDeviceChangeEvent_004
 * @tc.desc  : Test Player HandleAudioDeviceChangeEvent interface
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleAudioDeviceChangeEvent_004, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->audioDeviceChangeState_ = PLAYER_IDLE;
    playerServer->deviceChangeCallbackflag_ = false;
    Format infoBody;
    (void)infoBody.PutIntValue(PlayerKeys::AUDIO_DEVICE_CHANGE_REASON,
        static_cast<int32_t>(OHOS::AudioStandard::AudioStreamDeviceChangeReason::OLD_DEVICE_UNAVALIABLE));
    playerServer->isStreamUsagePauseRequired_ = true;
    playerServer->lastOpStatus_ = PLAYER_PAUSED;
    playerServer->HandleAudioDeviceChangeEvent(infoBody);
    ASSERT_EQ(PLAYER_PAUSED, playerServer->audioDeviceChangeState_);
}

/**
 * @tc.name  : Test ExitSeekContinousAsync
 * @tc.number: Player_ExitSeekContinousAsync_001
 * @tc.desc  : Test Player ExitSeekContinousAsync interface
 */
HWTEST_F(PlayerServerUnitTest, Player_ExitSeekContinousAsync_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(server_, nullptr);
    server_->isInSeekContinous_ = false;
    ASSERT_EQ(MSERR_OK, server_->ExitSeekContinousAsync(0));
}

/**
 * @tc.name  : Test ExitSeekContinousAsync
 * @tc.number: Player_ExitSeekContinousAsync_002
 * @tc.desc  : Test Player ExitSeekContinousAsync interface
 */
HWTEST_F(PlayerServerUnitTest, Player_ExitSeekContinousAsync_002, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(server_, nullptr);
    server_->isInSeekContinous_ = true;
    server_->playerEngine_.reset();
    ASSERT_EQ(MSERR_INVALID_OPERATION, server_->ExitSeekContinousAsync(0));
}

/**
 * @tc.name  : Test DoCheckLiveDelayTime
 * @tc.number: Player_DoCheckLiveDelayTime_001
 * @tc.desc  : Test Player DoCheckLiveDelayTime interface
 */
HWTEST_F(PlayerServerUnitTest, Player_DoCheckLiveDelayTime_001, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    playerServer->sumPauseTime_ = -1;
    playerServer->isXSpeedPlay_ = true;
    playerServer->playerEngine_ = std::make_unique<PlayerEngineMock>();
    ASSERT_NE(playerServer->playerEngine_, nullptr);
    playerServer->DoCheckLiveDelayTime();
    ASSERT_EQ(0, playerServer->sumPauseTime_);
}

/**
 * @tc.name  : Test InnerOnInfo
 * @tc.number: Player_InnerOnInfo_004
 * @tc.desc  : Test Player InnerOnInfo interface
 */
HWTEST_F(PlayerServerUnitTest, Player_InnerOnInfo_004, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);
    ASSERT_NE(player_->callback_, nullptr);
    Format infoBody;
    playerServer->InnerOnInfo(INFO_TYPE_ERROR_MSG, 0, infoBody, 0);
    ASSERT_EQ(true, player_->callback_->errInfo_);
}

/**
 * @tc.name  : Test OnError Propagation
 * @tc.number: Player_OnError_Propagation_001
 * @tc.desc  : Test that PlayerServer propagates errors from the engine to the callback
 */
HWTEST_F(PlayerServerUnitTest, Player_OnError_Propagation_001, TestSize.Level1)
{
    auto playerServer = static_pointer_cast<PlayerServer>(player_->player_);
    ASSERT_NE(playerServer, nullptr);

    auto mockEngine = std::make_unique<PlayerEngineMock>();
    auto mockEnginePtr = mockEngine.get();
    playerServer->playerEngine_ = std::move(mockEngine);

    mockEnginePtr->SetObs(playerServer);

    mockEnginePtr->TriggerError(PlayerErrorType::PLAYER_ERROR, MSERR_UNSUPPORT_AUD_DEC_TYPE,
        "Test Error Propagation");

    ASSERT_EQ(MSERR_UNSUPPORT_AUD_DEC_TYPE, callback_->errorCode_.load());
}

/**
 * @tc.name  : Test OnError Coverage for All Scenarios
 * @tc.number: Player_OnError_Coverage_001
 * @tc.desc  : Test that PlayerServer propagates all specific error codes identified in analysis with correct ErrorType
 */
HWTEST_F(PlayerServerUnitTest, Player_OnError_Coverage_001, TestSize.Level1)
{
    using ErrorScenario = std::tuple<PlayerErrorType, int32_t, std::string>;
    std::vector<ErrorScenario> scenarios = {
        {PlayerErrorType::AUD_DEC_ERR, MSERR_UNSUPPORT_AUD_DEC_TYPE, "AUD_DEC_ERR-"},
        {PlayerErrorType::DRM_ERR, MSERR_DRM_VERIFICATION_FAILED, "DRM_ERR-"},
        {PlayerErrorType::AUD_OUTPUT_ERR, MSERR_AUD_RENDER_FAILED, "AUD_OUTPUT_ERR-"},
        {PlayerErrorType::VID_DEC_ERR, MSERR_EXT_API9_IO, "VID_DEC_ERR-"},
        {PlayerErrorType::VID_DEC_ERR, MSERR_UNSUPPORT_VID_DEC_TYPE, "VID_DEC_ERR-"},
        {PlayerErrorType::VID_DEC_ERR, MSERR_VID_DEC_FAILED, "VID_DEC_ERR-"},
        {PlayerErrorType::DEM_FMT_ERR, MSERR_DEMUXER_FAILED, "DEM_FMT_ERR-"},
        {PlayerErrorType::DEM_FMT_ERR, MSERR_UNSUPPORT_CONTAINER_TYPE, "DEM_FMT_ERR-"},
        {PlayerErrorType::DEM_PARSE_ERR, MSERR_DATA_SOURCE_ERROR_UNKNOWN, "DEM_PARSE_ERR-"},
        {PlayerErrorType::DEM_PARSE_ERR, MSERR_DEMUXER_BUFFER_NO_MEMORY, "DEM_PARSE_ERR-"},
        {PlayerErrorType::AUD_OUTPUT_ERR, MSERR_UNSUPPORT_AUD_SAMPLE_RATE, "AUD_OUTPUT_ERR-"},
        {PlayerErrorType::AUD_OUTPUT_ERR, MSERR_UNSUPPORT_AUD_CHANNEL_NUM, "AUD_OUTPUT_ERR-"},
        {PlayerErrorType::AUD_OUTPUT_ERR, MSERR_UNSUPPORT_AUD_PARAMS, "AUD_OUTPUT_ERR-"},
        {PlayerErrorType::PLAY_ERR, MSERR_SEEK_CONTINUOUS_UNSUPPORTED, "PLAY_ERR-"},
        {PlayerErrorType::PLAY_ERR, MSERR_DATA_SOURCE_IO_ERROR, "PLAY_ERR-"},
        {PlayerErrorType::PLAY_ERR, MSERR_INVALID_VAL, "PLAY_ERR-"},
        {PlayerErrorType::CONTAINER_ERR, MSERR_UNSUPPORT_CONTAINER_TYPE, "CONTAINER_ERR-"},
    };
    int32_t scenarioCount = 0;
    for (const auto& scenario : scenarios) {
        auto serverAccessor = std::make_shared<PlayerServerTestAccessor>();
        ASSERT_NE(serverAccessor, nullptr);
        serverAccessor->Init();
        serverAccessor->InitTaskMgr();
        std::shared_ptr<PlayerServer> server = serverAccessor;
        auto callback = std::make_shared<PlayerCallbackTest>();
        server->SetPlayerCallback(callback);
        auto mockEngine = std::make_unique<PlayerEngineMock>();
        auto mockEnginePtr = mockEngine.get();
        server->playerEngine_ = std::move(mockEngine);
        mockEnginePtr->SetObs(server);
        std::string msg = "test_msg_" + std::to_string(std::get<1>(scenario));
        mockEnginePtr->TriggerError(std::get<0>(scenario), std::get<1>(scenario), msg);
        int retry = 0;
        while (callback->errorCode_.load() != std::get<1>(scenario) && retry++ < 100) {
            usleep(10000);
        }
        EXPECT_EQ(std::get<1>(scenario), callback->errorCode_.load());
        EXPECT_NE(callback->errorMsg_.find(msg), std::string::npos);
        EXPECT_NE(callback->errorMsg_.find(std::get<2>(scenario)), std::string::npos);
        server->Release();
        scenarioCount++;
    }
    EXPECT_EQ(TEST_ERROR_SCENARIO_COUNT, scenarioCount);
}

/**
 * @tc.name  : Test GetSeekableRanges
 * @tc.number: Player_GetSeekableRanges_001
 * @tc.desc  : Test GetSeekableRanges when state is PLAYER_IDLE
 */
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_IDLE;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_IDLE, server_->lastOpStatus_.load());
}
/**

* @tc.name  : Test GetSeekableRanges
* @tc.number: Player_GetSeekableRanges_002
* @tc.desc  : Test GetSeckableRanges when state is PLAYER_INITIALIZED
*/
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_002, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_INITIALIZED;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_INITIALIZED, server_->lastOpStatus_.load());
}
/**

* @tc.name  : Test GetSeekableRanges
* @tc.number: Player_GetSeekableRanges_003
* @tc.desc  : Test GetSeekableRanges when state is PLAYER_STATE_ERROR
*/
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_003, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STATE_ERROR;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_STATE_ERROR, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetSeekableRanges
 * @tc.number: Player_GetSeekableRanges_004
 * @tc.desc  : Test GetSeekableRanges when state is PLAYER_PREPARED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_004, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PREPARED;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_OK, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_PREPARED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetSeekableRanges
 * @tc.number: Player_GetSeekableRanges_005
 * @tc.desc  : Test GetSeekableRanges when state is PLAYER_STARTED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_005, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STARTED;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_OK, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_STARTED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetSeekableRanges
 * @tc.number: Player_GetSeekableRanges_006
 * @tc.desc  : Test GetSeekableRanges when state is PLAYER_PAUSED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_006, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PAUSED;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_OK, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_PAUSED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetSeekableRanges
 * @tc.number: Player_GetSeekableRanges_007
 * @tc.desc  : Test GetSeekableRanges when state is PLAYER_PLAYBACK_COMPLETE
 */
HWTEST_F(PlayerServerUnitTest, Player_GetSeekableRanges_007, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PLAYBACK_COMPLETE;
    std::vector<Plugins::SeekRange> seekableRanges;
    EXPECT_EQ(MSERR_OK, server_->GetSeekableRanges(seekableRanges));
    EXPECT_EQ(PLAYER_PLAYBACK_COMPLETE, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_001
 * @tc.desc  : Test GetLoadedRanges when state is PLAYER_IDLE
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_001, TestSize. Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_IDLE;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_IDLE, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_002
 * @tc.desc  : Test GetLoadedRanges when state is PLAYER_INITIALIZED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_002, TestSize. Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_INITIALIZED;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_INITIALIZED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_003
 * @tc.desc  : Test GetLoadedRanges when state is PLAYER_STATE_ERROR
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_003, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STATE_ERROR;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_STATE_ERROR, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_004
 * @tc.desc  : Test GetLoadedRanges when state is PLAYER_PREPARED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_004, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PREPARED;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_OK, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_PREPARED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_005
 * @tc.desc  : Test GetLoadedRanges when state is PLAYER_STARTED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_005, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_STARTED;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_OK, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_STARTED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_006
 * @tc.desc : Test GetLoadedRanges when state is PLAYER_PAUSED
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_006, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PAUSED;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_OK, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_PAUSED, server_->lastOpStatus_.load());
}

/**
 * @tc.name  : Test GetLoadedRanges
 * @tc.number: Player_GetLoadedRanges_007
 * @tc.desc  : Test GetLoadedRanges when state is PLAYER_PLAYBACK_COMPLETE
 */
HWTEST_F(PlayerServerUnitTest, Player_GetLoadedRanges_007, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    (void)server_->Init();
    server_->lastOpStatus_ = PLAYER_PLAYBACK_COMPLETE;
    std::vector<Plugins::SeekRange> loadedRanges;
    EXPECT_EQ(MSERR_OK, server_->GetLoadedRanges(loadedRanges));
    EXPECT_EQ(PLAYER_PLAYBACK_COMPLETE, server_->lastOpStatus_.load());
}

HWTEST_F(PlayerServerUnitTest, Player_SetSubtitleCbDfxStatus_Register_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->lastOpStatus_ = PLAYER_PREPARED;
    EXPECT_EQ(MSERR_OK, server_->SetSubtitleCbDfxStatus(true));
    EXPECT_EQ(MSERR_OK, server_->SetSubtitleCbDfxStatus(false));
    EXPECT_EQ(PLAYER_PREPARED, server_->lastOpStatus_.load());
}

HWTEST_F(PlayerServerUnitTest, Player_SetSubtitleCbDfxStatus_Unregister_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->lastOpStatus_ = PLAYER_STARTED;
    EXPECT_EQ(MSERR_OK, server_->SetSubtitleCbDfxStatus(false));
    EXPECT_EQ(MSERR_OK, server_->SetSubtitleCbDfxStatus(true));
    EXPECT_EQ(PLAYER_STARTED, server_->lastOpStatus_.load());
}

// ===========================================================================
// Tests for PlayerServer::CheckSupportPlaybackCommand
// ===========================================================================
 
// @tc.name     Test CheckSupportPlaybackCommand with null playerEngine
// @tc.number   Player_CheckSupportPlaybackCommand_001
// @tc.desc     When playerEngine_ is nullptr, returns MSERR_NO_MEMORY.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_001, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->playerEngine_ = nullptr;
    server_->lastOpStatus_ = PLAYER_PREPARED;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_SEEK, support);
    EXPECT_EQ(ret, MSERR_NO_MEMORY);
}
 
// @tc.name     Test CheckSupportPlaybackCommand with invalid state
// @tc.number   Player_CheckSupportPlaybackCommand_002
// @tc.desc     When lastOpStatus_ is PLAYER_IDLE (not in allowed set), returns
//              MSERR_INVALID_OPERATION.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_002, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_IDLE;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_SEEK, support);
    EXPECT_EQ(ret, MSERR_INVALID_OPERATION);
    EXPECT_EQ(PLAYER_IDLE, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand SEEK on live stream
// @tc.number   Player_CheckSupportPlaybackCommand_003
// @tc.desc     SEEK command with isLiveStream true sets support=false, returns MSERR_OK.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_003, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isLiveSeek_ = false;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PREPARED;
    server_->isLiveStream_ = true;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_SEEK, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_NOT_SUPPORTED, support);
    EXPECT_EQ(PLAYER_PREPARED, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand SEEK on non-live stream
// @tc.number   Player_CheckSupportPlaybackCommand_004
// @tc.desc     SEEK command with isLiveStream false sets support=true, returns MSERR_OK.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_004, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_STARTED;
    server_->isLiveStream_ = false;
    bool support = false;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_SEEK, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_SUPPORTED, support);
    EXPECT_EQ(PLAYER_STARTED, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand RATE on live stream
// @tc.number   Player_CheckSupportPlaybackCommand_005
// @tc.desc     RATE command with isLiveStream true sets support=false, returns MSERR_OK.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_005, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isLiveSeek_ = false;
    mockEngine->isDolbyStream_ = false;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PAUSED;
    server_->isLiveStream_ = true;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_RATE, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_NOT_SUPPORTED, support);
    EXPECT_EQ(PLAYER_PAUSED, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand RATE on dolby stream
// @tc.number   Player_CheckSupportPlaybackCommand_006
// @tc.desc     RATE command with isDolbyStream true sets support=false, returns MSERR_OK.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_006, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isDolbyStream_ = true;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PLAYBACK_COMPLETE;
    server_->isLiveStream_ = false;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_RATE, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_NOT_SUPPORTED, support);
    EXPECT_EQ(PLAYER_PLAYBACK_COMPLETE, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand RATE under normal conditions
// @tc.number   Player_CheckSupportPlaybackCommand_007
// @tc.desc     RATE command with no live/dolby sets support=true, returns MSERR_OK.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_007, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isDolbyStream_ = false;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PREPARED;
    server_->isLiveStream_ = false;
    bool support = false;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_RATE, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_SUPPORTED, support);
    EXPECT_EQ(PLAYER_PREPARED, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand with unknown command
// @tc.number   Player_CheckSupportPlaybackCommand_008
// @tc.desc     Unknown command (cast to PlaybackCommand) returns MSERR_INVALID_VAL.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_008, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PREPARED;
    server_->isLiveStream_ = false;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(static_cast<PlaybackCommand>(999), support);
    EXPECT_EQ(ret, MSERR_INVALID_VAL);
    EXPECT_EQ(TEST_COMMAND_NOT_SUPPORTED, support);
}
 
// @tc.name     Test CheckSupportPlaybackCommand RATE live stream with IsLiveSeek true
// @tc.number   Player_CheckSupportPlaybackCommand_009
// @tc.desc     RATE command when isLiveStream_ true but IsLiveSeek true makes isLiveStream
//              false; with dolby also false, support=true.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_009, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isLiveSeek_ = true;
    mockEngine->isDolbyStream_ = false;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PLAYBACK_COMPLETE;
    server_->isLiveStream_ = true;
    bool support = false;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_RATE, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_SUPPORTED, support);
    EXPECT_EQ(PLAYER_PLAYBACK_COMPLETE, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand with PLAYER_STATE_ERROR state
// @tc.number   Player_CheckSupportPlaybackCommand_010
// @tc.desc     PLAYER_STATE_ERROR is not in the allowed state set, returns
//              MSERR_INVALID_OPERATION.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_010, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_STATE_ERROR;
    server_->isLiveStream_ = false;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_SEEK, support);
    EXPECT_EQ(ret, MSERR_INVALID_OPERATION);
    EXPECT_EQ(PLAYER_STATE_ERROR, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand SEEK with IsLiveSeek true on live stream
// @tc.number   Player_CheckSupportPlaybackCommand_011
// @tc.desc     SEEK command when isLiveStream_ true and IsLiveSeek true makes isLiveStream
//              false, so support=true.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_011, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isLiveSeek_ = true;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_PAUSED;
    server_->isLiveStream_ = true;
    bool support = false;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_SEEK, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_SUPPORTED, support);
    EXPECT_EQ(PLAYER_PAUSED, server_->lastOpStatus_.load());
}
 
// @tc.name     Test CheckSupportPlaybackCommand RATE with all restrictions true
// @tc.number   Player_CheckSupportPlaybackCommand_012
// @tc.desc     RATE command when isLiveStream and isDolbyStream all true
//              sets support=false (short-circuit at first condition), returns MSERR_OK.
HWTEST_F(PlayerServerUnitTest, Player_CheckSupportPlaybackCommand_012, TestSize.Level0)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto mockEngine = std::make_unique<PlaybackCmdPlayerEngineMock>();
    mockEngine->isLiveSeek_ = false;
    mockEngine->isDolbyStream_ = true;
    server_->playerEngine_ = std::move(mockEngine);
    server_->lastOpStatus_ = PLAYER_STARTED;
    server_->isLiveStream_ = true;
    bool support = true;
    int32_t ret = server_->CheckSupportPlaybackCommand(PlaybackCommand::PLAYBACK_COMMAND_RATE, support);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(TEST_COMMAND_NOT_SUPPORTED, support);
    EXPECT_EQ(PLAYER_STARTED, server_->lastOpStatus_.load());
}
} // namespace Media
} // namespace OHOS
