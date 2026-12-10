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

#include "player_server_unittest.h"
#include "player_server_state.h"
#include <unistd.h>
#include <chrono>
#include <functional>
#include "media_errors.h"
#include "av_common.h"
#include "meta/format.h"
#include "common_event_support.h"

using namespace std;
using namespace testing::ext;

namespace OHOS {
namespace Media {
namespace {
constexpr int32_t WAIT_TIMEOUT_MS = 3000;
constexpr int32_t WAIT_INTERVAL_US = 10000;
constexpr int32_t US_PER_MS = 1000;
constexpr int64_t TEST_FUTURE_TIME_OFFSET_MS = 10000;
constexpr int32_t TEST_VIDEO_WIDTH = 1920;
constexpr int32_t TEST_VIDEO_HEIGHT = 1080;
constexpr int32_t TEST_ERROR_CODE = 530;
constexpr uint32_t TEST_BITRATE = 4096;
constexpr int32_t TEST_INVALID_EFFECT_MODE = 99;
constexpr int64_t TEST_RANGE_START = 1000;
constexpr int64_t TEST_RANGE_END = 5000;
constexpr int64_t TEST_SEEK_POSITION_MS = 3000;
constexpr int64_t TEST_SEEK_CONTINUOUS_BATCH_NO = 0;

bool WaitForCondition(const std::function<bool()> &condition)
{
    int32_t waitedMs = 0;
    while (waitedMs < WAIT_TIMEOUT_MS) {
        if (condition()) {
            return true;
        }
        usleep(WAIT_INTERVAL_US);
        waitedMs += WAIT_INTERVAL_US / US_PER_MS;
    }
    return condition();
}

class CoveragePlayerEngineMock : public PlayerEngineMock {
public:
    int32_t Play() override
    {
        ++playCalls_;
        return playResult_;
    }
    int32_t Pause(bool isSystemOperation) override
    {
        lastPauseSystemOp_ = isSystemOperation;
        ++pauseCalls_;
        return pauseResult_;
    }
    int32_t Stop() override
    {
        ++stopCalls_;
        return stopResult_;
    }
    int32_t Seek(int64_t mSeconds, PlayerSeekMode mode) override
    {
        ++seekCalls_;
        lastSeekPos_ = mSeconds;
        lastSeekMode_ = mode;
        return seekResult_;
    }
    int32_t SeekContinous(int64_t mSeconds, int64_t batchNo) override
    {
        ++seekContinousCalls_;
        lastSeekContinousPos_ = mSeconds;
        lastSeekContinousBatchNo_ = batchNo;
        return seekContinousResult_;
    }
    int32_t ExitSeekContinous(bool align, int64_t batchNo) override
    {
        ++exitSeekContinousCalls_;
        lastExitAlign_ = align;
        lastExitBatchNo_ = batchNo;
        return exitSeekContinousResult_;
    }
    int32_t PauseDemuxer() override
    {
        ++pauseDemuxerCalls_;
        return pauseDemuxerResult_;
    }
    int32_t ResumeDemuxer() override
    {
        ++resumeDemuxerCalls_;
        return resumeDemuxerResult_;
    }
    int32_t NotifyMemoryExchange(bool status) override
    {
        ++notifyMemoryExchangeCalls_;
        lastNotifyStatus_ = status;
        return notifyMemoryExchangeResult_;
    }
    int32_t SetAudioEffectMode(const int32_t effectMode) override
    {
        ++setEffectModeCalls_;
        lastEffectMode_ = effectMode;
        return setEffectModeResult_;
    }
    int32_t SetPlayRangeWithMode(int64_t start, int64_t end, PlayerSeekMode mode) override
    {
        ++setPlayRangeCalls_;
        lastRangeStart_ = start;
        lastRangeEnd_ = end;
        lastRangeMode_ = mode;
        return setPlayRangeResult_;
    }
    bool IsFlvLive() override
    {
        return isFlvLive_;
    }
    bool IsPauseForTooLong(int64_t pauseTime) override
    {
        ++isPauseForTooLongCalls_;
        lastPauseTime_ = pauseTime;
        return isPauseForTooLong_;
    }
    void DoRestartLiveLink() override
    {
        ++doRestartLiveLinkCalls_;
    }
    int32_t SetPlaybackSpeed(PlaybackRateMode mode) override
    {
        ++setSpeedCalls_;
        lastSpeedMode_ = mode;
        return MSERR_OK;
    }
    int32_t SelectBitRate(uint32_t bitRate, bool isAutoSelect) override
    {
        lastBitRate_ = bitRate;
        lastAutoSelect_ = isAutoSelect;
        ++selectBitRateCalls_;
        return MSERR_OK;
    }
    int32_t SetPCMCallback(const std::shared_ptr<IPCMCallback> &callback) override
    {
        ++setPcmCallbackCalls_;
        return MSERR_OK;
    }
    int32_t SetPCMOutputStatus(bool isEnable) override
    {
        ++setPcmOutputCalls_;
        return MSERR_OK;
    }
    int32_t SetPCMProcessorStatus(bool isEnable) override
    {
        ++setPcmProcessorCalls_;
        return MSERR_OK;
    }
    int32_t SetPCMProcessorMaxLen(int32_t maxProcessedPcmLen) override
    {
        ++setPcmMaxLenCalls_;
        return MSERR_OK;
    }

    int32_t playResult_ = MSERR_OK;
    int32_t pauseResult_ = MSERR_OK;
    int32_t stopResult_ = MSERR_OK;
    int32_t seekResult_ = MSERR_OK;
    int32_t seekContinousResult_ = MSERR_OK;
    int32_t exitSeekContinousResult_ = MSERR_OK;
    int32_t pauseDemuxerResult_ = MSERR_OK;
    int32_t resumeDemuxerResult_ = MSERR_OK;
    int32_t notifyMemoryExchangeResult_ = MSERR_OK;
    int32_t setEffectModeResult_ = MSERR_OK;
    int32_t setPlayRangeResult_ = MSERR_OK;
    bool isFlvLive_ = false;
    bool isPauseForTooLong_ = false;

    std::atomic<int32_t> playCalls_ = 0;
    std::atomic<int32_t> pauseCalls_ = 0;
    int32_t stopCalls_ = 0;
    int32_t seekCalls_ = 0;
    int32_t seekContinousCalls_ = 0;
    int32_t exitSeekContinousCalls_ = 0;
    std::atomic<int32_t> pauseDemuxerCalls_ = 0;
    std::atomic<int32_t> resumeDemuxerCalls_ = 0;
    int32_t notifyMemoryExchangeCalls_ = 0;
    int32_t setEffectModeCalls_ = 0;
    int32_t setPlayRangeCalls_ = 0;
    int32_t isPauseForTooLongCalls_ = 0;
    int32_t doRestartLiveLinkCalls_ = 0;
    int32_t setSpeedCalls_ = 0;
    std::atomic<int32_t> selectBitRateCalls_ = 0;
    int32_t setPcmCallbackCalls_ = 0;
    int32_t setPcmOutputCalls_ = 0;
    int32_t setPcmProcessorCalls_ = 0;
    int32_t setPcmMaxLenCalls_ = 0;

    bool lastPauseSystemOp_ = false;
    int64_t lastSeekPos_ = -1;
    PlayerSeekMode lastSeekMode_ = SEEK_CLOSEST;
    int64_t lastSeekContinousPos_ = -1;
    int64_t lastSeekContinousBatchNo_ = -1;
    bool lastExitAlign_ = false;
    int64_t lastExitBatchNo_ = -1;
    bool lastNotifyStatus_ = false;
    int32_t lastEffectMode_ = -1;
    int64_t lastRangeStart_ = -1;
    int64_t lastRangeEnd_ = -1;
    PlayerSeekMode lastRangeMode_ = SEEK_CLOSEST;
    int64_t lastPauseTime_ = -1;
    PlaybackRateMode lastSpeedMode_ = SPEED_FORWARD_1_00_X;
    uint32_t lastBitRate_ = 0;
    bool lastAutoSelect_ = false;
};
} // namespace

/**
 * @tc.name  : Test BackGroundChangeState
 * @tc.number: Player_BackGroundChangeState_001
 * @tc.desc  : Background pause request from started state succeeds and records flags
 */
HWTEST_F(PlayerServerUnitTest, Player_BackGroundChangeState_001, TestSize.Level1)
{
    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server->playerEngine_ = std::move(engine);
    server->ChangeState(server->playingState_);
    server->lastOpStatus_ = PLAYER_STARTED;

    ASSERT_EQ(MSERR_OK, server->BackGroundChangeState(PLAYER_PAUSED, true));
    EXPECT_EQ(PLAYER_PAUSED, server->backgroundState_);
    EXPECT_TRUE(server->isBackgroundCb_);
    EXPECT_TRUE(server->isBackgroundChanged_);
    EXPECT_EQ(PLAYER_PAUSED, server->lastOpStatus_.load());
    EXPECT_TRUE(WaitForCondition([enginePtr]() { return enginePtr->pauseCalls_.load() == 1; }));
    EXPECT_FALSE(enginePtr->lastPauseSystemOp_);
    server->Release();
}

/**
 * @tc.name  : Test BackGroundChangeState
 * @tc.number: Player_BackGroundChangeState_002
 * @tc.desc  : Background play request from paused state succeeds
 */
HWTEST_F(PlayerServerUnitTest, Player_BackGroundChangeState_002, TestSize.Level1)
{
    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server->playerEngine_ = std::move(engine);
    server->ChangeState(server->pausedState_);
    server->lastOpStatus_ = PLAYER_PAUSED;

    ASSERT_EQ(MSERR_OK, server->BackGroundChangeState(PLAYER_STARTED, false));
    EXPECT_EQ(PLAYER_STARTED, server->backgroundState_);
    EXPECT_FALSE(server->isBackgroundCb_);
    EXPECT_TRUE(server->isBackgroundChanged_);
    EXPECT_EQ(PLAYER_STARTED, server->lastOpStatus_.load());
    EXPECT_TRUE(WaitForCondition([enginePtr]() { return enginePtr->playCalls_.load() == 1; }));
    server->Release();
}

/**
 * @tc.name  : Test BackGroundChangeState
 * @tc.number: Player_BackGroundChangeState_003
 * @tc.desc  : Unsupported state or current player state returns MSERR_INVALID_OPERATION
 */
HWTEST_F(PlayerServerUnitTest, Player_BackGroundChangeState_003, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->lastOpStatus_ = PLAYER_IDLE;
    EXPECT_FALSE(server_->isBackgroundChanged_);

    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->BackGroundChangeState(PLAYER_PAUSED, false));
    EXPECT_TRUE(server_->isBackgroundChanged_);

    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->BackGroundChangeState(PLAYER_IDLE, false));
    EXPECT_EQ(PLAYER_IDLE, server_->backgroundState_);
}

/**
 * @tc.name  : Test GetUserId
 * @tc.number: Player_GetUserId_001
 * @tc.desc  : GetUserId returns the stored user id
 */
HWTEST_F(PlayerServerUnitTest, Player_GetUserId_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->userId_.store(TEST_ERROR_CODE);
    EXPECT_EQ(TEST_ERROR_CODE, server_->GetUserId());
    server_->userId_.store(-1);
    EXPECT_EQ(-1, server_->GetUserId());
}

/**
 * @tc.name  : Test IsBootCompleted
 * @tc.number: Player_IsBootCompleted_001
 * @tc.desc  : IsBootCompleted reflects the stored boot flag
 */
HWTEST_F(PlayerServerUnitTest, Player_IsBootCompleted_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->isBootCompleted_.store(true);
    EXPECT_TRUE(server_->IsBootCompleted());
    server_->isBootCompleted_.store(false);
    EXPECT_FALSE(server_->IsBootCompleted());
}

/**
 * @tc.name  : Test GetCommonEventReceiver
 * @tc.number: Player_GetCommonEventReceiver_001
 * @tc.desc  : GetCommonEventReceiver returns the registered receiver
 */
HWTEST_F(PlayerServerUnitTest, Player_GetCommonEventReceiver_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->commonEventReceiver_ = nullptr;
    EXPECT_EQ(nullptr, server_->GetCommonEventReceiver());
}

/**
 * @tc.name  : Test OnCommonEventReceived
 * @tc.number: Player_OnCommonEventReceived_001
 * @tc.desc  : User background event pauses a started player, unrelated events do nothing
 */
HWTEST_F(PlayerServerUnitTest, Player_OnCommonEventReceived_001, TestSize.Level1)
{
    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    server->playerEngine_ = std::move(engine);
    server->ChangeState(server->playingState_);
    server->lastOpStatus_ = PLAYER_STARTED;

    server->OnCommonEventReceived("usual.event.SCREEN_OFF");
    EXPECT_EQ(PLAYER_STARTED, server->lastOpStatus_.load());

    server->OnCommonEventReceived(EventFwk::CommonEventSupport::COMMON_EVENT_USER_BACKGROUND);
    EXPECT_TRUE(WaitForCondition([&server]() { return server->lastOpStatus_.load() == PLAYER_PAUSED; }));
    server->Release();
}

/**
 * @tc.name  : Test OnBufferingUpdate
 * @tc.number: Player_OnBufferingUpdate_001
 * @tc.desc  : Buffering start request records flv live pause timestamp
 */
HWTEST_F(PlayerServerUnitTest, Player_OnBufferingUpdate_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    engine->isFlvLive_ = true;
    server_->playerEngine_ = std::move(engine);
    server_->pauseTimestamp_ = Plugins::HST_TIME_NONE;

    Format infoBody;
    (void)infoBody.PutIntValue(std::string(PlayerKeys::PLAYER_BUFFERING_START), 1);
    server_->OnBufferingUpdate(INFO_TYPE_BUFFERING_UPDATE, 0, infoBody);
    EXPECT_NE(Plugins::HST_TIME_NONE, server_->pauseTimestamp_);
    int64_t firstTimestamp = server_->pauseTimestamp_;
    server_->OnBufferingUpdate(INFO_TYPE_BUFFERING_UPDATE, 0, infoBody);
    EXPECT_EQ(firstTimestamp, server_->pauseTimestamp_);
}

/**
 * @tc.name  : Test OnBufferingUpdate
 * @tc.number: Player_OnBufferingUpdate_002
 * @tc.desc  : Buffering end or unknown request keeps pause timestamp unchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_OnBufferingUpdate_002, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    engine->isFlvLive_ = true;
    server_->playerEngine_ = std::move(engine);
    server_->pauseTimestamp_ = Plugins::HST_TIME_NONE;

    Format endInfo;
    (void)endInfo.PutIntValue(std::string(PlayerKeys::PLAYER_BUFFERING_END), 1);
    server_->OnBufferingUpdate(INFO_TYPE_BUFFERING_UPDATE, 0, endInfo);
    EXPECT_EQ(Plugins::HST_TIME_NONE, server_->pauseTimestamp_);

    Format emptyInfo;
    server_->OnBufferingUpdate(INFO_TYPE_BUFFERING_UPDATE, 0, emptyInfo);
    EXPECT_EQ(Plugins::HST_TIME_NONE, server_->pauseTimestamp_);
}

/**
 * @tc.name  : Test OnNotifyBufferingStart
 * @tc.number: Player_OnNotifyBufferingStart_001
 * @tc.desc  : Buffering start pauses demuxer and records pause timestamp
 */
HWTEST_F(PlayerServerUnitTest, Player_OnNotifyBufferingStart_001, TestSize.Level1)
{
    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    enginePtr->isFlvLive_ = true;
    server->playerEngine_ = std::move(engine);
    server->ChangeState(server->playingState_);
    server->pauseTimestamp_ = Plugins::HST_TIME_NONE;

    server->OnNotifyBufferingStart();
    EXPECT_NE(Plugins::HST_TIME_NONE, server->pauseTimestamp_);
    EXPECT_TRUE(WaitForCondition([enginePtr]() { return enginePtr->pauseDemuxerCalls_.load() == 1; }));
    server->Release();
}

/**
 * @tc.name  : Test OnNotifyBufferingEnd
 * @tc.number: Player_OnNotifyBufferingEnd_001
 * @tc.desc  : Buffering end resumes demuxer
 */
HWTEST_F(PlayerServerUnitTest, Player_OnNotifyBufferingEnd_001, TestSize.Level1)
{
    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    enginePtr->isFlvLive_ = false;
    server->playerEngine_ = std::move(engine);
    server->ChangeState(server->playingState_);

    server->OnNotifyBufferingEnd();
    EXPECT_TRUE(WaitForCondition([enginePtr]() { return enginePtr->resumeDemuxerCalls_.load() == 1; }));
    server->Release();
}

/**
 * @tc.name  : Test IsAudioPass
 * @tc.number: Player_IsAudioPass_001
 * @tc.desc  : IsAudioPass returns false for null mime or missing passthrough callback
 */
HWTEST_F(PlayerServerUnitTest, Player_IsAudioPass_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    EXPECT_FALSE(server_->IsAudioPass(nullptr));
    EXPECT_FALSE(server_->IsAudioPass("audio/eac3"));
    EXPECT_EQ(nullptr, PlayerServer::GetPassthroughCallbackInstance());
}

/**
 * @tc.name  : Test PrepareInner
 * @tc.number: Player_PrepareInner_001
 * @tc.desc  : PrepareInner rejects releasing or invalid states and prepares in initialized state
 */
HWTEST_F(PlayerServerUnitTest, Player_PrepareInner_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->inReleasing_.store(true);
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->PrepareInner());

    server_->inReleasing_.store(false);
    server_->lastOpStatus_ = PLAYER_IDLE;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->PrepareInner());

    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    server->playerEngine_ = std::move(engine);
    server->ChangeState(server->initializedState_);
    server->lastOpStatus_ = PLAYER_INITIALIZED;
    EXPECT_EQ(MSERR_OK, server->PrepareInner());
    EXPECT_EQ(PLAYER_PREPARED, server->lastOpStatus_.load());
    server->Release();
}

/**
 * @tc.name  : Test CheckState
 * @tc.number: Player_CheckState_001
 * @tc.desc  : CheckState rejects eos or completion in stopped state and error or prepared in idle state
 */
HWTEST_F(PlayerServerUnitTest, Player_CheckState_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());

    server_->ChangeState(server_->stoppedState_);
    EXPECT_FALSE(server_->CheckState(INFO_TYPE_EOS, 0));
    EXPECT_FALSE(server_->CheckState(INFO_TYPE_STATE_CHANGE, PLAYER_PLAYBACK_COMPLETE));
    EXPECT_TRUE(server_->CheckState(INFO_TYPE_STATE_CHANGE, PLAYER_STARTED));

    server_->ChangeState(server_->preparedState_);
    EXPECT_TRUE(server_->CheckState(INFO_TYPE_EOS, 0));

    // A fresh server starts in idle state without entering IdleState::StateEnter,
    // which would call HandleReset and consume playerEngine_.
    std::shared_ptr<PlayerServer> idleServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, idleServer->Init());
    EXPECT_FALSE(idleServer->CheckState(INFO_TYPE_STATE_CHANGE, PLAYER_STATE_ERROR));
    EXPECT_FALSE(idleServer->CheckState(INFO_TYPE_STATE_CHANGE, PLAYER_PREPARED));
    EXPECT_TRUE(idleServer->CheckState(INFO_TYPE_STATE_CHANGE, PLAYER_IDLE));
}

/**
 * @tc.name  : Test GetPlayerErrorTypeStr
 * @tc.number: Player_GetPlayerErrorTypeStr_001
 * @tc.desc  : GetPlayerErrorTypeStr maps known error types and returns empty for unknown ones
 */
HWTEST_F(PlayerServerUnitTest, Player_GetPlayerErrorTypeStr_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    EXPECT_EQ("AUD_DEC_ERR-", server_->GetPlayerErrorTypeStr(PlayerErrorType::AUD_DEC_ERR));
    EXPECT_EQ("VID_DEC_ERR-", server_->GetPlayerErrorTypeStr(PlayerErrorType::VID_DEC_ERR));
    EXPECT_EQ("DRM_ERR-", server_->GetPlayerErrorTypeStr(PlayerErrorType::DRM_ERR));
    EXPECT_EQ("VPE_ERR-", server_->GetPlayerErrorTypeStr(PlayerErrorType::VPE_ERR));
    EXPECT_EQ("", server_->GetPlayerErrorTypeStr(static_cast<PlayerErrorType>(999)));
}

/**
 * @tc.name  : Test OnErrorCb
 * @tc.number: Player_OnErrorCb_001
 * @tc.desc  : OnErrorCb records last error message and only notifies callback once
 */
HWTEST_F(PlayerServerUnitTest, Player_OnErrorCb_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto callback = std::make_shared<PlayerCallbackTest>();
    ASSERT_EQ(MSERR_OK, server_->SetPlayerCallback(callback));

    server_->OnErrorCb(TEST_ERROR_CODE, "coverage-msg");
    EXPECT_EQ("coverage-msg", server_->lastErrMsg_);
    EXPECT_EQ(TEST_ERROR_CODE, callback->errorCode_.load());
    EXPECT_TRUE(server_->errorCbOnce_);

    server_->OnErrorCb(TEST_ERROR_CODE + 1, "second-msg");
    EXPECT_EQ(TEST_ERROR_CODE, callback->errorCode_.load());
    EXPECT_EQ("second-msg", server_->lastErrMsg_);
}

/**
 * @tc.name  : Test FormatToString
 * @tc.number: Player_FormatToString_001
 * @tc.desc  : FormatToString appends stringified formats with newlines
 */
HWTEST_F(PlayerServerUnitTest, Player_FormatToString_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    Format video1;
    (void)video1.PutIntValue("width", TEST_VIDEO_WIDTH);
    Format video2;
    (void)video2.PutIntValue("height", TEST_VIDEO_HEIGHT);
    std::vector<Format> videoTrack = {video1, video2};

    std::string dumpString;
    server_->FormatToString(dumpString, videoTrack);
    std::string expected = video1.Stringify() + "\n" + video2.Stringify() + "\n";
    EXPECT_EQ(expected, dumpString);
}

/**
 * @tc.name  : Test OnInfoNoChangeStatus
 * @tc.number: Player_OnInfoNoChangeStatus_001
 * @tc.desc  : OnInfoNoChangeStatus forwards info to callback and tolerates null callback
 */
HWTEST_F(PlayerServerUnitTest, Player_OnInfoNoChangeStatus_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> noCbServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, noCbServer->Init());
    Format infoBody;
    noCbServer->OnInfoNoChangeStatus(INFO_TYPE_ERROR_MSG, 0, infoBody);

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto callback = std::make_shared<PlayerCallbackTest>();
    ASSERT_EQ(MSERR_OK, server_->SetPlayerCallback(callback));
    EXPECT_FALSE(callback->errInfo_);
    server_->OnInfoNoChangeStatus(INFO_TYPE_ERROR_MSG, 0, infoBody);
    EXPECT_TRUE(callback->errInfo_);
}

/**
 * @tc.name  : Test IsValidSeekMode
 * @tc.number: Player_IsValidSeekMode_001
 * @tc.desc  : IsValidSeekMode accepts all defined modes and rejects unknown values
 */
HWTEST_F(PlayerServerUnitTest, Player_IsValidSeekMode_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    EXPECT_TRUE(server_->IsValidSeekMode(SEEK_PREVIOUS_SYNC));
    EXPECT_TRUE(server_->IsValidSeekMode(SEEK_NEXT_SYNC));
    EXPECT_TRUE(server_->IsValidSeekMode(SEEK_CLOSEST_SYNC));
    EXPECT_TRUE(server_->IsValidSeekMode(SEEK_CLOSEST));
    EXPECT_TRUE(server_->IsValidSeekMode(SEEK_CONTINOUS));
    EXPECT_FALSE(server_->IsValidSeekMode(static_cast<PlayerSeekMode>(100)));
}

/**
 * @tc.name  : Test IsEngineStarted
 * @tc.number: Player_IsEngineStarted_001
 * @tc.desc  : IsEngineStarted requires engine and an engine-started state
 */
HWTEST_F(PlayerServerUnitTest, Player_IsEngineStarted_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->ChangeState(server_->preparedState_);
    EXPECT_FALSE(server_->IsEngineStarted());

    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    server_->playerEngine_ = std::move(engine);
    EXPECT_TRUE(server_->IsEngineStarted());

    // Switch to initializedState_ instead of idleState_: entering idle would call
    // HandleReset, which detaches the engine to a background thread.
    server_->ChangeState(server_->initializedState_);
    EXPECT_FALSE(server_->IsEngineStarted());
}

/**
 * @tc.name  : Test ClearConfigInfo
 * @tc.number: Player_ClearConfigInfo_001
 * @tc.desc  : ClearConfigInfo restores config fields to defaults
 */
HWTEST_F(PlayerServerUnitTest, Player_ClearConfigInfo_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->config_.looping = true;
    server_->config_.leftVolume = 0.5f;
    server_->config_.rightVolume = 0.5f;
    server_->config_.speedMode = SPEED_FORWARD_2_00_X;
    server_->config_.url = "http://example.com/test.mp4";

    server_->ClearConfigInfo();
    EXPECT_FALSE(server_->config_.looping.load());
    EXPECT_FLOAT_EQ(2.0f, server_->config_.leftVolume);
    EXPECT_FLOAT_EQ(2.0f, server_->config_.rightVolume);
    EXPECT_EQ(SPEED_FORWARD_1_00_X, server_->config_.speedMode);
    EXPECT_TRUE(server_->config_.url.empty());
}

/**
 * @tc.name  : Test ExitSeekContinous
 * @tc.number: Player_ExitSeekContinous_001
 * @tc.desc  : ExitSeekContinous is a no-op outside continuous seek and requires engine inside it
 */
HWTEST_F(PlayerServerUnitTest, Player_ExitSeekContinous_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> idleServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, idleServer->Init());
    idleServer->isInSeekContinous_.store(false);
    EXPECT_EQ(MSERR_OK, idleServer->ExitSeekContinous(true));

    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    nullEngineServer->isInSeekContinous_.store(true);
    EXPECT_EQ(MSERR_NO_MEMORY, nullEngineServer->ExitSeekContinous(true));

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    int64_t batchNoBefore = server_->seekContinousBatchNo_.load();
    server_->isInSeekContinous_.store(true);
    EXPECT_EQ(MSERR_OK, server_->ExitSeekContinous(true));
    EXPECT_EQ(1, enginePtr->exitSeekContinousCalls_);
    EXPECT_TRUE(enginePtr->lastExitAlign_);
    EXPECT_EQ(batchNoBefore + 1, enginePtr->lastExitBatchNo_);
    EXPECT_FALSE(server_->isInSeekContinous_.load());
}

/**
 * @tc.name  : Test HandleLiteFreeze
 * @tc.number: Player_HandleLiteFreeze_001
 * @tc.desc  : HandleLiteFreeze notifies memory exchange once until already exchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleLiteFreeze_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);

    server_->isMemoryExchanged_ = true;
    EXPECT_EQ(MSERR_OK, server_->HandleLiteFreeze());
    EXPECT_EQ(0, enginePtr->notifyMemoryExchangeCalls_);

    server_->isMemoryExchanged_ = false;
    EXPECT_EQ(MSERR_OK, server_->HandleLiteFreeze());
    EXPECT_EQ(1, enginePtr->notifyMemoryExchangeCalls_);
    EXPECT_TRUE(enginePtr->lastNotifyStatus_);
    EXPECT_TRUE(server_->isMemoryExchanged_);
}

/**
 * @tc.name  : Test HandleLiteUnFreeze
 * @tc.number: Player_HandleLiteUnFreeze_001
 * @tc.desc  : HandleLiteUnFreeze notifies memory exchange only when already exchanged
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleLiteUnFreeze_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);

    server_->isMemoryExchanged_ = false;
    EXPECT_EQ(MSERR_OK, server_->HandleLiteUnFreeze());
    EXPECT_EQ(0, enginePtr->notifyMemoryExchangeCalls_);

    server_->isMemoryExchanged_ = true;
    EXPECT_EQ(MSERR_OK, server_->HandleLiteUnFreeze());
    EXPECT_EQ(1, enginePtr->notifyMemoryExchangeCalls_);
    EXPECT_FALSE(enginePtr->lastNotifyStatus_);
    EXPECT_FALSE(server_->isMemoryExchanged_);
}

/**
 * @tc.name  : Test HandlePauseDemuxer
 * @tc.number: Player_HandlePauseDemuxer_001
 * @tc.desc  : HandlePauseDemuxer fails without engine and delegates to engine otherwise
 */
HWTEST_F(PlayerServerUnitTest, Player_HandlePauseDemuxer_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    EXPECT_EQ(MSERR_INVALID_OPERATION, nullEngineServer->HandlePauseDemuxer());

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandlePauseDemuxer());
    EXPECT_EQ(1, enginePtr->pauseDemuxerCalls_);
}

/**
 * @tc.name  : Test HandleResumeDemuxer
 * @tc.number: Player_HandleResumeDemuxer_001
 * @tc.desc  : HandleResumeDemuxer fails without engine and delegates to engine otherwise
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleResumeDemuxer_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    EXPECT_EQ(MSERR_INVALID_OPERATION, nullEngineServer->HandleResumeDemuxer());

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    enginePtr->isFlvLive_ = false;
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandleResumeDemuxer());
    EXPECT_EQ(1, enginePtr->resumeDemuxerCalls_);
}

/**
 * @tc.name  : Test PreparedHandleEos
 * @tc.number: Player_PreparedHandleEos_001
 * @tc.desc  : PreparedHandleEos completes playback only when not looping
 */
HWTEST_F(PlayerServerUnitTest, Player_PreparedHandleEos_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->config_.looping = false;
    server_->lastOpStatus_ = PLAYER_STARTED;
    server_->PreparedHandleEos();
    EXPECT_EQ(PLAYER_PLAYBACK_COMPLETE, server_->lastOpStatus_.load());
    EXPECT_EQ(server_->playbackCompletedState_, server_->GetCurrState());

    std::shared_ptr<PlayerServer> loopServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, loopServer->Init());
    loopServer->config_.looping = true;
    loopServer->lastOpStatus_ = PLAYER_STARTED;
    loopServer->PreparedHandleEos();
    EXPECT_EQ(PLAYER_STARTED, loopServer->lastOpStatus_.load());
    EXPECT_NE(loopServer->playbackCompletedState_, loopServer->GetCurrState());
}

/**
 * @tc.name  : Test UpdateFlvLivePauseTime
 * @tc.number: Player_UpdateFlvLivePauseTime_001
 * @tc.desc  : UpdateFlvLivePauseTime records timestamp once for flv live engine
 */
HWTEST_F(PlayerServerUnitTest, Player_UpdateFlvLivePauseTime_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    nullEngineServer->pauseTimestamp_ = Plugins::HST_TIME_NONE;
    nullEngineServer->UpdateFlvLivePauseTime();
    EXPECT_EQ(Plugins::HST_TIME_NONE, nullEngineServer->pauseTimestamp_);

    std::shared_ptr<PlayerServer> notLiveServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, notLiveServer->Init());
    auto notLiveEngine = std::make_unique<CoveragePlayerEngineMock>();
    notLiveEngine->isFlvLive_ = false;
    notLiveServer->playerEngine_ = std::move(notLiveEngine);
    notLiveServer->pauseTimestamp_ = Plugins::HST_TIME_NONE;
    notLiveServer->UpdateFlvLivePauseTime();
    EXPECT_EQ(Plugins::HST_TIME_NONE, notLiveServer->pauseTimestamp_);

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    engine->isFlvLive_ = true;
    server_->playerEngine_ = std::move(engine);
    server_->pauseTimestamp_ = Plugins::HST_TIME_NONE;
    server_->UpdateFlvLivePauseTime();
    EXPECT_NE(Plugins::HST_TIME_NONE, server_->pauseTimestamp_);
    int64_t firstTimestamp = server_->pauseTimestamp_;
    server_->UpdateFlvLivePauseTime();
    EXPECT_EQ(firstTimestamp, server_->pauseTimestamp_);
}

/**
 * @tc.name  : Test TryFlvLiveRestartLink
 * @tc.number: Player_TryFlvLiveRestartLink_001
 * @tc.desc  : TryFlvLiveRestartLink checks pause duration only with recorded timestamp
 */
HWTEST_F(PlayerServerUnitTest, Player_TryFlvLiveRestartLink_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    nullEngineServer->TryFlvLiveRestartLink();

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    enginePtr->isFlvLive_ = true;
    enginePtr->isPauseForTooLong_ = false;
    server_->playerEngine_ = std::move(engine);

    server_->pauseTimestamp_ = Plugins::HST_TIME_NONE;
    server_->TryFlvLiveRestartLink();
    EXPECT_EQ(0, enginePtr->isPauseForTooLongCalls_);

    server_->pauseTimestamp_ = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    server_->TryFlvLiveRestartLink();
    EXPECT_EQ(1, enginePtr->isPauseForTooLongCalls_);
    EXPECT_EQ(Plugins::HST_TIME_NONE, server_->pauseTimestamp_);
    EXPECT_EQ(0, enginePtr->doRestartLiveLinkCalls_);
}

/**
 * @tc.name  : Test HandleFlvLiveRestartLink
 * @tc.number: Player_HandleFlvLiveRestartLink_001
 * @tc.desc  : HandleFlvLiveRestartLink restarts live link and resets speed state
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleFlvLiveRestartLink_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    server_->sumPauseTime_ = 500;
    server_->pauseTimestamp_ = 123;
    server_->isXSpeedPlay_ = true;

    server_->HandleFlvLiveRestartLink();
    EXPECT_EQ(1, enginePtr->doRestartLiveLinkCalls_);
    EXPECT_EQ(1, enginePtr->setSpeedCalls_);
    EXPECT_EQ(SPEED_FORWARD_1_00_X, enginePtr->lastSpeedMode_);
    EXPECT_FALSE(server_->isXSpeedPlay_);
    EXPECT_EQ(0, server_->sumPauseTime_);
    EXPECT_EQ(Plugins::HST_TIME_NONE, server_->pauseTimestamp_);
}

/**
 * @tc.name  : Test SetAudioEffectMode
 * @tc.number: Player_SetAudioEffectMode_001
 * @tc.desc  : SetAudioEffectMode validates state, engine and mode then applies to engine
 */
HWTEST_F(PlayerServerUnitTest, Player_SetAudioEffectMode_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> idleServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, idleServer->Init());
    idleServer->lastOpStatus_ = PLAYER_IDLE;
    EXPECT_EQ(MSERR_INVALID_OPERATION, idleServer->SetAudioEffectMode(
        OHOS::AudioStandard::AudioEffectMode::EFFECT_NONE));

    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    nullEngineServer->lastOpStatus_ = PLAYER_PREPARED;
    EXPECT_EQ(MSERR_NO_MEMORY, nullEngineServer->SetAudioEffectMode(
        OHOS::AudioStandard::AudioEffectMode::EFFECT_NONE));

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    server_->lastOpStatus_ = PLAYER_PREPARED;
    EXPECT_EQ(MSERR_INVALID_VAL, server_->SetAudioEffectMode(TEST_INVALID_EFFECT_MODE));
    EXPECT_EQ(0, enginePtr->setEffectModeCalls_);

    EXPECT_EQ(MSERR_OK, server_->SetAudioEffectMode(OHOS::AudioStandard::AudioEffectMode::EFFECT_NONE));
    EXPECT_EQ(1, enginePtr->setEffectModeCalls_);
    EXPECT_EQ(static_cast<int32_t>(OHOS::AudioStandard::AudioEffectMode::EFFECT_NONE), enginePtr->lastEffectMode_);
    EXPECT_EQ(static_cast<int32_t>(OHOS::AudioStandard::AudioEffectMode::EFFECT_NONE), server_->config_.effectMode);
}

/**
 * @tc.name  : Test HandleSetPlayRange
 * @tc.number: Player_HandleSetPlayRange_001
 * @tc.desc  : HandleSetPlayRange requires engine and forwards range parameters
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleSetPlayRange_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    EXPECT_EQ(MSERR_INVALID_OPERATION, nullEngineServer->HandleSetPlayRange(
        TEST_RANGE_START, TEST_RANGE_END, SEEK_CLOSEST));

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandleSetPlayRange(TEST_RANGE_START, TEST_RANGE_END, SEEK_CLOSEST));
    EXPECT_EQ(1, enginePtr->setPlayRangeCalls_);
    EXPECT_EQ(TEST_RANGE_START, enginePtr->lastRangeStart_);
    EXPECT_EQ(TEST_RANGE_END, enginePtr->lastRangeEnd_);
    EXPECT_EQ(SEEK_CLOSEST, enginePtr->lastRangeMode_);

    enginePtr->setPlayRangeResult_ = MSERR_UNKNOWN;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->HandleSetPlayRange(
        TEST_RANGE_START, TEST_RANGE_END, SEEK_CLOSEST));
}

/**
 * @tc.name  : Test CalculatePauseTime
 * @tc.number: Player_CalculatePauseTime_001
 * @tc.desc  : CalculatePauseTime returns elapsed or zero for future timestamps
 */
HWTEST_F(PlayerServerUnitTest, Player_CalculatePauseTime_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    server_->pauseTimestamp_ = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    EXPECT_GE(server_->CalculatePauseTime(), 0);
    server_->pauseTimestamp_ = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count() + TEST_FUTURE_TIME_OFFSET_MS;
    EXPECT_EQ(0, server_->CalculatePauseTime());
}

/**
 * @tc.name  : Test InitPcmCallback
 * @tc.number: Player_InitPcmCallback_001
 * @tc.desc  : InitPcmCallback requires engine and applies all pcm settings to engine
 */
HWTEST_F(PlayerServerUnitTest, Player_InitPcmCallback_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    nullEngineServer->InitPcmCallback();

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    server_->InitPcmCallback();
    EXPECT_EQ(1, enginePtr->setPcmCallbackCalls_);
    EXPECT_EQ(1, enginePtr->setPcmOutputCalls_);
    EXPECT_EQ(1, enginePtr->setPcmProcessorCalls_);
    EXPECT_EQ(1, enginePtr->setPcmMaxLenCalls_);
}

/**
 * @tc.name  : Test OnFlvAutoSelectBitRate
 * @tc.number: Player_OnFlvAutoSelectBitRate_001
 * @tc.desc  : OnFlvAutoSelectBitRate requires engine and auto-selects bitrate
 */
HWTEST_F(PlayerServerUnitTest, Player_OnFlvAutoSelectBitRate_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    nullEngineServer->OnFlvAutoSelectBitRate(TEST_BITRATE);

    auto server = std::make_shared<PlayerServerTestAccessor>();
    ASSERT_EQ(MSERR_OK, server->Init());
    ASSERT_EQ(MSERR_OK, server->InitTaskMgr());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server->playerEngine_ = std::move(engine);
    server->OnFlvAutoSelectBitRate(TEST_BITRATE);
    EXPECT_TRUE(WaitForCondition([enginePtr]() { return enginePtr->selectBitRateCalls_.load() == 1; }));
    EXPECT_EQ(TEST_BITRATE, enginePtr->lastBitRate_);
    EXPECT_TRUE(enginePtr->lastAutoSelect_);
    server->Release();
}

/**
 * @tc.name  : Test HandlePlay
 * @tc.number: Player_HandlePlay_001
 * @tc.desc  : HandlePlay delegates to engine and fails when engine play fails
 */
HWTEST_F(PlayerServerUnitTest, Player_HandlePlay_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    enginePtr->isFlvLive_ = false;
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandlePlay());
    EXPECT_EQ(1, enginePtr->playCalls_.load());

    enginePtr->playResult_ = MSERR_UNKNOWN;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->HandlePlay());
    EXPECT_EQ(2, enginePtr->playCalls_.load());
}

/**
 * @tc.name  : Test HandlePause
 * @tc.number: Player_HandlePause_001
 * @tc.desc  : HandlePause requires engine and fails when engine pause fails
 */
HWTEST_F(PlayerServerUnitTest, Player_HandlePause_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> nullEngineServer = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, nullEngineServer->Init());
    EXPECT_EQ(MSERR_INVALID_OPERATION, nullEngineServer->HandlePause(false));

    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    enginePtr->isFlvLive_ = false;
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandlePause(false));
    EXPECT_EQ(1, enginePtr->pauseCalls_.load());
    EXPECT_FALSE(enginePtr->lastPauseSystemOp_);

    enginePtr->pauseResult_ = MSERR_UNKNOWN;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->HandlePause(true));
    EXPECT_EQ(2, enginePtr->pauseCalls_.load());
    EXPECT_TRUE(enginePtr->lastPauseSystemOp_);
}

/**
 * @tc.name  : Test HandleStop
 * @tc.number: Player_HandleStop_001
 * @tc.desc  : HandleStop delegates to engine and fails when engine stop fails
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleStop_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandleStop());
    EXPECT_EQ(1, enginePtr->stopCalls_);

    enginePtr->stopResult_ = MSERR_UNKNOWN;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->HandleStop());
    EXPECT_EQ(2, enginePtr->stopCalls_);
}

/**
 * @tc.name  : Test HandleSeek
 * @tc.number: Player_HandleSeek_001
 * @tc.desc  : HandleSeek forwards position and mode and fails when engine seek fails
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleSeek_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandleSeek(TEST_SEEK_POSITION_MS, SEEK_CLOSEST));
    EXPECT_EQ(1, enginePtr->seekCalls_);
    EXPECT_EQ(TEST_SEEK_POSITION_MS, enginePtr->lastSeekPos_);
    EXPECT_EQ(SEEK_CLOSEST, enginePtr->lastSeekMode_);

    enginePtr->seekResult_ = MSERR_UNKNOWN;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->HandleSeek(TEST_SEEK_POSITION_MS, SEEK_CLOSEST));
    EXPECT_EQ(2, enginePtr->seekCalls_);
}

/**
 * @tc.name  : Test HandleSeekContinous
 * @tc.number: Player_HandleSeekContinous_001
 * @tc.desc  : HandleSeekContinous forwards position and batch number to engine
 */
HWTEST_F(PlayerServerUnitTest, Player_HandleSeekContinous_001, TestSize.Level1)
{
    std::shared_ptr<PlayerServer> server_ = std::make_shared<PlayerServer>();
    ASSERT_EQ(MSERR_OK, server_->Init());
    auto engine = std::make_unique<CoveragePlayerEngineMock>();
    auto enginePtr = engine.get();
    server_->playerEngine_ = std::move(engine);
    EXPECT_EQ(MSERR_OK, server_->HandleSeekContinous(TEST_SEEK_POSITION_MS, TEST_SEEK_CONTINUOUS_BATCH_NO));
    EXPECT_EQ(1, enginePtr->seekContinousCalls_);
    EXPECT_EQ(TEST_SEEK_POSITION_MS, enginePtr->lastSeekContinousPos_);
    EXPECT_EQ(TEST_SEEK_CONTINUOUS_BATCH_NO, enginePtr->lastSeekContinousBatchNo_);

    enginePtr->seekContinousResult_ = MSERR_UNKNOWN;
    EXPECT_EQ(MSERR_INVALID_OPERATION, server_->HandleSeekContinous(
        TEST_SEEK_POSITION_MS, TEST_SEEK_CONTINUOUS_BATCH_NO));
    EXPECT_EQ(2, enginePtr->seekContinousCalls_);
}
} // namespace Media
} // namespace OHOS
