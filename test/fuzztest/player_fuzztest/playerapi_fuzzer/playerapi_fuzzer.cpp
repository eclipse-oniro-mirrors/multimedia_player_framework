/*
 * Copyright (c) 2024 Huawei Device Co., Ltd.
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

#include "playerapi_fuzzer.h"
#include <iostream>
#include <unistd.h>
#include "stub_common.h"
#include "media_server.h"
#include "media_parcel.h"
#include "i_standard_player_service.h"
#include <fcntl.h>
#include "i_standard_player_listener.h"
#include "player.h"
#include "meta/media_types.h"
#include "common/media_core.h"
#include "fuzzer/FuzzedDataProvider.h"

using namespace std;
using namespace OHOS;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
const char *DATA_PATH = "/data/test/fuzz_create.mp4";
const int32_t SYSTEM_ABILITY_ID = 3002;
const bool RUN_ON_CREATE = false;
const int32_t PLAY_TIME_1_SEC = 1;
constexpr uint32_t MILLISECOND_TO_MICROSECOND = 1000;
const int NUMBER_4 = 4;
int32_t g_duration = 0;

PlayerApiFuzzer::PlayerApiFuzzer()
{
}

PlayerApiFuzzer::~PlayerApiFuzzer()
{
}

namespace {
AVPlayTrackSelectionFilter BuildTrackFilter(uint8_t *data, size_t size)
{
    FuzzedDataProvider fdpTrack(data, size);
    AVPlayTrackSelectionFilter trackFilter;
    trackFilter.maxVideoBitrate = fdpTrack.ConsumeIntegral<int32_t>();
    trackFilter.minVideoBitrate = fdpTrack.ConsumeIntegral<int32_t>();
    trackFilter.maxVideoFrameRate = fdpTrack.ConsumeIntegral<int32_t>();
    trackFilter.minVideoFrameRate = fdpTrack.ConsumeIntegral<int32_t>();
    trackFilter.maxVideoResolution = std::make_pair(fdpTrack.ConsumeIntegral<int32_t>(),
        fdpTrack.ConsumeIntegral<int32_t>());
    trackFilter.minVideoResolution = std::make_pair(fdpTrack.ConsumeIntegral<int32_t>(),
        fdpTrack.ConsumeIntegral<int32_t>());
    trackFilter.maxAudioBitrate = fdpTrack.ConsumeIntegral<int32_t>();
    trackFilter.minAudioBitrate = fdpTrack.ConsumeIntegral<int32_t>();
    trackFilter.maxAudioChannels = fdpTrack.ConsumeIntegral<int32_t>();

    auto appendStrings = [&fdpTrack](std::vector<std::string> &out, size_t maxCount) {
        uint32_t count = fdpTrack.ConsumeIntegralInRange<uint32_t>(0, static_cast<uint32_t>(maxCount));
        for (uint32_t i = 0; i < count; i++) {
            out.emplace_back(fdpTrack.ConsumeRandomLengthString(16));
        }
    };

    appendStrings(trackFilter.preferredVideoMimeTypes, NUMBER_4);
    appendStrings(trackFilter.preferredAudioMimeTypes, NUMBER_4);
    appendStrings(trackFilter.preferredAudioLanguages, NUMBER_4);
    appendStrings(trackFilter.preferredSubtitleLanguages, NUMBER_4);
    return trackFilter;
}

bool ConfigurePlayer(const sptr<IRemoteStub<IStandardPlayerService>> &playerStub, int32_t fd, size_t size)
{
    playerStub->SetSource(fd, 0, size);
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->SetRenderFirstFrame(false);
    AVPlayStrategy playbackStrategy = {.mutedMediaType = OHOS::Media::MediaType::MEDIA_TYPE_AUD};
    playerStub->SetPlaybackStrategy(playbackStrategy);
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    return true;
}

bool RunPlaybackFlow(const sptr<IRemoteStub<IStandardPlayerService>> &playerStub, uint8_t *data, size_t size)
{
    FuzzedDataProvider fdp(data, size);
    AVPlayTrackSelectionFilter trackFilter = BuildTrackFilter(data, size);
    playerStub->SetTrackSelectionFilter(trackFilter);
    AVPlayTrackSelectionFilter outFilter;
    playerStub->GetTrackSelectionFilter(outFilter);
    playerStub->Prepare();
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->SelectBitRate(0);
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->SetVolume(fdp.ConsumeFloatingPoint<float>(), fdp.ConsumeFloatingPoint<float>());
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->SetPlaybackSpeed(SPEED_FORWARD_0_50_X);
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->GetDuration(g_duration);
    if (g_duration == 0) {
        playerStub->Release();
        usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
        return false;
    }
    playerStub->SetPlayRange(0, g_duration);
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->SetMediaMuted(OHOS::Media::MediaType::MEDIA_TYPE_AUD, fdp.ConsumeBool());
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    PlayerApiFuzzer().SelectTrack(playerStub);
    int seekTime = static_cast<uint32_t>(fdp.ConsumeIntegral<int32_t>()) % g_duration;
    playerStub->Seek(seekTime, SEEK_NEXT_SYNC);
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->Play();
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->Pause();
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->Play();
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->SetLooping(fdp.ConsumeBool());
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->Stop();
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    playerStub->Release();
    usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
    return true;
}
}

void PlayerApiFuzzer::SelectTrack(const sptr<IRemoteStub<IStandardPlayerService>> &playerStub)
{
    std::vector<Format> audioTrack;
    std::vector<int32_t> audioTrackIds;
    int32_t currentAudioTrackIndex = -1;
    playerStub->GetAudioTrackInfo(audioTrack);
    playerStub->GetCurrentTrack(MediaType::MEDIA_TYPE_AUD, currentAudioTrackIndex);
    for (Format audioTrackFormat: audioTrack) {
        int32_t trackIndex = -1;
        audioTrackFormat.GetIntValue("track_index", trackIndex);
        audioTrackIds.push_back(trackIndex);
    }
    for (int32_t trackIndex: audioTrackIds) {
        if (trackIndex != currentAudioTrackIndex) {
            playerStub->SelectTrack(trackIndex, PlayerSwitchMode::SWITCH_SMOOTH);
            playerStub->GetCurrentTrack(MediaType::MEDIA_TYPE_AUD, currentAudioTrackIndex);
            usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
            playerStub->DeselectTrack(currentAudioTrackIndex);
            playerStub->GetCurrentTrack(MediaType::MEDIA_TYPE_AUD, currentAudioTrackIndex);
            usleep(PLAY_TIME_1_SEC * MILLISECOND_TO_MICROSECOND);
        }
    }
    return;
}

sptr<IRemoteStub<IStandardPlayerService>> PlayerApiFuzzer::GetPlayStub()
{
    std::shared_ptr<MediaServer> mediaServer =
        std::make_shared<MediaServer>(SYSTEM_ABILITY_ID, RUN_ON_CREATE);
    sptr<IRemoteObject> listener = new(std::nothrow) MediaListenerStubFuzzer();
    sptr<IRemoteObject> player = mediaServer->GetSubSystemAbility(
        IStandardMediaService::MediaSystemAbility::MEDIA_PLAYER, listener);
    if (player == nullptr) {
        return nullptr;
    }
    sptr<IRemoteStub<IStandardPlayerService>> playerStub = iface_cast<IRemoteStub<IStandardPlayerService>>(player);
    return playerStub;
}

bool PlayerApiFuzzer::RunFuzz(uint8_t *data, size_t size)
{
    int32_t fd = open(DATA_PATH, O_RDONLY);
    sptr<IRemoteStub<IStandardPlayerService>> playerStub = GetPlayStub();
    if (playerStub == nullptr) {
        close(fd);
        return false;
    }
    ConfigurePlayer(playerStub, fd, size);
    bool result = RunPlaybackFlow(playerStub, data, size);
    close(fd);
    return result;
}
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(uint8_t* data, size_t size)
{
    if (size < sizeof(int64_t)) {
        return false;
    }
    int32_t fd = open(DATA_PATH, O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);
    if (fd < 0) {
        return false;
    }
    int len = write(fd, data, size);
    if (len <= 0) {
        close(fd);
        return false;
    }
    close(fd);
    PlayerApiFuzzer player;
    player.RunFuzz(data, size);
    unlink(DATA_PATH);
    return 0;
}

