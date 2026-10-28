/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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
#ifndef MOCK_I_LPP_AUDIO_STREAMER_SERVICE_H
#define MOCK_I_LPP_AUDIO_STREAMER_SERVICE_H

#include <gmock/gmock.h>
#include <string>
#include "i_lpp_audio_streamer_service.h"

namespace OHOS {
namespace Media {
class MockILppAudioStreamerService : public ILppAudioStreamerService {
public:
    MOCK_METHOD(int32_t, Init, (const std::string &mime), ());
    MOCK_METHOD(int32_t, SetParameter, (const Format &param), ());
    MOCK_METHOD(int32_t, GetParameter, (Format &param), ());
    MOCK_METHOD(int32_t, Configure, (const Format &param), ());
    MOCK_METHOD(int32_t, Prepare, (), ());
    MOCK_METHOD(int32_t, Start, (), ());
    MOCK_METHOD(int32_t, Pause, (), ());
    MOCK_METHOD(int32_t, Resume, (), ());
    MOCK_METHOD(int32_t, Flush, (), ());
    MOCK_METHOD(int32_t, Stop, (), ());
    MOCK_METHOD(int32_t, Reset, (), ());
    MOCK_METHOD(int32_t, Release, (), ());
    MOCK_METHOD(int32_t, SetVolume, (float volume), ());
    MOCK_METHOD(int32_t, SetLoudnessGain, (const float loudnessGain), ());
    MOCK_METHOD(int32_t, SetPlaybackSpeed, (float speed), ());
    MOCK_METHOD(int32_t, ReturnFrames, (sptr<LppDataPacket> framePacket), ());
    MOCK_METHOD(int32_t, RegisterCallback, (), ());
    MOCK_METHOD(int32_t, SetLppAudioStreamerCallback, (const std::shared_ptr<AudioStreamerCallback> &callback), ());
    MOCK_METHOD(int32_t, SetLppVideoStreamerId, (const std::string videoStreamId), ());
    MOCK_METHOD(std::string, GetStreamerId, (), ());
};
} // namespace Media
} // namespace OHOS
#endif // MOCK_I_LPP_AUDIO_STREAMER_SERVICE_H
