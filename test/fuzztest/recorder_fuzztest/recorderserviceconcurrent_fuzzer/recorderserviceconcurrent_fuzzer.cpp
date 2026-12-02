/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include <cmath>
#include <iostream>
#include "aw_common.h"
#include "string_ex.h"
#include "media_errors.h"
#include "directory_ex.h"
#include "recorder.h"
#include "recorderserviceconcurrent_fuzzer.h"
#include "i_standard_recorder_service.h"
#include "i_recorder_service.h"
#include "fuzzer/FuzzedDataProvider.h"

using namespace std;
using namespace OHOS;
using namespace Media;

std::shared_ptr<RecorderServer> recoderServer = nullptr;
namespace {
int32_t g_videoSourceId = -1;
 
int32_t ConsumeSourceId(FuzzedDataProvider &provider)
{
    if (g_videoSourceId >= 0 && provider.ConsumeBool()) {
        return g_videoSourceId;
    }
    return provider.ConsumeIntegral<int32_t>();
}
}
enum RecorderServiceMsg {
    SET_ORIENTATION_HINT = 1,
    SET_VIDEO_ENCODER = 2,
    SET_VIDEO_SIZE = 3,
    SET_VIDEO_FRAME_RATE = 4,
    SET_VIDEO_ENCODING_BIT_RATE = 5,
    SET_AUDIO_ENCODING_BIT_RATE = 6,
    SET_VIDEO_IS_HDR = 7,
    SET_VIDEO_ENABLE_TEMPORAL_SCALE = 8,
    SET_VIDEO_ENABLE_STABLE_QUALITY_MODE = 9,
    SET_VIDEO_ENABLE_B_FRAME = 10,
    SET_META_MIME_TYPE = 11,
    SET_META_TIMED_KEY = 12,
    SET_CAPTURE_RATE = 13,
    SET_AUDIO_ENCODER = 14,
    SET_AUDIO_SAMPLE_RATE = 15,
    SET_AUDIO_CHANNELS = 16,
    SET_MAX_DURATION = 17,
    SET_MAX_FILE_SIZE = 18,
    SET_LOCATION = 19,
    SET_AUDIO_AACPROFILE = 20,
};

extern "C" int LLVMFuzzerInitialize(int *argc, char ***argv)
{
    std::shared_ptr<IRecorderService> tempServer = RecorderServer::Create();
    if (tempServer) {
        recoderServer = std::static_pointer_cast<RecorderServer>(tempServer);
        int32_t sourceId = 256;
        recoderServer->SetVideoSource(VideoSourceType::VIDEO_SOURCE_SURFACE_YUV, sourceId);
        g_videoSourceId = sourceId;
        recoderServer->SetOutputFormat(OutputFormatType::FORMAT_MPEG_4);
    }
    return 0;
}

int FuzzRecorderConconcurrentTestOne(FuzzedDataProvider& provider, int code)
{
    if (recoderServer == nullptr) {
        return 0;
    }
    switch (code) {
        case SET_ORIENTATION_HINT: {
            int32_t rotation = provider.ConsumeIntegral<int32_t>();
            recoderServer->SetOrientationHint(rotation);
            break;
        }
        case SET_VIDEO_ENCODER: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoEncoder(sourceId,
                static_cast<VideoCodecFormat>(provider.ConsumeIntegral<uint8_t>()));
            break;
        }
        case SET_VIDEO_SIZE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoSize(sourceId, provider.ConsumeIntegral<int32_t>(),
                provider.ConsumeIntegral<int32_t>());
            break;
        }
        case SET_VIDEO_FRAME_RATE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoFrameRate(sourceId, provider.ConsumeIntegral<int32_t>());
            break;
        }
        case SET_VIDEO_ENCODING_BIT_RATE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoEncodingBitRate(sourceId, provider.ConsumeIntegral<int32_t>());
            break;
        }
        default:
            break;
    }
    return 0;
}

int FuzzRecorderConconcurrentTestTwo(FuzzedDataProvider& provider, int code)
{
    if (recoderServer == nullptr) {
        return 0;
    }
    switch (code) {
        case SET_AUDIO_ENCODING_BIT_RATE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetAudioEncodingBitRate(sourceId, provider.ConsumeIntegral<int32_t>());
            break;
        }
        case SET_VIDEO_IS_HDR: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoIsHdr(sourceId, provider.ConsumeBool());
            break;
        }
        case SET_VIDEO_ENABLE_TEMPORAL_SCALE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoEnableTemporalScale(sourceId, provider.ConsumeBool());
            break;
        }
        case SET_VIDEO_ENABLE_STABLE_QUALITY_MODE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoEnableStableQualityMode(sourceId, provider.ConsumeBool());
            break;
        }
        case SET_VIDEO_ENABLE_B_FRAME: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetVideoEnableBFrame(sourceId, provider.ConsumeBool());
            break;
        }
        default:
            break;
    }
    return 0;
}

int FuzzRecorderConconcurrentTestThree(FuzzedDataProvider& provider, int code)
{
    if (recoderServer == nullptr) {
        return 0;
    }
    switch (code) {
        case SET_META_MIME_TYPE: {
            int32_t sourceId = ConsumeSourceId(provider);
            std::string type = provider.ConsumeRandomLengthString(64);
            recoderServer->SetMetaMimeType(sourceId, type);
            break;
        }
        case SET_META_TIMED_KEY: {
            int32_t sourceId = ConsumeSourceId(provider);
            std::string timedKey = provider.ConsumeRandomLengthString(64);
            recoderServer->SetMetaTimedKey(sourceId, timedKey);
            break;
        }
        case SET_CAPTURE_RATE: {
            int32_t sourceId = ConsumeSourceId(provider);
            double fps = provider.ConsumeFloatingPoint<double>();
            recoderServer->SetCaptureRate(sourceId, fps);
            break;
        }
        case SET_AUDIO_ENCODER: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetAudioEncoder(sourceId,
                static_cast<AudioCodecFormat>(provider.ConsumeIntegral<uint8_t>()));
            break;
        }
        default:
            break;
    }
    return 0;
}

int FuzzRecorderConconcurrentTestFour(FuzzedDataProvider& provider, int code)
{
    if (recoderServer == nullptr) {
        return 0;
    }
    switch (code) {
        case SET_AUDIO_SAMPLE_RATE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetAudioSampleRate(sourceId, provider.ConsumeIntegral<int32_t>());
            break;
        }
        case SET_AUDIO_CHANNELS: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetAudioChannels(sourceId, provider.ConsumeIntegral<int32_t>());
            break;
        }
        case SET_MAX_DURATION: {
            int32_t duration = provider.ConsumeIntegral<int32_t>();
            recoderServer->SetMaxDuration(duration);
            break;
        }
        case SET_MAX_FILE_SIZE: {
            int64_t len = provider.ConsumeIntegral<int64_t>();
            recoderServer->SetMaxFileSize(len);
            break;
        }
        case SET_LOCATION: {
            float latitude = provider.ConsumeFloatingPoint<float>();
            float longitude = provider.ConsumeFloatingPoint<float>();
            recoderServer->SetLocation(latitude, longitude);
            break;
        }
        case SET_AUDIO_AACPROFILE: {
            int32_t sourceId = ConsumeSourceId(provider);
            recoderServer->SetAudioAacProfile(sourceId,
                static_cast<AacProfile>(provider.ConsumeIntegral<uint8_t>()));
            break;
        }
        default:
            break;
    }
    return 0;
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(uint8_t *data, size_t size)
{
    if (recoderServer == nullptr || data == nullptr) {
        return 0;
    }
    /* Run your code on data */
    FuzzedDataProvider provider(data, size);
    static const int ipccodes[] = {
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11,
        12, 13, 14, 15, 16, 17, 18, 19, 20
    };
    int code = provider.PickValueInArray(ipccodes);
    if (code >= SET_ORIENTATION_HINT && code <= SET_VIDEO_ENCODING_BIT_RATE) {
        FuzzRecorderConconcurrentTestOne(provider, code);
    } else if (code >= SET_AUDIO_ENCODING_BIT_RATE && code <= SET_VIDEO_ENABLE_B_FRAME) {
        FuzzRecorderConconcurrentTestTwo(provider, code);
    } else if (code >= SET_META_MIME_TYPE && code <= SET_AUDIO_SAMPLE_RATE) {
        FuzzRecorderConconcurrentTestThree(provider, code);
    } else if (code >= SET_AUDIO_CHANNELS && code <= SET_AUDIO_AACPROFILE) {
        FuzzRecorderConconcurrentTestFour(provider, code);
    }
    return 0;
}
