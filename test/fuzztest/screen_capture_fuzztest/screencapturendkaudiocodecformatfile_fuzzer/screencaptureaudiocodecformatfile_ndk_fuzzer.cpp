/*
 * Copyright (c) 2023 Huawei Device Co., Ltd.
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
#include <cstdlib>
#include <iostream>
#include "aw_common.h"
#include "string_ex.h"
#include "media_log.h"
#include "media_errors.h"
#include "directory_ex.h"
#include "screencaptureaudiocodecformatfile_ndk_fuzzer.h"
#include <fuzzer/FuzzedDataProvider.h>

using namespace std;
using namespace OHOS;
using namespace Media;

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE,
                                               "ScreenCaptureAudioCodecFormatFileNdkFuzzer"};
}

namespace OHOS {
namespace Media {
constexpr int32_t MIN_AUDIO_CHANNELS = 1;
constexpr int32_t MAX_AUDIO_CHANNELS = 4;
constexpr int32_t MIN_AUDIO_SAMPLE_RATE = 8000;
constexpr int32_t MAX_AUDIO_SAMPLE_RATE = 48000;

void ApplyAudioCodecFormatConfig(OH_AVScreenCaptureConfig &config, FuzzedDataProvider &fdp)
{
    constexpr int32_t captureModeList = 4;
    const OH_CaptureMode captureMode[captureModeList] {
        OH_CAPTURE_HOME_SCREEN,
        OH_CAPTURE_SPECIFIED_SCREEN,
        OH_CAPTURE_SPECIFIED_WINDOW,
        OH_CAPTURE_VIRTUAL_EXTENDED_SCREEN
    };
    constexpr int32_t dataTypeList = 3;
    const OH_DataType dataType_[dataTypeList] {
        OH_ORIGINAL_STREAM,
        OH_ENCODED_STREAM,
        OH_CAPTURE_FILE
    };
    constexpr int32_t audioCodecformatList = 2;
    const OH_AudioCodecFormat audioCodecformat[audioCodecformatList] {
        OH_AUDIO_DEFAULT,
        OH_AAC_LC
    };
    uint32_t captureModeNum = fdp.ConsumeIntegralInRange<uint32_t>(0, captureModeList - 1);
    uint32_t dataTypeNum = fdp.ConsumeIntegralInRange<uint32_t>(0, dataTypeList - 1);
    uint32_t randomNum = fdp.ConsumeIntegralInRange<uint32_t>(0, audioCodecformatList - 1);
    config.captureMode = captureMode[captureModeNum];
    config.dataType = dataType_[dataTypeNum];
    config.audioInfo.innerCapInfo.audioChannels = fdp.ConsumeIntegralInRange<int32_t>(MIN_AUDIO_CHANNELS,
        MAX_AUDIO_CHANNELS);
    config.audioInfo.innerCapInfo.audioSampleRate = fdp.ConsumeIntegralInRange<int32_t>(MIN_AUDIO_SAMPLE_RATE,
        MAX_AUDIO_SAMPLE_RATE);
    MEDIA_LOGI("FuzzTest ScreenCaptureAudioCodecFormatFileNdkFuzzer randomNum: %{public}d ", randomNum);
    config.audioInfo.audioEncInfo.audioCodecformat = audioCodecformat[randomNum];
}

ScreenCaptureAudioCodecFormatFileNdkFuzzer::ScreenCaptureAudioCodecFormatFileNdkFuzzer()
{
}

ScreenCaptureAudioCodecFormatFileNdkFuzzer::~ScreenCaptureAudioCodecFormatFileNdkFuzzer()
{
}

void SetConfig(OH_AVScreenCaptureConfig &config)
{
    OH_AudioCaptureInfo innerCapInfo = {
        .audioSampleRate = 48000,
        .audioChannels = 2,
        .audioSource = OH_ALL_PLAYBACK
    };

    OH_AudioEncInfo audioEncInfo = {
        .audioBitrate = 48000,
        .audioCodecformat = OH_AudioCodecFormat::OH_AAC_LC
    };

    OH_VideoCaptureInfo videoCapInfo = {
        .videoFrameWidth = 720,
        .videoFrameHeight = 1080,
        .videoSource = OH_VIDEO_SOURCE_SURFACE_RGBA
    };

    OH_VideoEncInfo videoEncInfo = {
        .videoCodec = OH_VideoCodecFormat::OH_MPEG4,
        .videoBitrate = 2000000,
        .videoFrameRate = 30
    };

    OH_AudioInfo audioInfo = {
        .innerCapInfo = innerCapInfo,
        .audioEncInfo = audioEncInfo
    };

    OH_VideoInfo videoInfo = {
        .videoCapInfo = videoCapInfo,
        .videoEncInfo = videoEncInfo
    };

    config = {
        .captureMode = OH_CAPTURE_HOME_SCREEN,
        .dataType = OH_CAPTURE_FILE,
        .audioInfo = audioInfo,
        .videoInfo = videoInfo,
    };
}

bool ScreenCaptureAudioCodecFormatFileNdkFuzzer::FuzzScreenCaptureAudioCodecFormatFileNdk(uint8_t *data, size_t size)
{
    if (data == nullptr || size < sizeof(int32_t)) {
        return false;
    }
    FuzzedDataProvider fdp(data, size);
    screenCapture = OH_AVScreenCapture_Create();

    OH_AVScreenCaptureConfig config;
    SetConfig(config);
    ApplyAudioCodecFormatConfig(config, fdp);

    OH_RecorderInfo recorderInfo;
    const std::string screenCaptureRoot = "/data/test/media/";
    int32_t outputFd = open((screenCaptureRoot + "screen_capture_fuzz_ndk_audiocodecformat_file_01.mp4").c_str(),
        O_RDWR | O_CREAT, 0777);
    std::string fileUrl = "fd://" + to_string(outputFd);
    recorderInfo.url = const_cast<char *>(fileUrl.c_str());
    recorderInfo.fileFormat = OH_ContainerFormatType::CFT_MPEG_4;
    config.recorderInfo = recorderInfo;

    OH_AVScreenCapture_Init(screenCapture, config);
    OH_AVScreenCapture_StartScreenCapture(screenCapture);
    constexpr uint32_t recorderTime = 300000;
    usleep(recorderTime);
    OH_AVScreenCapture_StopScreenCapture(screenCapture);
    OH_AVScreenCapture_Release(screenCapture);
    return true;
}
} // namespace Media

bool FuzzTestScreenCaptureAudioCodecFormatFileNdk(uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return true;
    }

    if (size < sizeof(int32_t)) {
        return true;
    }
    ScreenCaptureAudioCodecFormatFileNdkFuzzer testScreenCapture;
    return testScreenCapture.FuzzScreenCaptureAudioCodecFormatFileNdk(data, size);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(uint8_t *data, size_t size)
{
    MEDIA_LOGI("FuzzTest ScreenCaptureAudioCodecFormatFileNdkFuzzer start");
    MEDIA_LOGI("FuzzTest ScreenCaptureAudioCodecFormatFileNdkFuzzer data: %{public}d ", *data);
    /* Run your code on data */
    OHOS::FuzzTestScreenCaptureAudioCodecFormatFileNdk(data, size);
    MEDIA_LOGI("FuzzTest ScreenCaptureAudioCodecFormatFileNdkFuzzer end");
    return 0;
}