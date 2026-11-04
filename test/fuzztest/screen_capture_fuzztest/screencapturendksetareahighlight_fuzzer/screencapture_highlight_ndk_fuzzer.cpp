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
#include "screencapture_highlight_ndk_fuzzer.h"
#include "test_template.h"

using namespace std;
using namespace OHOS;
using namespace Media;

namespace OHOS {
namespace Media {
ScreenCaptureSetAreaHighlightNdkFuzzer::ScreenCaptureSetAreaHighlightNdkFuzzer()
{
}

ScreenCaptureSetAreaHighlightNdkFuzzer::~ScreenCaptureSetAreaHighlightNdkFuzzer()
{
}

const uint32_t MAX_LINE_THICKNESS = 8;
const uint32_t MIN_LINE_THICKNESS = 1;
constexpr uint32_t MAX_EXCLUDED_WINDOW_COUNT = 8;

void SetConfig(OH_AVScreenCaptureConfig &config)
{
    OH_AudioCaptureInfo miccapinfo = {
        .audioSampleRate = 48000,
        .audioChannels = 2,
        .audioSource = OH_SOURCE_DEFAULT
    };

    OH_VideoCaptureInfo videocapinfo = {
        .videoFrameWidth = 720,
        .videoFrameHeight = 1280,
        .videoSource = OH_VIDEO_SOURCE_SURFACE_RGBA
    };

    OH_AudioInfo audioinfo = {
        .micCapInfo = miccapinfo
    };

    OH_VideoInfo videoinfo = {
        .videoCapInfo = videocapinfo
    };

    config = {
        .captureMode = OH_CAPTURE_HOME_SCREEN,
        .dataType = OH_ORIGINAL_STREAM,
        .audioInfo = audioinfo,
        .videoInfo = videoinfo,
    };
}

void ApplyHighlightPickerConfig(OH_AVScreenCapture *screenCapture, OH_AVScreenCaptureConfig &config)
{
    OH_AVScreenCaptureHighlightConfig highlightConfig;
    constexpr uint32_t highlightModeList = 2;
    const OH_ScreenCaptureHighlightMode highlightMode[highlightModeList] {
        OH_HIGHLIGHT_MODE_CLOSED,
        OH_HIGHLIGHT_MODE_CORNER_WRAP
    };
    highlightConfig.mode = highlightMode[GetData<uint32_t>() % highlightModeList];
    highlightConfig.lineThickness = GetData<uint32_t>() % MAX_LINE_THICKNESS + MIN_LINE_THICKNESS;
    highlightConfig.lineColor = GetData<uint32_t>();

    OH_AVScreenCapture_SetMicrophoneEnabled(screenCapture, GetData<bool>());
    OH_AVScreenCapture_SetCaptureAreaHighlight(screenCapture, highlightConfig);
    OH_AVScreenCaptureCallback callback;
    callback.onError = TestScreenCaptureNdkCallback::OnError;
    callback.onAudioBufferAvailable = TestScreenCaptureNdkCallback::OnAudioBufferAvailable;
    callback.onVideoBufferAvailable = TestScreenCaptureNdkCallback::OnVideoBufferAvailable;
    OH_AVScreenCapture_SetCallback(screenCapture, callback);
    OH_AVScreenCapture_Init(screenCapture, config);

    constexpr uint32_t pickerModeList = 7;
    const OH_CapturePickerMode pickerMode[pickerModeList] {
        OH_CAPTURE_PICKER_MODE_WINDOW_ONLY,
        OH_CAPTURE_PICKER_MODE_SCREEN_ONLY,
        OH_CAPTURE_PICKER_MODE_SCREEN_AND_WINDOW,
        OH_CAPTURE_PICKER_MODE_APP_ONLY,
        OH_CAPTURE_PICKER_MODE_WINDOW_AND_APP,
        OH_CAPTURE_PICKER_MODE_SCREEN_AND_APP,
        OH_CAPTURE_PICKER_MODE_SCREEN_WINDOW_AND_APP
    };
    OH_AVScreenCapture_SetPickerMode(screenCapture, pickerMode[GetData<uint32_t>() % pickerModeList]);
    std::vector<int32_t> excludedWindows;
    uint32_t windowCount = GetData<uint32_t>() % MAX_EXCLUDED_WINDOW_COUNT + 1;
    for (uint32_t i = 0; i < windowCount; i++) {
        excludedWindows.push_back(GetData<int32_t>());
    }
    OH_AVScreenCapture_ExcludePickerWindows(screenCapture, excludedWindows.data(), excludedWindows.size());
}

bool ScreenCaptureSetAreaHighlightNdkFuzzer::FuzzScreenCaptureSetAreahighlightNdk(uint8_t *data, size_t size)
{
    if (data == nullptr || size < sizeof(int32_t)) {
        return false;
    }
    g_baseFuzzData = data;
    g_baseFuzzSize = size;
    g_baseFuzzPos = 0;
    screenCapture = OH_AVScreenCapture_Create();

    OH_AVScreenCaptureConfig config;
    SetConfig(config);
    ApplyHighlightPickerConfig(screenCapture, config);

    OH_AVScreenCapture_StartScreenCapture(screenCapture);
    constexpr uint32_t recorderTime = 300000;
    usleep(recorderTime);
    OH_AVScreenCapture_PresentPicker(screenCapture);
    OH_AVScreenCapture_StopScreenCapture(screenCapture);
    OH_AVScreenCapture_Release(screenCapture);
    return true;
}
} // namespace Media

bool FuzzTestScreenCaptureSetAreahighlightNdk(uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return true;
    }

    if (size < sizeof(int32_t)) {
        return true;
    }
    ScreenCaptureSetAreaHighlightNdkFuzzer testScreenCapture;
    return testScreenCapture.FuzzScreenCaptureSetAreahighlightNdk(data, size);
}
} // namespace OHOS

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(uint8_t *data, size_t size)
{
    /* Run your code on data */
    OHOS::FuzzTestScreenCaptureSetAreahighlightNdk(data, size);
    return 0;
}