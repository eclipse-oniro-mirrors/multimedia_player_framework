/*
 * Copyright (c) 2022 Huawei Device Co., Ltd.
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

#include "recordersetvideoenableroi_fuzzer.h"
#include <iostream>
#include <cmath>
#include <sys/stat.h>
#include "aw_common.h"
#include "string_ex.h"
#include "media_errors.h"
#include "directory_ex.h"
#include "recorder.h"
#include "test_template.h"

using namespace std;
using namespace OHOS;
using namespace Media;
using namespace PlayerTestParam;
using namespace RecorderTestParam;

namespace OHOS {
namespace Media {
RecorderSetVideoEnableRoiFuzzer::RecorderSetVideoEnableRoiFuzzer()
{
}

RecorderSetVideoEnableRoiFuzzer::~RecorderSetVideoEnableRoiFuzzer()
{
}

bool RecorderSetVideoEnableRoiFuzzer::RecorderSetVideoEnableRoiFuzz(uint8_t *data, size_t size)
{
    constexpr uint32_t recorderTime = 5;
    constexpr uint32_t millisecondToMicrosecond = 1000;
    RETURN_IF(TestRecorder::CreateRecorder(), false);

    static VideoRecorderConfig_ g_videoRecorderConfig;
    g_videoRecorderConfig.vSource = VIDEO_SOURCE_SURFACE_YUV;
    g_videoRecorderConfig.videoFormat = MPEG4;
    g_videoRecorderConfig.outputFd = open("/data/test/media/recorder_SetVideoEnableRoi.mp4",
        O_RDWR | O_CREAT, S_IRUSR | S_IWUSR);

    if (g_videoRecorderConfig.outputFd >= 0) {
        TestRecorder::SetVideoSource(g_videoRecorderConfig);
        TestRecorder::SetOutputFormat(g_videoRecorderConfig);
        g_baseFuzzData = data;
        g_baseFuzzSize = size;
        g_baseFuzzPos = 0;
        g_videoRecorderConfig.videoSourceId = GetData<int32_t>();
        bool enableRoi = (GetData<uint8_t>() & 0x1) == 1;

        // Fuzz the per-frame ROI encoding switch with both valid and invalid source ids.
        // The return value is not asserted: the fuzz target only requires no crash.
        // Test boundary: SetVideoEnableRoi is forwarded via IPC to the media_server process
        // (RecorderServer::SetVideoEnableRoi), so this target only exercises client-side call
        // robustness. The server-side state checks and the IPC entry are covered by
        // recorderservicestub_fuzzer, which feeds fuzzed parcels into the stub directly.
        TestRecorder::SetVideoEnableRoi(g_videoRecorderConfig.videoSourceId, enableRoi);
        TestRecorder::SetVideoEncoder(g_videoRecorderConfig);
        TestRecorder::SetVideoSize(g_videoRecorderConfig);
        TestRecorder::SetVideoEncodingBitRate(g_videoRecorderConfig);
        TestRecorder::Prepare(g_videoRecorderConfig);
        if (!TestRecorder::RequesetBuffer(PURE_VIDEO, g_videoRecorderConfig)) {
            // RequesetBuffer failure (e.g. GetSurface failure) must not leak the fd opened
            // above nor leave the recorder un-released: run the same cleanup as the normal
            // path before returning, otherwise long-running fuzzing exhausts fds.
            StopBuffer(PURE_VIDEO);
            TestRecorder::Reset(g_videoRecorderConfig);
            TestRecorder::Release(g_videoRecorderConfig);
            close(g_videoRecorderConfig.outputFd);
            return false;
        }
        TestRecorder::Start(g_videoRecorderConfig);

        usleep(recorderTime * millisecondToMicrosecond);
        TestRecorder::Stop(false, g_videoRecorderConfig);

        StopBuffer(PURE_VIDEO);
        TestRecorder::Reset(g_videoRecorderConfig);
        TestRecorder::Release(g_videoRecorderConfig);
    }
    if (g_videoRecorderConfig.outputFd >= 0) {
        close(g_videoRecorderConfig.outputFd);
    }
    return true;
}
}

bool FuzzTestRecorderSetVideoEnableRoi(uint8_t *data, size_t size)
{
    if (data == nullptr) {
        return true;
    }

    if (size < sizeof(int32_t) + sizeof(uint8_t)) {
        return true;
    }
    RecorderSetVideoEnableRoiFuzzer testRecorder;
    return testRecorder.RecorderSetVideoEnableRoiFuzz(data, size);
}
}

/* Fuzzer entry point */
extern "C" int LLVMFuzzerTestOneInput(uint8_t *data, size_t size)
{
    /* Run your code on data */
    OHOS::FuzzTestRecorderSetVideoEnableRoi(data, size);
    return 0;
}
