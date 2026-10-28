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
#ifndef LPP_AUDIO_STREAMER_SERVER_UNIT_TEST_H
#define LPP_AUDIO_STREAMER_SERVER_UNIT_TEST_H

#include <gmock/gmock.h>
#include "gtest/gtest.h"
#include "lpp_audio_streamer_server.h"
#include "mock_i_lpp_audio_streamer.h"

namespace OHOS {
namespace Media {
class TestAudioStreamerCallback : public AudioStreamerCallback {
public:
    void OnError(int32_t errorCode, const std::string &errorMsg) override
    {
        lastErrorCode_ = errorCode;
        lastErrorMsg_ = errorMsg;
        errorCalled_ = true;
    }
    void OnInfo(AudioStreamerOnInfoType type, int32_t extra, const Format &infoBody) override
    {
        lastInfoType_ = type;
        lastInfoExtra_ = extra;
        infoCalled_ = true;
    }
    int32_t lastErrorCode_ = 0;
    std::string lastErrorMsg_;
    AudioStreamerOnInfoType lastInfoType_ = AudioStreamerOnInfoType::INFO_TYPE_LPP_AUDIO_DATA_NEEDED;
    int32_t lastInfoExtra_ = 0;
    bool errorCalled_ = false;
    bool infoCalled_ = false;
};

class LppAudioStreamerServerUnitTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp(void);
    void TearDown(void);
protected:
    std::shared_ptr<LppAudioStreamerServer> server_ {nullptr};
    std::shared_ptr<MockILppAudioStreamerEngine> mockEngine_ {nullptr};
    std::shared_ptr<TestAudioStreamerCallback> callback_ {nullptr};
    void TransitionToState(LppAudioState state);
};
} // namespace Media
} // namespace OHOS
#endif // LPP_AUDIO_STREAMER_SERVER_UNIT_TEST_H
