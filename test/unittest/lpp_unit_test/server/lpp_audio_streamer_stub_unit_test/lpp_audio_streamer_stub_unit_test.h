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
#ifndef LPP_AUDIO_STREAMER_STUB_UNIT_TEST_H
#define LPP_AUDIO_STREAMER_STUB_UNIT_TEST_H

#include <gmock/gmock.h>
#include "gtest/gtest.h"
#include "lpp_audio_streamer_service_stub.h"
#include "mock_i_lpp_audio_streamer_service.h"

namespace OHOS {
namespace Media {
class LppAudioStreamerStubUnitTest : public testing::Test {
public:
    static void SetUpTestCase(void);
    static void TearDownTestCase(void);
    void SetUp(void);
    void TearDown(void);
protected:
    sptr<LppAudioStreamerServiceStub> stub_ {nullptr};
    std::shared_ptr<MockILppAudioStreamerService> mockService_ {nullptr};
};
} // namespace Media
} // namespace OHOS
#endif // LPP_AUDIO_STREAMER_STUB_UNIT_TEST_H
