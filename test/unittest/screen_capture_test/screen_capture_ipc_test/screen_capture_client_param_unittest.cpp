/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "i_standard_screen_capture_service.h"
#include "screen_capture_client.h"
#include "screen_capture_listener_stub.h"
#include <gtest/gtest.h>

using namespace std;
using namespace testing::ext;
using namespace OHOS;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {
namespace ScreenCaptureIpcUT {

class ScreenCaptureClientUnitTest : public testing::Test {
public:
    static void SetUpTestCase(void) {}
    static void TearDownTestCase(void) {}
    void SetUp(void) {}
    void TearDown(void) {}
};

/* Null-proxy and local-state error paths (some methods validate before proxy) */

HWTEST_F(ScreenCaptureClientUnitTest, NullProxy_SetCaptureMode_001, TestSize.Level2)
{
    ScreenCaptureClient client(nullptr);
    EXPECT_EQ(MSERR_SERVICE_DIED, client.SetCaptureMode(CaptureMode::CAPTURE_HOME_SCREEN));
}

HWTEST_F(ScreenCaptureClientUnitTest, NullProxy_StartScreenCapture_001, TestSize.Level2)
{
    ScreenCaptureClient client(nullptr);
    EXPECT_EQ(MSERR_SERVICE_DIED, client.StartScreenCapture(false));
    EXPECT_EQ(MSERR_SERVICE_DIED, client.StartScreenCapture(false));
}

HWTEST_F(ScreenCaptureClientUnitTest, NotStarted_AcquireVideoBuffer_001, TestSize.Level2)
{
    ScreenCaptureClient client(nullptr);
    sptr<OHOS::SurfaceBuffer> surfaceBuffer;
    int32_t fence = 0;
    int64_t timestamp = 0;
    OHOS::Rect damage;
    EXPECT_EQ(MSERR_INVALID_OPERATION, client.AcquireVideoBuffer(surfaceBuffer, fence, timestamp, damage));
}

HWTEST_F(ScreenCaptureClientUnitTest, NotStarted_ReleaseVideoBuffer_001, TestSize.Level2)
{
    ScreenCaptureClient client(nullptr);
    EXPECT_EQ(MSERR_INVALID_OPERATION, client.ReleaseVideoBuffer());
}

HWTEST_F(ScreenCaptureClientUnitTest, InvalidParam_UpdateSurface_001, TestSize.Level2)
{
    ScreenCaptureClient client(nullptr);
    EXPECT_EQ(MSERR_INVALID_VAL, client.UpdateSurface(nullptr));
}

HWTEST_F(ScreenCaptureClientUnitTest, NullProxy_UpdateSurfaceValid_001, TestSize.Level2)
{
    ScreenCaptureClient client(nullptr);
    sptr<Surface> surface = Surface::CreateSurfaceAsConsumer();
    ASSERT_NE(surface, nullptr);
    EXPECT_EQ(MSERR_SERVICE_DIED, client.UpdateSurface(surface));
}

} // namespace ScreenCaptureIpcUT
} // namespace Media
} // namespace OHOS
