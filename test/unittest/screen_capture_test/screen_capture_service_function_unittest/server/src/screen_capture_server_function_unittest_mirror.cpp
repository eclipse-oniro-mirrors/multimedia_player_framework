/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#include "screen_capture_server_function_unittest.h"

using namespace testing::ext;

namespace OHOS {
namespace Media {
using CaptureScene = ScreenCaptureServer::CaptureScene;

HWTEST_F(ScreenCaptureServerFunctionTest, FinishSelectWindow_NullVirtualScreen_001, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    screenCaptureServer_->displayIds_ = {100};
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    EXPECT_EQ(screenCaptureServer_->FinishSelectWindow(100), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, BuildMirrorVariant_FillMode_RenderFit_001, TestSize.Level2)
{
    screenCaptureServer_->captureScene_.store(CaptureScene::WINDOW_CONTENT_ONLY);
    screenCaptureServer_->captureConfig_.strategy.fillMode = AVScreenCaptureFillMode::SCALE_TO_FILL;
    auto variant = screenCaptureServer_->BuildMirrorVariant();
    const auto *mirror = std::get_if<WindowMirror>(&variant);
    ASSERT_NE(mirror, nullptr);
    EXPECT_EQ(mirror->option.renderFit_, Rosen::WindowRecordFit::STRETCH);
    screenCaptureServer_->captureConfig_.strategy.fillMode = AVScreenCaptureFillMode::PRESERVE_ASPECT_RATIO;
    auto preserveVariant = screenCaptureServer_->BuildMirrorVariant();
    const auto *preserveMirror = std::get_if<WindowMirror>(&preserveVariant);
    ASSERT_NE(preserveMirror, nullptr);
    EXPECT_EQ(preserveMirror->option.renderFit_, Rosen::WindowRecordFit::ASPECT_FIT);
}

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureArea_001, TestSize.Level2)
{
    OHOS::Rect area;
    area.x = 0;
    area.y = 0;
    area.w = 5;
    area.h = 5;
    screenCaptureServer_->virtualScreen_ = nullptr;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    int32_t ret = screenCaptureServer_->SetCaptureArea(0, area);
    EXPECT_EQ(ret, MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, Server_ChangeMirrorScreen_EmptyDisplayIds_001, TestSize.Level2)
{
    // displayIds_ 为空时 ctx 回退 GetDisplayIdOfWindows（默认屏 0）并重建到默认屏
    screenCaptureServer_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(100);
    screenCaptureServer_->displayIds_.clear();
    screenCaptureServer_->virtualScreen_->SetSourceDisplayIds({999});
    EXPECT_EQ(ScreenCaptureTestParam::TrySwitchMirror(screenCaptureServer_.get()), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->virtualScreen_->GetSourceDisplayId(), 0u);
}

} // namespace Media
} // namespace OHOS
