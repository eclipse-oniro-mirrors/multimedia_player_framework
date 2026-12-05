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
#include <gtest/gtest.h>

using namespace testing::ext;
using namespace OHOS::Media;

namespace OHOS {
namespace Media {

#ifdef SUPPORT_SCREEN_CAPTURE_PICKER
HWTEST_F(ScreenCaptureServerFunctionTest, IsPickerPopUp_001, TestSize.Level2)
{
    ScreenCaptureStrategy strategy;
    strategy.pickerPopUp = AVScreenCapturePickerPopUp::SCREEN_CAPTURE_PICKER_POPUP_ENABLE;
    screenCaptureServer_->SetScreenCaptureStrategy(strategy);
    ASSERT_EQ(screenCaptureServer_->IsPickerPopUp(), true);
}

HWTEST_F(ScreenCaptureServerFunctionTest, IsPickerPopUp_002, TestSize.Level2)
{
    ScreenCaptureStrategy strategy;
    strategy.pickerPopUp = AVScreenCapturePickerPopUp::SCREEN_CAPTURE_PICKER_POPUP_DISABLE;
    screenCaptureServer_->SetScreenCaptureStrategy(strategy);
    ASSERT_EQ(screenCaptureServer_->IsPickerPopUp(), false);
}

/**
 * @tc.name: IsPickerPopUp_Extended_001
 * @tc.desc: EXTENDED mode with pickerPopUp ENABLE should not pop up
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, IsPickerPopUp_Extended_001, TestSize.Level2)
{
    ScreenCaptureStrategy strategy;
    strategy.pickerPopUp = AVScreenCapturePickerPopUp::SCREEN_CAPTURE_PICKER_POPUP_ENABLE;
    screenCaptureServer_->SetScreenCaptureStrategy(strategy);
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->IsPickerPopUp(), false);
}

/**
 * @tc.name: IsPickerPopUp_Extended_002
 * @tc.desc: EXTENDED mode with pickerPopUp DISABLE should not pop up
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, IsPickerPopUp_Extended_002, TestSize.Level2)
{
    ScreenCaptureStrategy strategy;
    strategy.pickerPopUp = AVScreenCapturePickerPopUp::SCREEN_CAPTURE_PICKER_POPUP_DISABLE;
    screenCaptureServer_->SetScreenCaptureStrategy(strategy);
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->IsPickerPopUp(), false);
}

/**
 * @tc.name: IsPickerPopUp_Extended_003
 * @tc.desc: EXTENDED mode with default pickerPopUp should not pop up
 * @tc.type: FUNC
 */
HWTEST_F(ScreenCaptureServerFunctionTest, IsPickerPopUp_Extended_003, TestSize.Level2)
{
    ASSERT_EQ(screenCaptureServer_->SetCaptureMode(CaptureMode::CAPTURE_VIRTUAL_EXTENDED_SCREEN), MSERR_OK);
    ASSERT_EQ(screenCaptureServer_->IsPickerPopUp(), false);
}
#endif

} // namespace Media
} // namespace OHOS
