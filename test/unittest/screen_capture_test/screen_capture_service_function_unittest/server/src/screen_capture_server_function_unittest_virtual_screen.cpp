/*
 * Copyright (c) 2026 Huawei Device Co., Ltd.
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

#include "cache_buffer.h"
#include "mock/mock_audio_capturer.h"
#include "mock/mock_recorder_service.h"
#include "mock/mock_screen_capture_service_providers.h"
#include "mock/mock_screen_display_manager.h"
#include "scope_guard.h"
#include "screen_capture_server_function_unittest.h"
#include <audio_info.h>
#include <gmock/gmock.h>
#include <gtest/gtest.h>
#include <unistd.h>

using namespace testing::ext;
using namespace OHOS::Media::ScreenCaptureTestParam;
using namespace OHOS::Media;
using namespace OHOS::Rosen;

namespace OHOS {
namespace Media {

// ===================== SetCanvasRotationInner (L3323-3337) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetCanvasRotationInner_InvalidScreenId_B1, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    EXPECT_EQ(screenCaptureServer_->SetCanvasRotationInner(), MSERR_INVALID_VAL);
}

// ===================== SetScreenScaleMode (L3511-3523) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetScreenScaleMode_InvalidScreen_B1, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    EXPECT_EQ(screenCaptureServer_->SetScreenScaleMode(), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, GetScreenScaleMode_PreserveAspectRatio_B1, TestSize.Level2)
{
    auto mode = screenCaptureServer_->GetScreenScaleMode(AVScreenCaptureFillMode::PRESERVE_ASPECT_RATIO);
    EXPECT_EQ(mode, ScreenScaleMode::UNISCALE_MODE);
}

HWTEST_F(ScreenCaptureServerFunctionTest, GetScreenScaleMode_ScaleToFill_B1, TestSize.Level2)
{
    auto mode = screenCaptureServer_->GetScreenScaleMode(AVScreenCaptureFillMode::SCALE_TO_FILL);
    EXPECT_EQ(mode, ScreenScaleMode::FILL_MODE);
}

// ===================== MakeVirtualScreenExtended (L2721-2751) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, MakeVirtualScreenExtended_InvalidScreenId_B1, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    EXPECT_EQ(screenCaptureServer_->MakeVirtualScreenExtended(), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, MakeVirtualScreenExtended_DisplayEmpty_B1, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_ = ScreenCaptureTestParam::MakeTestVirtualScreen(1);
    screenCaptureServer_->displayIds_.clear();
    EXPECT_EQ(screenCaptureServer_->MakeVirtualScreenExtended(), MSERR_INVALID_VAL);
    screenCaptureServer_->virtualScreen_.reset();
}

// ===================== PrepareVirtualScreenMirror (L2707-2719) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, PrepareVirtualScreenMirror_InvalidScreenId_B1, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    EXPECT_EQ(screenCaptureServer_->PrepareVirtualScreenMirror(), MSERR_UNKNOWN);
}

// ===================== SetCaptureAreaInner (L3042-3075) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureAreaInner_InvalidScreenId_B2, TestSize.Level2)
{
    screenCaptureServer_->virtualScreen_.reset();
    OHOS::Rect area = {0, 0, 100, 100};
    EXPECT_EQ(screenCaptureServer_->SetCaptureAreaInner(0, area), MSERR_INVALID_VAL);
}

// ===================== GetMultiDisplayCaptureCapability (L3077-3093) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, GetMultiDisplayCaptureCapability_SizeInvalid_B2, TestSize.Level2)
{
    std::vector<uint64_t> displayIds = {1};
    MultiDisplayCapability capability;
    EXPECT_EQ(screenCaptureServer_->GetMultiDisplayCaptureCapability(displayIds, capability), MSERR_INVALID_OPERATION);
}

// ===================== ResizeCanvas (L3388-3417) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, ResizeCanvas_NotActive_B2, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    EXPECT_EQ(screenCaptureServer_->ResizeCanvas(100, 100), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ResizeCanvas_InvalidWidth_B2, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    EXPECT_EQ(screenCaptureServer_->ResizeCanvas(0, 100), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, ResizeCanvas_NotOriginalStream_B2, TestSize.Level2)
{
    screenCaptureServer_->captureState_ = AVScreenCaptureState::STARTED;
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(screenCaptureServer_->ResizeCanvas(100, 100), MSERR_INVALID_OPERATION);
}

// ===================== UpdateSurface (L3419-3437) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, UpdateSurface_NotSurfaceMode_B2, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(screenCaptureServer_->UpdateSurface(nullptr), MSERR_INVALID_OPERATION);
}

HWTEST_F(ScreenCaptureServerFunctionTest, UpdateSurface_NotRunning_B2, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = DataType::ORIGINAL_STREAM;
    screenCaptureServer_->captureState_ = AVScreenCaptureState::CREATED;
    sptr<OHOS::Surface> surface = OHOS::Surface::CreateSurfaceAsConsumer();
    EXPECT_EQ(screenCaptureServer_->UpdateSurface(surface), MSERR_INVALID_OPERATION);
}

// ===================== GetScreenScaleMode (L3495-3509) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, GetScreenScaleMode_UnknownMode_B2, TestSize.Level2)
{
    auto mode = screenCaptureServer_->GetScreenScaleMode(static_cast<AVScreenCaptureFillMode>(99));
    EXPECT_EQ(mode, ScreenScaleMode::UNISCALE_MODE);
}

// ===================== SetCaptureAreaHighlight (L3847-3854) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetCaptureAreaHighlight_001, TestSize.Level2)
{
    AVScreenCaptureHighlightConfig config;
    config.lineColor = 0xff0000;
    config.lineThickness = 2;
    config.mode = ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED;
    EXPECT_EQ(screenCaptureServer_->SetCaptureAreaHighlight(config), MSERR_OK);
    EXPECT_EQ(screenCaptureServer_->captureConfig_.highlightConfig.lineColor, 0xff0000);
    EXPECT_EQ(screenCaptureServer_->captureConfig_.highlightConfig.lineThickness, 2);
    EXPECT_EQ(screenCaptureServer_->captureConfig_.highlightConfig.mode,
        ScreenCaptureHighlightMode::HIGHLIGHT_MODE_CLOSED);
}

// ===================== SetVirtualScreenAutoRotation (L2492-2500) =====================

HWTEST_F(ScreenCaptureServerFunctionTest, SetVirtualScreenAutoRotation_NotOriginalStream_B2, TestSize.Level2)
{
    screenCaptureServer_->captureConfig_.dataType = DataType::CAPTURE_FILE;
    EXPECT_EQ(screenCaptureServer_->SetVirtualScreenAutoRotation(), MSERR_INVALID_OPERATION);
}

// ===================== VirtualScreen object (virtual_screen.cpp) =====================

namespace {
constexpr Rosen::ScreenId VS_SCREEN_ID = 100;
constexpr uint64_t VS_DISPLAY_ID = 1;
constexpr uint64_t VS_MISSION_ID = 11;

MirrorContext MakeSingleDisplayCtx()
{
    MirrorContext ctx;
    ctx.displayIds = {VS_DISPLAY_ID};
    return ctx;
}

MirrorContext MakeRotationCtx(int32_t frameOrientation)
{
    MirrorContext ctx;
    ctx.displayIds = {VS_DISPLAY_ID};
    ctx.frameOrientation = frameOrientation;
    return ctx;
}

RegularMirror MakeRegular(bool forRecord, std::vector<uint64_t> windowIds = {})
{
    RegularMirror m;
    m.forRecord = forRecord;
    m.windowIds = std::move(windowIds);
    return m;
}
} // namespace

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CtorByScreenId_Getters_001, TestSize.Level2)
{
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_EQ(vs.GetScreenId(), VS_SCREEN_ID);
    EXPECT_TRUE(vs.IsValid());
    EXPECT_EQ(vs.GetSourceDisplayId(), Rosen::SCREEN_ID_INVALID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CtorOption_InitWhitelistAndDestroy_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    Rosen::VirtualScreenOption option;
    option.missionIds_ = {VS_MISSION_ID, 12};
    EXPECT_CALL(sm, CreateVirtualScreen(_, _))
        .WillOnce(DoAll(testing::SetArgPointee<1>(Rosen::DMError::DM_OK), Return(VS_SCREEN_ID)));
    EXPECT_CALL(sm, StopMirror(_)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    bool destroyed = false;
    EXPECT_CALL(sm, DestroyVirtualScreen(_, _))
        .WillOnce(DoAll(testing::Assign(&destroyed, true), Return(Rosen::DMError::DM_OK)));
    {
        VirtualScreen vs(option);
        EXPECT_EQ(vs.whitelistIds_.size(), 2u);
        EXPECT_TRUE(vs.IsValid());
    }
    EXPECT_TRUE(destroyed);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CtorOption_CreateFailed_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    Rosen::VirtualScreenOption option;
    EXPECT_CALL(sm, CreateVirtualScreen(_, _))
        .WillOnce(
            DoAll(testing::SetArgPointee<1>(Rosen::DMError::DM_ERROR_INVALID_PARAM), Return(Rosen::SCREEN_ID_INVALID)));
    EXPECT_CALL(sm, DestroyVirtualScreen(_, _)).Times(0);
    VirtualScreen vs(option);
    EXPECT_FALSE(vs.IsValid());
    EXPECT_EQ(vs.GetError(), Rosen::DMError::DM_ERROR_INVALID_PARAM);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_Dtor_InvalidScreenId_SkipDestroy_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    EXPECT_CALL(sm, DestroyVirtualScreen(_, _)).Times(0);
    EXPECT_CALL(sm, StopMirror(_)).Times(0);
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(0);
    VirtualScreen vs(Rosen::SCREEN_ID_INVALID);
    EXPECT_FALSE(vs.IsValid());
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SetSourceDisplayIds_IsCaptureScreen_001, TestSize.Level2)
{
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_FALSE(vs.IsCaptureScreen(VS_DISPLAY_ID));
    vs.SetSourceDisplayIds({VS_DISPLAY_ID, 6});
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
    EXPECT_FALSE(vs.IsCaptureScreen(7));
    EXPECT_EQ(vs.GetSourceDisplayId(), VS_DISPLAY_ID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RegularForRecord_Success_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirrorForRecord(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(true), ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RegularForRecord_Fail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirrorForRecord(_, _, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(true), ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.GetSourceDisplayId(), Rosen::SCREEN_ID_INVALID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Regular_Success_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Regular_Fail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.GetSourceDisplayId(), Rosen::SCREEN_ID_INVALID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RotationCtx_Unset_Delegates_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirrorWithRotation(_, _, _, _)).Times(0);
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), MakeRotationCtx(-1)), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RotationCtx_Success_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, MakeMirrorWithRotation(_, _, _, Rosen::Rotation::ROTATION_90)).Times(1)
        .WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), MakeRotationCtx(90)), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RotationCtx_Fail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirrorWithRotation(_, _, _, Rosen::Rotation::ROTATION_270)).Times(1)
        .WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), MakeRotationCtx(270)), MSERR_UNKNOWN);
    EXPECT_EQ(vs.GetSourceDisplayId(), Rosen::SCREEN_ID_INVALID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RotationCtx_Rotation0_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, MakeMirrorWithRotation(_, _, _, Rosen::Rotation::ROTATION_0)).Times(1)
        .WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), MakeRotationCtx(0)), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RotationCtx_Rotation180_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, MakeMirrorWithRotation(_, _, _, Rosen::Rotation::ROTATION_180)).Times(1)
        .WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), MakeRotationCtx(180)), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_RotationCtx_DefaultFallback_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, MakeMirrorWithRotation(_, _, _, Rosen::Rotation::ROTATION_0)).Times(1)
        .WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), MakeRotationCtx(45)), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_ForRecord_RotationCtx_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    EXPECT_CALL(sm, MakeMirrorForRecord(_, _, _)).Times(0);
    EXPECT_CALL(sm, MakeMirrorForRecordWithRotation(_, _, _, Rosen::Rotation::ROTATION_90)).Times(1)
        .WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(true), MakeRotationCtx(90)), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, BuildMirrorContext_FrameOrientation_001, TestSize.Level2)
{
    EXPECT_EQ(screenCaptureServer_->BuildMirrorContext().frameOrientation, -1);
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.videoFrameOrientation = 180;
    EXPECT_EQ(screenCaptureServer_->BuildMirrorContext().frameOrientation, 180);
    screenCaptureServer_->captureConfig_.videoInfo.videoCapInfo.videoFrameOrientation = -1;
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Window_MultiDisplayInvalid_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx;
    ctx.displayIds = {VS_DISPLAY_ID, 2};
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).Times(0);
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_INVALID_VAL);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Window_Success_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Window_Fail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.GetSourceDisplayId(), Rosen::SCREEN_ID_INVALID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Region_Success_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    RegionMirror m;
    m.regionScreenId = VS_DISPLAY_ID;
    EXPECT_CALL(sm, MakeMirrorWithRegion(_, _, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(m, ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_CreateMirror_Region_Fail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    RegionMirror m;
    m.regionScreenId = VS_DISPLAY_ID;
    EXPECT_CALL(sm, MakeMirrorWithRegion(_, _, _, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.CreateMirror(m, ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.GetSourceDisplayId(), Rosen::SCREEN_ID_INVALID);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_WindowToWindow_UpdateSuccess_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    WindowMirror tgt;
    tgt.option.windowIds_ = {1, 2};
    MirrorContext switchCtx;
    switchCtx.displayIds = {2};
    EXPECT_CALL(sm, UpdateWindowMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(tgt, switchCtx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(2));
    EXPECT_FALSE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_WindowToWindow_UpdateFail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    WindowMirror tgt;
    tgt.option.windowIds_ = {1, 2};
    EXPECT_CALL(sm, UpdateWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.SwitchMirror(tgt, ctx), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularInCapture_ResetWhitelist_001,
    TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_OK);
    EXPECT_EQ(vs.whitelistIds_.count(VS_MISSION_ID), 1u);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false, {21}), ctx), MSERR_OK);
    EXPECT_EQ(vs.whitelistIds_.count(21), 1u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularInCapture_ClearFail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_OK);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false, {21}), ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.whitelistIds_.count(VS_MISSION_ID), 1u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularInCapture_EmptyWindowIds_001,
    TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(0);
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false), ctx), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularNotCapture_Rebuild_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularNotCapture_RebuildSetWhitelist_001,
    TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false, {21}), ctx), MSERR_OK);
    EXPECT_EQ(vs.whitelistIds_.count(21), 1u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RebuildSetWhitelistFail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false, {21}), ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.whitelistIds_.count(21), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RebuildClearWhitelistFail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_OK);
    MirrorContext switchCtx;
    switchCtx.displayIds = {2};
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _))
        .Times(1)
        .WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false), switchCtx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.whitelistIds_.count(VS_MISSION_ID), 1u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularToWindow_Rebuild_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(WindowMirror{}, ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularToRegion_Rebuild_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    RegionMirror tgt;
    tgt.regionScreenId = 2;
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirrorWithRegion(_, _, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(tgt, ctx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_WindowToRegular_Rebuild_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    MirrorContext switchCtx;
    switchCtx.displayIds = {2};
    EXPECT_CALL(sm, UpdateWindowMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, StopMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, StopWindowMirror(_)).Times(2).WillRepeatedly(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, MakeMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false), switchCtx), MSERR_OK);
    EXPECT_TRUE(vs.IsCaptureScreen(2));
    EXPECT_FALSE(vs.IsCaptureScreen(VS_DISPLAY_ID));
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_SwitchMirror_RegularInCapture_SetWhitelistFail_001,
    TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(MakeRegular(false), ctx), MSERR_OK);
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_OK);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.SwitchMirror(MakeRegular(false, {21}), ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.whitelistIds_.count(21), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_AddWindow_Regular_WhitelistSuccess_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID, 12}), ctx), MSERR_OK);
    EXPECT_EQ(vs.whitelistIds_.size(), 2u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_AddWindow_Regular_WhitelistFail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.whitelistIds_.size(), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_AddWindow_WindowCurrent_Update_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    EXPECT_CALL(sm, UpdateWindowMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.AddWindow(WindowMirror{}, ctx), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_AddWindow_TypeMismatch_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).Times(0);
    EXPECT_EQ(vs.AddWindow(WindowMirror{}, ctx), MSERR_UNKNOWN);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_RemoveWindow_Window_KeepOne_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    WindowMirror tgt;
    tgt.option.windowIds_ = {1};
    EXPECT_CALL(sm, UpdateWindowMirror(_, _, _)).Times(0);
    EXPECT_EQ(vs.RemoveWindow(tgt, VS_MISSION_ID, ctx), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_RemoveWindow_Window_Update_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.CreateMirror(WindowMirror{}, ctx), MSERR_OK);
    WindowMirror tgt;
    tgt.option.windowIds_ = {1, 2};
    EXPECT_CALL(sm, UpdateWindowMirror(_, _, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.RemoveWindow(tgt, VS_MISSION_ID, ctx), MSERR_OK);
    EXPECT_EQ(std::get<WindowMirror>(vs.mirror_).option.windowIds_.size(), 2u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_RemoveWindow_Regular_KeepOne_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).Times(0);
    EXPECT_EQ(vs.RemoveWindow(MakeRegular(false), VS_MISSION_ID, ctx), MSERR_OK);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_RemoveWindow_Regular_RemoveWhitelist_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_OK);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).Times(1).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.RemoveWindow(MakeRegular(false, {VS_MISSION_ID}), VS_MISSION_ID, ctx), MSERR_OK);
    EXPECT_EQ(vs.whitelistIds_.count(VS_MISSION_ID), 0u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_RemoveWindow_Regular_RemoveFail_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, AddVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_OK));
    EXPECT_EQ(vs.AddWindow(MakeRegular(false, {VS_MISSION_ID}), ctx), MSERR_OK);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).WillOnce(Return(Rosen::DMError::DM_ERROR_INVALID_PARAM));
    EXPECT_EQ(vs.RemoveWindow(MakeRegular(false, {VS_MISSION_ID}), VS_MISSION_ID, ctx), MSERR_UNKNOWN);
    EXPECT_EQ(vs.whitelistIds_.count(VS_MISSION_ID), 1u);
}

HWTEST_F(ScreenCaptureServerFunctionTest, VirtualScreen_RemoveWindow_TypeMismatch_001, TestSize.Level2)
{
    MockScreenManagerFlowActions sm;
    VirtualScreen vs(VS_SCREEN_ID);
    MirrorContext ctx = MakeSingleDisplayCtx();
    EXPECT_CALL(sm, MakeWindowMirror(_, _, _)).Times(0);
    EXPECT_CALL(sm, RemoveVirtualScreenWhiteList(_, _)).Times(0);
    EXPECT_EQ(vs.RemoveWindow(WindowMirror{}, VS_MISSION_ID, ctx), MSERR_UNKNOWN);
}

} // namespace Media
} // namespace OHOS
