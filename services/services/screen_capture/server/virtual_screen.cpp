/*
 * Copyright (C) 2026 Huawei Device Co., Ltd.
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

#include "virtual_screen.h"

namespace OHOS {
namespace Media {
namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_SCREENCAPTURE, "VirtualScreen"};

Rosen::Rotation ToRosenRotation(int32_t frameOrientation)
{
    switch (frameOrientation) {
        case 90:
            return Rosen::Rotation::ROTATION_90;
        case 180:
            return Rosen::Rotation::ROTATION_180;
        case 270:
            return Rosen::Rotation::ROTATION_270;
        case 0:
        default:
            return Rosen::Rotation::ROTATION_0;
    }
}
} // namespace

VirtualScreen::VirtualScreen(const Rosen::VirtualScreenOption &option)
{
    screenId_ = Rosen::ScreenManager::GetInstance().CreateVirtualScreen(option, &error_);
    whitelistIds_.insert(option.missionIds_.begin(), option.missionIds_.end());
}

VirtualScreen::VirtualScreen(Rosen::ScreenId id) : screenId_(id) {}

VirtualScreen::~VirtualScreen()
{
    StopAllMirrors();
    if (screenId_ != Rosen::SCREEN_ID_INVALID) {
        Rosen::ScreenManager::GetInstance().DestroyVirtualScreen(screenId_);
    }
}

int32_t VirtualScreen::Create(const RegularMirror &m, const MirrorContext &ctx)
{
    Rosen::ScreenId mirrorGroup = 0;
    if (m.forRecord) {
        std::vector<Rosen::ScreenId> mirrorIds = {screenId_};
        Rosen::DMError dmRet;
        if (ctx.frameOrientation != FRAME_ORIENTATION_UNSET) {
            dmRet = Rosen::ScreenManager::GetInstance().MakeMirrorForRecord(ctx.displayIds, mirrorIds, mirrorGroup,
                ToRosenRotation(ctx.frameOrientation));
        } else {
            dmRet = Rosen::ScreenManager::GetInstance().MakeMirrorForRecord(ctx.displayIds, mirrorIds, mirrorGroup);
        }
        CHECK_AND_RETURN_RET_LOG(dmRet == Rosen::DMError::DM_OK, MSERR_UNKNOWN,
            "CreateMirror MakeMirrorForRecord failed, ret:%{public}d", dmRet);
        return MSERR_OK;
    }
    Rosen::DMError dmRet;
    if (ctx.frameOrientation != FRAME_ORIENTATION_UNSET) {
        dmRet = Rosen::ScreenManager::GetInstance().MakeMirror(ctx.displayIds.front(), {screenId_}, mirrorGroup,
            ToRosenRotation(ctx.frameOrientation));
    } else {
        dmRet = Rosen::ScreenManager::GetInstance().MakeMirror(ctx.displayIds.front(), {screenId_}, mirrorGroup);
    }
    CHECK_AND_RETURN_RET_LOG(dmRet == Rosen::DMError::DM_OK, MSERR_UNKNOWN,
        "CreateMirror MakeMirror failed, ret:%{public}d", dmRet);
    return MSERR_OK;
}

int32_t VirtualScreen::Create(const WindowMirror &m, const MirrorContext &ctx)
{
    CHECK_AND_RETURN_RET_LOG(ctx.displayIds.size() == 1, MSERR_INVALID_VAL,
        "CreateMirror contentOnly requires single display");
    auto dmRet = Rosen::ScreenManager::GetInstance().MakeWindowMirror(ctx.displayIds.front(), {screenId_}, m.option);
    CHECK_AND_RETURN_RET_LOG(dmRet == Rosen::DMError::DM_OK, MSERR_UNKNOWN,
        "CreateMirror MakeWindowMirror failed, ret:%{public}d", dmRet);
    return MSERR_OK;
}

int32_t VirtualScreen::Create(const RegionMirror &m, const MirrorContext &ctx)
{
    Rosen::ScreenId screenGroupId = 0;
    auto dmRet = Rosen::ScreenManager::GetInstance().MakeMirror(m.regionScreenId, {screenId_}, m.regionArea,
        screenGroupId);
    CHECK_AND_RETURN_RET_LOG(dmRet == Rosen::DMError::DM_OK, MSERR_UNKNOWN,
        "CreateMirror region failed, ret:%{public}d", dmRet);
    return MSERR_OK;
}

int32_t VirtualScreen::CreateMirror(const MirrorVariant &target, const MirrorContext &ctx)
{
    int32_t ret = std::visit([this, &ctx](const auto &m) { return Create(m, ctx); }, target);
    if (ret == MSERR_OK) {
        mirror_ = target; // commit only on success
        sourceDisplayIds_ = {ctx.displayIds.front()};
    }
    return ret;
}

template <typename Cur, typename Tgt>
int32_t VirtualScreen::SwitchMirrorTo(const Cur &, const Tgt &, const MirrorVariant &target,
    const MirrorContext &ctx)
{
    return RebuildAs(target, ctx);
}

int32_t VirtualScreen::SwitchMirror(const MirrorVariant &target, const MirrorContext &ctx)
{
    return std::visit([this, &target, &ctx](const auto &current,
                          const auto &tgt) -> int32_t { return SwitchMirrorTo(current, tgt, target, ctx); },
        mirror_, target);
}

int32_t VirtualScreen::SwitchMirrorTo(const WindowMirror &, const WindowMirror &, const MirrorVariant &target,
    const MirrorContext &ctx)
{
    return ApplyWindowMirrorUpdate(target, ctx);
}

int32_t VirtualScreen::SwitchMirrorTo(const RegularMirror &, const RegularMirror &tgt, const MirrorVariant &target,
    const MirrorContext &ctx)
{
    if (!IsCaptureScreen(ctx.displayIds.front())) {
        return RebuildAs(target, ctx);
    }
    CHECK_AND_RETURN_RET_LOG(ClearWhiteList() == MSERR_OK, MSERR_UNKNOWN, "SwitchMirror clear whitelist failed");
    if (!tgt.windowIds.empty()) {
        CHECK_AND_RETURN_RET_LOG(AddWhiteList(tgt.windowIds) == MSERR_OK, MSERR_UNKNOWN,
            "SwitchMirror set whitelist failed");
    }
    return MSERR_OK;
}

int32_t VirtualScreen::AddWindow(const MirrorVariant &variant, const MirrorContext &ctx)
{
    return std::visit(
        [this, &ctx, &variant](const auto &current, const auto &m) -> int32_t {
            using Cur = std::decay_t<decltype(current)>;
            using Tgt = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<Cur, WindowMirror> && std::is_same_v<Tgt, WindowMirror>) {
                return ApplyWindowMirrorUpdate(variant, ctx);
            }
            if constexpr (std::is_same_v<Cur, RegularMirror> && std::is_same_v<Tgt, RegularMirror>) {
                CHECK_AND_RETURN_RET_LOG(AddWhiteList(m.windowIds) == MSERR_OK, MSERR_UNKNOWN, "AddWindow failed");
                return MSERR_OK;
            }
            // Type mismatch: caller built variant for wrong type
            return MSERR_UNKNOWN;
        },
        mirror_, variant);
}

int32_t VirtualScreen::RemoveWindow(const MirrorVariant &variant, uint64_t missionId, const MirrorContext &ctx)
{
    return std::visit(
        [this, &ctx, &variant, missionId](const auto &current, const auto &m) -> int32_t {
            using Cur = std::decay_t<decltype(current)>;
            using Tgt = std::decay_t<decltype(m)>;
            if constexpr (std::is_same_v<Cur, WindowMirror> && std::is_same_v<Tgt, WindowMirror>) {
                if (m.option.windowIds_.size() <= 1) {
                    return MSERR_OK; // keep-one
                }
                return ApplyWindowMirrorUpdate(variant, ctx);
            }
            if constexpr (std::is_same_v<Cur, RegularMirror> && std::is_same_v<Tgt, RegularMirror>) {
                if (m.windowIds.empty())
                    return MSERR_OK; // keep-one
                CHECK_AND_RETURN_RET_LOG(RemoveWhiteList({missionId}) == MSERR_OK, MSERR_UNKNOWN,
                    "RemoveWindow failed");
                return MSERR_OK;
            }
            return MSERR_UNKNOWN;
        },
        mirror_, variant);
}

int32_t VirtualScreen::UpdateWindowMirrorTo(const Rosen::WindowMirrorOption &option, const MirrorContext &ctx)
{
    auto dmRet = Rosen::ScreenManager::GetInstance().UpdateWindowMirror(ctx.displayIds.front(), {screenId_}, option);
    CHECK_AND_RETURN_RET_LOG(dmRet == Rosen::DMError::DM_OK, MSERR_UNKNOWN,
        "UpdateWindowMirrorTo failed, ret:%{public}d", dmRet);
    sourceDisplayIds_ = {ctx.displayIds.front()};
    return MSERR_OK;
}

int32_t VirtualScreen::ApplyWindowMirrorUpdate(const MirrorVariant &variant, const MirrorContext &ctx)
{
    const auto *window = std::get_if<WindowMirror>(&variant);
    CHECK_AND_RETURN_RET_LOG(window != nullptr, MSERR_UNKNOWN, "ApplyWindowMirrorUpdate requires WindowMirror");
    int32_t ret = UpdateWindowMirrorTo(window->option, ctx);
    if (ret == MSERR_OK) {
        mirror_ = variant;
    }
    return ret;
}

int32_t VirtualScreen::RebuildAs(const MirrorVariant &target, const MirrorContext &ctx)
{
    StopAllMirrors();
    sourceDisplayIds_.clear();
    CHECK_AND_RETURN_RET_LOG(ClearWhiteList() == MSERR_OK, MSERR_UNKNOWN, "RebuildAs clear whitelist failed");
    const auto *regular = std::get_if<RegularMirror>(&target);
    if (regular != nullptr && !regular->windowIds.empty()) {
        CHECK_AND_RETURN_RET_LOG(AddWhiteList(regular->windowIds) == MSERR_OK, MSERR_UNKNOWN,
            "RebuildAs set whitelist failed");
    }
    return CreateMirror(target, ctx);
}

bool VirtualScreen::IsCaptureScreen(uint64_t displayId) const
{
    return std::find(sourceDisplayIds_.begin(), sourceDisplayIds_.end(), displayId) != sourceDisplayIds_.end();
}

int32_t VirtualScreen::AddWhiteList(const std::vector<uint64_t> &windowIds)
{
    Rosen::DMError ret = Rosen::ScreenManager::GetInstance().AddVirtualScreenWhiteList(screenId_, windowIds);
    if (ret == Rosen::DMError::DM_OK) {
        whitelistIds_.insert(windowIds.begin(), windowIds.end());
        return MSERR_OK;
    }
    return MSERR_UNKNOWN;
}

int32_t VirtualScreen::RemoveWhiteList(const std::vector<uint64_t> &windowIds)
{
    Rosen::DMError ret = Rosen::ScreenManager::GetInstance().RemoveVirtualScreenWhiteList(screenId_, windowIds);
    if (ret == Rosen::DMError::DM_OK) {
        for (const auto &windowId : windowIds) {
            whitelistIds_.erase(windowId);
        }
        return MSERR_OK;
    }
    return MSERR_UNKNOWN;
}

int32_t VirtualScreen::ClearWhiteList()
{
    if (whitelistIds_.empty()) {
        return MSERR_OK;
    }
    std::vector<uint64_t> windowIds(whitelistIds_.begin(), whitelistIds_.end());
    Rosen::DMError ret = Rosen::ScreenManager::GetInstance().RemoveVirtualScreenWhiteList(screenId_, windowIds);
    if (ret == Rosen::DMError::DM_OK) {
        whitelistIds_.clear();
        return MSERR_OK;
    }
    return MSERR_UNKNOWN;
}

void VirtualScreen::StopAllMirrors()
{
    if (screenId_ != Rosen::SCREEN_ID_INVALID) {
        std::vector<Rosen::ScreenId> screenIds = {screenId_};
        Rosen::ScreenManager::GetInstance().StopMirror(screenIds);
        Rosen::ScreenManager::GetInstance().StopWindowMirror(screenIds);
    }
}

Rosen::ScreenId VirtualScreen::GetScreenId() const
{
    return screenId_;
}

Rosen::DMError VirtualScreen::GetError() const
{
    return error_;
}

bool VirtualScreen::IsValid() const
{
    return screenId_ != Rosen::SCREEN_ID_INVALID;
}

uint64_t VirtualScreen::GetSourceDisplayId() const
{
    return sourceDisplayIds_.empty() ? Rosen::SCREEN_ID_INVALID : sourceDisplayIds_.front();
}

void VirtualScreen::SetSourceDisplayIds(const std::vector<uint64_t> &displayIds)
{
    sourceDisplayIds_ = displayIds;
}

} // namespace Media
} // namespace OHOS
