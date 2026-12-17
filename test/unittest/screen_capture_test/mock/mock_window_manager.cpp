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

#include "mock_window_manager.h"

namespace OHOS {
namespace Rosen {

namespace {
constexpr int32_t MOCK_WINDOW_RECT_POS_X = 10;
constexpr int32_t MOCK_WINDOW_RECT_POS_Y = 20;
constexpr uint32_t MOCK_WINDOW_RECT_WIDTH = 100;
constexpr uint32_t MOCK_WINDOW_RECT_HEIGHT = 200;
} // namespace

WMError WindowManager::ListWindowInfo(const WindowInfoOption& windowInfoOption,
    std::vector<sptr<WindowInfo>>& infos) const
{
    const auto& flags = OHOS::Media::g_windowManagerMockFlags;
    if (flags.active) {
        if (flags.listWindowInfoNullFront) {
            infos.push_back(nullptr);
            return flags.listWindowInfoRet;
        }
        if (flags.listWindowInfoFill) {
            sptr<WindowInfo> info = sptr<WindowInfo>::MakeSptr();
            info->windowLayoutInfo.rect.posX_ = MOCK_WINDOW_RECT_POS_X;
            info->windowLayoutInfo.rect.posY_ = MOCK_WINDOW_RECT_POS_Y;
            info->windowLayoutInfo.rect.width_ = MOCK_WINDOW_RECT_WIDTH;
            info->windowLayoutInfo.rect.height_ = MOCK_WINDOW_RECT_HEIGHT;
            infos.push_back(info);
        }
        return flags.listWindowInfoRet;
    }
    return WMError::WM_ERROR_SAMGR;
}

void WindowManager::GetFocusWindowInfo(FocusChangeInfo& focusInfo, DisplayId displayId)
{
    (void)displayId;
    const auto& flags = OHOS::Media::g_windowManagerMockFlags;
    if (flags.active && flags.focusValid) {
        focusInfo.windowId_ = flags.focusWindowId;
        focusInfo.displayId_ = flags.focusDisplayId;
    }
}

WMError WindowManager::GetDisplayIdByWindowId(const std::vector<uint64_t>& windowIds,
    std::unordered_map<uint64_t, DisplayId>& windowDisplayIdMap)
{
    (void)windowIds;
    const auto& flags = OHOS::Media::g_windowManagerMockFlags;
    if (flags.active) {
        windowDisplayIdMap = flags.windowDisplayIdMap;
        return flags.getDisplayIdByWindowIdRet;
    }
    return WMError::WM_ERROR_SAMGR;
}

WMError WindowManager::UpdateOutline(const sptr<IRemoteObject>& remoteObject,
    const OutlineParams& outlineParams)
{
    (void)remoteObject;
    (void)outlineParams;
    const auto& flags = OHOS::Media::g_windowManagerMockFlags;
    if (flags.active) {
        return flags.updateOutlineRet;
    }
    return WMError::WM_ERROR_SAMGR;
}

} // namespace Rosen
} // namespace OHOS
