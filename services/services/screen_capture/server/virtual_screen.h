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

#ifndef SCREEN_CAPTURE_VIRTUAL_SCREEN_H
#define SCREEN_CAPTURE_VIRTUAL_SCREEN_H

#include "media_errors.h"
#include "media_log.h"
#include "screen_capture.h"
#include <atomic>
#include <cstdint>
#include <screen_manager.h>
#include <set>
#include <variant>
#include <vector>

namespace OHOS {
namespace Media {

enum class Scene {
    HOME,
    SCREEN,
    WINDOW,
    APP,
    EXTENDED,
    WINDOW_CONTENT_ONLY,
    APP_CONTENT_ONLY,
    REGION,
};

inline bool IsContentOnlyScene(Scene s)
{
    return s == Scene::WINDOW_CONTENT_ONLY || s == Scene::APP_CONTENT_ONLY;
}

inline bool IsAppSelectionScene(Scene s)
{
    return s == Scene::APP || s == Scene::APP_CONTENT_ONLY;
}

inline bool IsWindowSelectionScene(Scene s)
{
    return s == Scene::WINDOW || s == Scene::WINDOW_CONTENT_ONLY;
}

struct RegularMirror {
    bool forRecord = false;
    std::vector<uint64_t> windowIds;
};

struct WindowMirror {
    Rosen::WindowMirrorOption option;
};

struct RegionMirror {
    Rosen::ScreenId regionScreenId;
    Rosen::DMRect regionArea;
};

using MirrorVariant = std::variant<RegularMirror, WindowMirror, RegionMirror>;

struct MirrorContext {
    std::vector<uint64_t> displayIds;
};

// 非线程安全：所有调用须由持有方（ScreenCaptureServer）在同一锁下串行化
class VirtualScreen {
public:
    explicit VirtualScreen(const Rosen::VirtualScreenOption &option);
    explicit VirtualScreen(Rosen::ScreenId id);
    ~VirtualScreen();

    int32_t CreateMirror(const MirrorVariant &target, const MirrorContext &ctx);
    int32_t SwitchMirror(const MirrorVariant &target, const MirrorContext &ctx);
    int32_t AddWindow(const MirrorVariant &variant, const MirrorContext &ctx);
    int32_t RemoveWindow(const MirrorVariant &variant, uint64_t missionId, const MirrorContext &ctx);

    bool IsCaptureScreen(uint64_t displayId) const;

    int32_t AddWhiteList(const std::vector<uint64_t> &windowIds);
    int32_t RemoveWhiteList(const std::vector<uint64_t> &windowIds);

    Rosen::ScreenId GetScreenId() const;
    Rosen::DMError GetError() const;
    bool IsValid() const;
    uint64_t GetSourceDisplayId() const;
    void SetSourceDisplayIds(const std::vector<uint64_t> &displayIds);

    VirtualScreen(const VirtualScreen &) = delete;
    VirtualScreen &operator=(const VirtualScreen &) = delete;
    VirtualScreen(VirtualScreen &&) = delete;
    VirtualScreen &operator=(VirtualScreen &&) = delete;

private:
    int32_t ClearWhiteList();
    void StopAllMirrors();
    // 各类型的建镜（编译期重载分派）
    int32_t Create(const RegularMirror &m, const MirrorContext &ctx);
    int32_t Create(const WindowMirror &m, const MirrorContext &ctx);
    int32_t Create(const RegionMirror &m, const MirrorContext &ctx);

    int32_t UpdateWindowMirrorTo(const Rosen::WindowMirrorOption &option, const MirrorContext &ctx);
    int32_t ApplyWindowMirrorUpdate(const MirrorVariant &variant, const MirrorContext &ctx);
    int32_t RebuildAs(const MirrorVariant &target, const MirrorContext &ctx);
    int32_t SwitchMirrorTo(const WindowMirror &, const WindowMirror &tgt, const MirrorVariant &target,
        const MirrorContext &ctx);
    int32_t SwitchMirrorTo(const RegularMirror &, const RegularMirror &tgt, const MirrorVariant &target,
        const MirrorContext &ctx);
    template <typename Cur, typename Tgt>
    int32_t SwitchMirrorTo(const Cur &, const Tgt &, const MirrorVariant &target, const MirrorContext &ctx)
    {
        return RebuildAs(target, ctx);
    }

    MirrorVariant mirror_ = RegularMirror{};
    Rosen::ScreenId screenId_ = Rosen::SCREEN_ID_INVALID;
    Rosen::DMError error_ = Rosen::DMError::DM_OK;
    std::set<uint64_t> whitelistIds_;
    std::vector<uint64_t> sourceDisplayIds_;
};

} // namespace Media
} // namespace OHOS

#endif // SCREEN_CAPTURE_VIRTUAL_SCREEN_H
