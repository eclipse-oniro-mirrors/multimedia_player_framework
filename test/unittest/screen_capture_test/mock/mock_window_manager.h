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

#ifndef MOCK_WINDOW_MANAGER_H
#define MOCK_WINDOW_MANAGER_H

#include "window_manager.h"
#include <unordered_map>

namespace OHOS {
namespace Media {

// Link-time interposition switches for Rosen::WindowManager methods. The
// screen-capture server code is statically linked into the test binary, so
// the mock definitions in mock_window_manager.cpp win symbol resolution over
// libwm.z.so for those call sites. Inactive flags keep the observable
// behavior of the un-mocked test environment (IPC failure / empty results).
struct WindowManagerMockFlags {
    bool active = false;
    Rosen::WMError listWindowInfoRet = Rosen::WMError::WM_ERROR_SAMGR;
    bool listWindowInfoFill = false;
    bool listWindowInfoNullFront = false;
    int32_t focusWindowId = -1;
    uint64_t focusDisplayId = 0;
    bool focusValid = false;
    Rosen::WMError getDisplayIdByWindowIdRet = Rosen::WMError::WM_ERROR_SAMGR;
    std::unordered_map<uint64_t, uint64_t> windowDisplayIdMap;
    Rosen::WMError updateOutlineRet = Rosen::WMError::WM_ERROR_SAMGR;
};
inline WindowManagerMockFlags g_windowManagerMockFlags;

inline void ResetWindowManagerMockFlags()
{
    g_windowManagerMockFlags = WindowManagerMockFlags{};
}

struct WindowManagerMockGuard {
    ~WindowManagerMockGuard()
    {
        ResetWindowManagerMockFlags();
    }
};

} // namespace Media
} // namespace OHOS

#endif // MOCK_WINDOW_MANAGER_H
