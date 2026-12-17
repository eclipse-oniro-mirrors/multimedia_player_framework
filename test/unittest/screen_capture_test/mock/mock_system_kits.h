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

#ifndef MOCK_SYSTEM_KITS_H
#define MOCK_SYSTEM_KITS_H

#include <cstdint>
#include <set>
#include <string>
#include <dlfcn.h>

namespace OHOS {
namespace Media {

// Link-time interposition switches for the system-kit calls the
// screen-capture server makes. Controllable behaviors:
//   - system parameter read fails          (system::GetStringParameter -> -1)
//   - system language is an invalid tag    (I18n::LocaleConfig::GetSystemLanguage -> "!!invalid!!")
//   - resource-manager factory returns null
//     (Resource::GetSystemResourceManagerNoSandBox / CreateResConfig -> nullptr)
//   - ability extension connect succeeds   (AAFwk::ExtensionManagerClient::
//     ConnectServiceExtensionAbility -> ERR_OK, drives the privacy popup path)
// Inactive flags keep the observable behavior of the un-mocked environment.
struct MiscKitMockFlags {
    bool active = false;
    bool systemParamFail = false;
    bool invalidLanguageTag = false;
    bool nullResourceManager = false;
    bool nullResConfig = false;
    bool connectExtensionOk = false;
};
inline MiscKitMockFlags g_miscMockFlags;

inline void ResetMiscKitMockFlags()
{
    g_miscMockFlags = MiscKitMockFlags{};
}

struct MiscKitMockGuard {
    ~MiscKitMockGuard()
    {
        ResetMiscKitMockFlags();
    }
};

} // namespace Media
} // namespace OHOS

#endif // MOCK_SYSTEM_KITS_H
