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

#ifndef MOCK_PRIVACY_KIT_H
#define MOCK_PRIVACY_KIT_H

#include <cstdint>
#include <set>
#include <string>
#include <dlfcn.h>
#include "ability_manager_client.h"

namespace OHOS {
namespace Media {

// Link-time interposition switches for PrivacyKit / AccessTokenKit::VerifyAccessToken.
// Inactive flags reproduce the un-mocked test-env behavior: privacy calls fail,
// permission verification is denied (the legacy suites never reach these paths
// with a non-root uid, so the defaults keep them green).
struct PrivacyKitMockFlags {
    bool active = false;
    bool verifyGranted = false;
    bool perPermission = false;
    std::set<std::string> grantedPerms;
    int32_t startUsingRet = -1;
    int32_t stopUsingRet = -1;
    int32_t addRecordRet = -1;
    int32_t startAbilityRet = 1;
};
inline PrivacyKitMockFlags g_privacyMockFlags;

inline void ResetPrivacyKitMockFlags()
{
    g_privacyMockFlags = PrivacyKitMockFlags{};
}

struct PrivacyKitMockGuard {
    ~PrivacyKitMockGuard()
    {
        ResetPrivacyKitMockFlags();
    }
};

} // namespace Media
} // namespace OHOS

#endif // MOCK_PRIVACY_KIT_H
