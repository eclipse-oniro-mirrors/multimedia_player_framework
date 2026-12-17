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

#include "mock_privacy_kit.h"
#include "accesstoken_kit.h"
#include "privacy_kit.h"

namespace OHOS {
namespace Security {
namespace AccessToken {

int32_t PrivacyKit::StartUsingPermission(AccessTokenID tokenID, const std::string& permissionName,
    int32_t pid, PermissionUsedType type, const std::string& enhancedIdentity)
{
    (void)tokenID;
    (void)permissionName;
    (void)pid;
    (void)type;
    (void)enhancedIdentity;
    const auto& flags = OHOS::Media::g_privacyMockFlags;
    return flags.active ? flags.startUsingRet : -1;
}

int32_t PrivacyKit::StopUsingPermission(AccessTokenID tokenID, const std::string& permissionName,
    int32_t pid, const std::string& enhancedIdentity)
{
    (void)tokenID;
    (void)permissionName;
    (void)pid;
    (void)enhancedIdentity;
    const auto& flags = OHOS::Media::g_privacyMockFlags;
    return flags.active ? flags.stopUsingRet : -1;
}

int32_t PrivacyKit::AddPermissionUsedRecord(AccessTokenID tokenID, const std::string& permissionName,
    int32_t successCount, int32_t failCount, bool asyncMode)
{
    (void)tokenID;
    (void)permissionName;
    (void)successCount;
    (void)failCount;
    (void)asyncMode;
    const auto& flags = OHOS::Media::g_privacyMockFlags;
    return flags.active ? flags.addRecordRet : -1;
}


int AccessTokenKit::VerifyAccessToken(AccessTokenID tokenID, const std::string& permissionName)
{
    (void)tokenID;
    const auto& flags = OHOS::Media::g_privacyMockFlags;
    if (flags.active) {
        if (flags.perPermission) {
            return flags.grantedPerms.count(permissionName) > 0 ? PERMISSION_GRANTED : PERMISSION_DENIED;
        }
        return flags.verifyGranted ? PERMISSION_GRANTED : PERMISSION_DENIED;
    }
    return PERMISSION_DENIED;
}

} // namespace AccessToken
} // namespace Security

namespace AAFwk {
ErrCode AbilityManagerClient::StartAbility(const Want& want, int requestCode, int32_t userId,
    uint64_t specifiedFullTokenId)
{
    (void)want;
    (void)requestCode;
    (void)userId;
    (void)specifiedFullTokenId;
    const auto& flags = OHOS::Media::g_privacyMockFlags;
    return flags.active ? flags.startAbilityRet : 1;
}
} // namespace AAFwk

} // namespace OHOS
