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

// Link-time interposition mocks for the system-kit calls the screen-capture
// server makes. The screen-capture server code is statically linked into the
// test binary, so these definitions win symbol resolution over the real .so
// libraries for those call sites. Summary of the mocked content:
//
//   | Interposed symbol                              | Library            | Mock behavior                       |
//   |------------------------------------------------|--------------------|-------------------------------------|
//   | OHOS::system::GetStringParameter               | libbegetutil       | always fail: return -1              |
//   | I18n::LocaleConfig::GetSystemLanguage          | libintl_util       | invalid tag: return "!!invalid!!";  |
//   |                                                |                    | otherwise "zh-Hans-CN"              |
//   | Resource::GetSystemResourceManagerNoSandBox    | libglobal_resmgr   | always null                         |
//   | Resource::CreateResConfig                      | libglobal_resmgr   | always null                         |
//   | AAFwk::ExtensionManagerClient::                | libextension_      | OK mode: return ERR_OK (drives the  |
//   |   ConnectServiceExtensionAbility               |   manager          |   privacy popup -> POPUP_WINDOW)    |
//
// All switches live in g_miscMockFlags (see mock_system_kits.h) and default to
// inactive; an inactive mock reproduces the un-mocked failure the test
// environment already shows, so the remaining tests are unaffected.

#include "mock_system_kits.h"
#include "extension_manager_client.h"
#include "locale_config.h"
#include "param_wrapper.h"
#include "res_config.h"
#include "resource_manager.h"

namespace OHOS {
namespace system {

int GetStringParameter(const std::string &key, std::string &value, const std::string def)
{
    (void)key;
    (void)def;
    value.clear();
    return -1;
}

} // namespace system

namespace Global {
namespace I18n {

std::string LocaleConfig::GetSystemLanguage()
{
    const auto &flags = OHOS::Media::g_miscMockFlags;
    if (flags.active && flags.invalidLanguageTag) {
        return "!!invalid!!";
    }
    return "zh-Hans-CN";
}

} // namespace I18n

namespace Resource {

ResourceManager *GetSystemResourceManagerNoSandBox()
{
    return nullptr;
}

ResConfig *CreateResConfig()
{
    return nullptr;
}

} // namespace Resource
} // namespace Global

namespace AAFwk {

ErrCode ExtensionManagerClient::ConnectServiceExtensionAbility(const Want &want,
    const sptr<IRemoteObject> &connect, const sptr<IRemoteObject> &callerToken, int32_t userId)
{
    (void)want;
    (void)connect;
    (void)callerToken;
    (void)userId;
    const auto &flags = OHOS::Media::g_miscMockFlags;
    if (flags.active && flags.connectExtensionOk) {
        return ERR_OK;
    }
    return -1;
}

} // namespace AAFwk
} // namespace OHOS
