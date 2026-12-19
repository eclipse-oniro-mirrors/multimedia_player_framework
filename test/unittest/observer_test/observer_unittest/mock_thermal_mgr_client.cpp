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

#include "mock_thermal_mgr_client.h"
#include "thermal_mgr_client.h"

namespace OHOS {
namespace Media {

sptr<PowerMgr::IThermalLevelCallback> g_mockThermalListener;
int32_t g_thermalSubscribeCount = 0;
int32_t g_thermalUnsubscribeCount = 0;

sptr<PowerMgr::IThermalLevelCallback> GetMockThermalListener()
{
    return g_mockThermalListener;
}

int32_t GetThermalSubscribeCount()
{
    return g_thermalSubscribeCount;
}

int32_t GetThermalUnsubscribeCount()
{
    return g_thermalUnsubscribeCount;
}

void ResetThermalClientMock()
{
    ResetThermalClientMockFlags();
    g_mockThermalListener = nullptr;
    g_thermalSubscribeCount = 0;
    g_thermalUnsubscribeCount = 0;
}

} // namespace Media

namespace PowerMgr {

bool ThermalMgrClient::SubscribeThermalLevelCallback(const sptr<IThermalLevelCallback> &callback, bool isSync)
{
    (void)isSync;
    Media::g_thermalSubscribeCount++;
    if (Media::g_thermalClientMockFlags.subscribeFail) {
        return false;
    }
    Media::g_mockThermalListener = callback;
    return true;
}

bool ThermalMgrClient::UnSubscribeThermalLevelCallback(const sptr<IThermalLevelCallback> &callback)
{
    (void)callback;
    Media::g_thermalUnsubscribeCount++;
    return true;
}

} // namespace PowerMgr
} // namespace OHOS
