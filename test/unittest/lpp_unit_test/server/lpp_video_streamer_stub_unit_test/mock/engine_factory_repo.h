/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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
#ifndef MOCK_ENGINE_FACTORY_REPO_H
#define MOCK_ENGINE_FACTORY_REPO_H

#include <memory>
#include <string>
#include "i_engine_factory.h"

namespace OHOS {
namespace Media {
class EngineFactoryRepo {
public:
    static EngineFactoryRepo &Instance()
    {
        static EngineFactoryRepo instance;
        return instance;
    }
    std::shared_ptr<IEngineFactory> GetEngineFactory(IEngineFactory::Scene scene, const int32_t& appUid,
        const std::string &uri = "")
    {
        (void)scene;
        (void)appUid;
        (void)uri;
        return nullptr;
    }
private:
    EngineFactoryRepo() = default;
    ~EngineFactoryRepo() = default;
};
} // namespace Media
} // namespace OHOS
#endif // MOCK_ENGINE_FACTORY_REPO_H
