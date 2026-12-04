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
#ifndef MOCK_I_ENGINE_FACTORY_H
#define MOCK_I_ENGINE_FACTORY_H

#include <memory>
#include <string>
#include "i_lpp_video_streamer.h"

namespace OHOS {
namespace Media {
class IEngineFactory {
public:
    enum class Scene {
        SCENE_PLAYBACK,
        SCENE_AVMETADATA,
        SCENE_RECORDER,
        SCENE_AVCODEC,
        SCENE_AVCODECLIST,
        SCENE_TRANSCODER,
    };
    virtual ~IEngineFactory() = default;
    virtual int32_t Score(Scene scene, const int32_t& appUid, const std::string &uri = "")
    {
        (void)scene;
        (void)appUid;
        (void)uri;
        return 0;
    }
    virtual std::shared_ptr<ILppVideoStreamerEngine> CreateLppVideoStreamerEngine(
        int32_t appUid, int32_t appPid, uint32_t tokenId)
    {
        (void)appUid;
        (void)appPid;
        (void)tokenId;
        return nullptr;
    }
};
} // namespace Media
} // namespace OHOS
#endif // MOCK_I_ENGINE_FACTORY_H
