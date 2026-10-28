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
#ifndef MOCK_LPP_VIDEO_STREAMER_LISTENER_PROXY_H
#define MOCK_LPP_VIDEO_STREAMER_LISTENER_PROXY_H

#include "i_standard_lpp_video_streamer_listener.h"
#include "lpp_video_streamer.h"
#include "nocopyable.h"

namespace OHOS {
namespace Media {
class LppVideoStreamerListenerCallback : public VideoStreamerCallback, public NoCopyable {
public:
    explicit LppVideoStreamerListenerCallback(const sptr<IStandardLppVideoStreamerListener> &listener)
        : listener_(listener) {}
    virtual ~LppVideoStreamerListenerCallback() = default;
    void OnError(int32_t errorCode, const std::string &errorMsg) override
    {
        (void)errorCode;
        (void)errorMsg;
    }
    void OnInfo(VideoStreamerOnInfoType type, int32_t extra, const Format &infoBody) override
    {
        (void)type;
        (void)extra;
        (void)infoBody;
    }
private:
    sptr<IStandardLppVideoStreamerListener> listener_ = nullptr;
};
} // namespace Media
} // namespace OHOS
#endif // MOCK_LPP_VIDEO_STREAMER_LISTENER_PROXY_H
