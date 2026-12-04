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
#include "lpp_common.h"
#include "message_parcel.h"

namespace OHOS {
namespace Media {

int32_t LppDataPacket::GetRemainedCapacity()
{
    return 0;
}

bool LppDataPacket::AppendOneBuffer(const std::shared_ptr<AVBuffer> &buffer)
{
    (void)buffer;
    return false;
}

bool LppDataPacket::WriteToMessageParcel(MessageParcel &parcel)
{
    (void)parcel;
    return true;
}

bool LppDataPacket::ReadFromMessageParcel(MessageParcel &parcel)
{
    (void)parcel;
    return true;
}

bool LppDataPacket::WriteToByteBuffer(std::shared_ptr<AVBuffer> &buffer)
{
    (void)buffer;
    return false;
}

bool LppDataPacket::ReadFromByteBuffer(uint8_t *buffer, int32_t capacity)
{
    (void)buffer;
    (void)capacity;
    return false;
}

bool LppDataPacket::IsEmpty()
{
    return true;
}

bool LppDataPacket::WriteOneFrameToAVBuffer(std::shared_ptr<AVBuffer> &buffer)
{
    (void)buffer;
    return false;
}

void LppDataPacket::Clear()
{
    flag_.clear();
    pts_.clear();
    size_.clear();
    memory_ = nullptr;
    buffer_ = nullptr;
    dataOffset_ = 0;
    vectorReadIndex_ = 0;
}

void LppDataPacket::Init(std::string streamerId)
{
    streamerId_ = streamerId;
}

void LppDataPacket::Init()
{
    dataOffset_ = 0;
    vectorReadIndex_ = 0;
}

void LppDataPacket::Disable()
{
    inUser_ = false;
}

void LppDataPacket::Enable()
{
    inUser_ = true;
}

bool LppDataPacket::IsEnable()
{
    return inUser_;
}

void LppDataPacket::DumpAVBufferToFile(const std::string& para,
    const std::shared_ptr<AVBuffer>& buffer, const bool isClient)
{
    (void)para;
    (void)buffer;
    (void)isClient;
}

bool LppDataPacket::WriteVector(MessageParcel &parcel)
{
    (void)parcel;
    return true;
}

bool LppDataPacket::ReadVector(MessageParcel &parcel)
{
    (void)parcel;
    return true;
}

bool LppDataPacket::IsEos()
{
    return false;
}

bool LppDataPacket::WriteOneFrameToAVBuffer(std::shared_ptr<AVBuffer> &avbuffer, int& offset)
{
    (void)avbuffer;
    (void)offset;
    return false;
}

} // namespace Media
} // namespace OHOS
