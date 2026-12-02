/*
 * Copyright (C) 2021-2026 Huawei Device Co., Ltd.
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

#include "recorder_impl.h"
#include <map>
#include "i_media_service.h"
#include "media_log.h"
#include "media_errors.h"

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_RECORDER, "RecorderImpl"};
const std::string APP_USE_COMPATIBLE_MODE = "app_use_compatible_mode";
constexpr int32_t ROTATION_BASE = 90;
}

namespace OHOS {
namespace Media {
std::shared_ptr<Recorder> RecorderFactory::CreateRecorder()
{
    std::shared_ptr<RecorderImpl> impl = std::make_shared<RecorderImpl>();
    CHECK_AND_RETURN_RET_LOG(impl != nullptr, nullptr, "failed to new RecorderImpl");

    int32_t ret = impl->Init();
    CHECK_AND_RETURN_RET_LOG(ret == MSERR_OK, nullptr, "failed to init RecorderImpl");
    return impl;
}

int32_t RecorderImpl::Init()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Init in", uniqueId_);
    HiTraceChain::SetId(traceId_);
    recorderService_ = MediaServiceFactory::GetInstance().CreateRecorderService();
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NO_MEMORY, "failed to create recorder service");
    return MSERR_OK;
}

int32_t RecorderImpl::GetAVRecorderConfig(ConfigMap &configMap)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->GetAVRecorderConfig(configMap);
}

int32_t RecorderImpl::GetLocation(Location &location)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->GetLocation(location);
}

RecorderImpl::RecorderImpl()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Instances create", uniqueId_);
    traceId_ = HiTraceChain::Begin("AVRecorder", HITRACE_FLAG_DEFAULT);
}

RecorderImpl::~RecorderImpl()
{
    if (recorderService_ != nullptr) {
        (void)MediaServiceFactory::GetInstance().DestroyRecorderService(recorderService_);
        recorderService_ = nullptr;
    }
    HiTraceChain::End(traceId_);
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Instances destroy", uniqueId_);
}

int32_t RecorderImpl::SetVideoSource(VideoSourceType source, int32_t &sourceId)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoSource in, source is %{public}d, sourceId is %{public}d",
        uniqueId_, source, sourceId);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoSource(source, sourceId);
}

int32_t RecorderImpl::SetVideoEncoder(int32_t sourceId, VideoCodecFormat encoder)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoEncoder in, sourceId is %{public}d, "
        "encoder is %{public}d", uniqueId_, sourceId, encoder);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoEncoder(sourceId, encoder);
}

int32_t RecorderImpl::SetVideoSize(int32_t sourceId, int32_t width, int32_t height)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoSize in, sourceId is %{public}d, width is %{public}d, "
        "height is %{public}d", uniqueId_, sourceId, width, height);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoSize(sourceId, width, height);
}

int32_t RecorderImpl::SetVideoFrameRate(int32_t sourceId, int32_t frameRate)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoFrameRate in, sourceId is %{public}d, "
        "frameRate is %{public}d", uniqueId_, sourceId, frameRate);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoFrameRate(sourceId, frameRate);
}

int32_t RecorderImpl::RecorderImpl::SetVideoEncodingBitRate(int32_t sourceId, int32_t rate)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoEncodingBitRate in, sourceId is %{public}d, "
        "rate is %{public}d", uniqueId_, sourceId, rate);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoEncodingBitRate(sourceId, rate);
}

int32_t RecorderImpl::RecorderImpl::SetVideoIsHdr(int32_t sourceId, bool isHdr)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoIsHdr in, sourceId is %{public}d, isHdr is %{public}d",
        uniqueId_, sourceId, isHdr);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoIsHdr(sourceId, isHdr);
}

int32_t RecorderImpl::RecorderImpl::SetVideoEnableTemporalScale(int32_t sourceId, bool enableTemporalScale)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoEnableTemporalScale in, sourceId is %{public}d, "
        "enableTemporalScale is %{public}d", uniqueId_, sourceId, enableTemporalScale);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoEnableTemporalScale(sourceId, enableTemporalScale);
}

int32_t RecorderImpl::RecorderImpl::SetVideoEnableStableQualityMode(int32_t sourceId, bool enableStableQualityMode)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoEnableStableQualityMode in, sourceId is %{public}d, "
        "enableStableQualityMode is %{public}d", uniqueId_, sourceId, enableStableQualityMode);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoEnableStableQualityMode(sourceId, enableStableQualityMode);
}

int32_t RecorderImpl::RecorderImpl::SetVideoEnableBFrame(int32_t sourceId, bool enableBFrame)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoEnableBFrame in, sourceId is %{public}d, "
        "enableBFrame is %{public}d", uniqueId_, sourceId, enableBFrame);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoEnableBFrame(sourceId, enableBFrame);
}

int32_t RecorderImpl::SetVideoSqrFactor(int32_t sourceId, int32_t sqrFactor)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetVideoSqrFactor in, sourceId is %{public}d, "
        "sqrFactor is %{public}d", uniqueId_, sourceId, sqrFactor);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoSqrFactor(sourceId, sqrFactor);
}

int32_t RecorderImpl::SetVideoEnableRoi(int32_t sourceId, bool enableRoi)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIXPTR " SetVideoEnableRoi in, sourceId is %{public}d, "
        "enableRoi is %{public}d", FAKE_POINTER(this), sourceId, enableRoi);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetVideoEnableRoi(sourceId, enableRoi);
}

int32_t RecorderImpl::SetCaptureRate(int32_t sourceId, double fps)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetCaptureRate in, sourceId is %{public}d, "
        "fps is %{public}lf", uniqueId_, sourceId, fps);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetCaptureRate(sourceId, fps);
}

sptr<OHOS::Surface> RecorderImpl::GetSurface(int32_t sourceId)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " GetSurface in, sourceId is %{public}d",
        uniqueId_, sourceId);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, nullptr, "recorderService_ is nullptr.");
    surface_ = recorderService_->GetSurface(sourceId);
    return surface_;
}

sptr<OHOS::Surface> RecorderImpl::GetMetaSurface(int32_t sourceId)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " GetMetaSurface in, sourceId is %{public}d",
        uniqueId_, sourceId);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, nullptr, "recorderService_ is nullptr.");
    metaSurface_ = recorderService_->GetMetaSurface(sourceId);
    return metaSurface_;
}

int32_t RecorderImpl::SetAudioSource(AudioSourceType source, int32_t &sourceId)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetAudioSource in, source is %{public}d, sourceId is %{public}d",
        uniqueId_, source, sourceId);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetAudioSource(source, sourceId);
}

int32_t RecorderImpl::SetAudioEncoder(int32_t sourceId, AudioCodecFormat encoder)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetAudioEncoder in, sourceId is %{public}d, "
        "encoder is %{public}d", uniqueId_, sourceId, encoder);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetAudioEncoder(sourceId, encoder);
}

int32_t RecorderImpl::SetAudioSampleRate(int32_t sourceId, int32_t rate)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetAudioSampleRate in, sourceId is %{public}d, "
        "rate is %{public}d", uniqueId_, sourceId, rate);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetAudioSampleRate(sourceId, rate);
}

int32_t RecorderImpl::SetAudioChannels(int32_t sourceId, int32_t num)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetAudioChannels in, sourceId is %{public}d, num is %{public}d",
        uniqueId_, sourceId, num);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetAudioChannels(sourceId, num);
}

int32_t RecorderImpl::SetAudioEncodingBitRate(int32_t sourceId, int32_t bitRate)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetAudioEncodingBitRate in, sourceId is %{public}d, "
        "bitRate is %{public}d", uniqueId_, sourceId, bitRate);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetAudioEncodingBitRate(sourceId, bitRate);
}

int32_t RecorderImpl::SetAudioAacProfile(int32_t sourceId, AacProfile aacProfile)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetAudioAacProfile in, sourceId is %{public}d, "
        "aacProfile is %{public}d", uniqueId_, sourceId, aacProfile);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetAudioAacProfile(sourceId, aacProfile);
}

int32_t RecorderImpl::SetMetaSource(MetaSourceType source, int32_t &sourceId)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetMetaSource in, source is %{public}d, sourceId is %{public}d",
        uniqueId_, source, sourceId);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetMetaSource(source, sourceId);
}

int32_t RecorderImpl::SetMetaConfigs(int32_t sourceId)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetMetaConfigs in, sourceId is %{public}d",
        uniqueId_, sourceId);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetMetaConfigs(sourceId);
}

int32_t RecorderImpl::SetDataSource(DataSourceType dataType, int32_t &sourceId)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetDataSource(dataType, sourceId);
}

int32_t RecorderImpl::SetUserCustomInfo(Meta &userCustomInfo)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetUserCustomInfo(userCustomInfo);
}

int32_t RecorderImpl::SetGenre(std::string &genre)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetGenre(genre);
}

int32_t RecorderImpl::SetMaxDuration(int32_t duration)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetMaxDuration in, duration is %{public}d",
        uniqueId_, duration);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetMaxDuration(duration);
}

int32_t RecorderImpl::SetOutputFormat(OutputFormatType format)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetOutputFormat in, format is %{public}d",
        uniqueId_, format);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetOutputFormat(format);
}

int32_t RecorderImpl::SetOutputFile(int32_t fd)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetOutputFile in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetOutputFile(fd);
}

int32_t RecorderImpl::SetFileGenerationMode(FileGenerationMode mode)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetFileGenerationMode in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetFileGenerationMode(mode);
}


int32_t RecorderImpl::SetNextOutputFile(int32_t fd)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetNextOutputFile in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetNextOutputFile(fd);
}

int32_t RecorderImpl::SetMaxFileSize(int64_t size)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetMaxFileSize in, size is %{public}" PRIi64 "",
        uniqueId_, size);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetMaxFileSize(size);
}

void RecorderImpl::SetLocation(float latitude, float longitude)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetLocation in", uniqueId_);
    CHECK_AND_RETURN_LOG(recorderService_ != nullptr, "recorderService_ is nullptr.");
    recorderService_->SetLocation(latitude, longitude);
    return;
}

void RecorderImpl::SetOrientationHint(int32_t rotation)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetOrientationHint in, rotation is %{public}d",
        uniqueId_, rotation);
    CHECK_AND_RETURN_LOG(recorderService_ != nullptr, "recorderService_ is nullptr.");
    recorderService_->SetOrientationHint(rotation);
    return;
}

int32_t RecorderImpl::SetRecorderCallback(const std::shared_ptr<RecorderCallback> &callback)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " SetRecorderCallback in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(callback != nullptr, MSERR_INVALID_VAL, "input callback is nullptr.");
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetRecorderCallback(callback);
}

int32_t RecorderImpl::Prepare()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Prepare in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->Prepare();
}

int32_t RecorderImpl::Start()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Start in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    if (surface_) {
        std::string surfaceAppFwkType = surface_->GetSurfaceAppFrameworkType();
        if (APP_USE_COMPATIBLE_MODE == surfaceAppFwkType) {
            GraphicTransformType type = surface_->GetTransform();
            if (type >= GraphicTransformType::GRAPHIC_ROTATE_NONE
                && type <= GraphicTransformType::GRAPHIC_ROTATE_270) {
                int32_t rotation = static_cast<int32_t>(type) * ROTATION_BASE;
                SetOrientationHint(rotation);
            }
        }
    }
    return recorderService_->Start();
}

int32_t RecorderImpl::Pause()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Pause in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->Pause();
}

int32_t RecorderImpl::Resume()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Resume in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->Resume();
}

int32_t RecorderImpl::Stop(bool block)
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Stop in, block is %{public}d",
        uniqueId_, block);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->Stop(block);
}

int32_t RecorderImpl::Reset()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Reset in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->Reset();
}

int32_t RecorderImpl::Release()
{
    MEDIA_LOGI("RecorderImpl:%{public}" PRIu64 " Release in", uniqueId_);
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    (void)recorderService_->Release();
    (void)MediaServiceFactory::GetInstance().DestroyRecorderService(recorderService_);
    recorderService_ = nullptr;
    surface_ = nullptr;
    return MSERR_OK;
}

int32_t RecorderImpl::SetFileSplitDuration(FileSplitType type, int64_t timestamp, uint32_t duration)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetFileSplitDuration(type, timestamp, duration);
}

int32_t RecorderImpl::SetParameter(int32_t sourceId, const Format &format)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetParameter(sourceId, format);
}

int32_t RecorderImpl::GetCurrentCapturerChangeInfo(AudioRecorderChangeInfo &changeInfo)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->GetCurrentCapturerChangeInfo(changeInfo);
}

int32_t RecorderImpl::GetAvailableEncoder(std::vector<EncoderCapabilityData> &encoderInfo)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->GetAvailableEncoder(encoderInfo);
}

int32_t RecorderImpl::GetMaxAmplitude(int32_t &amplitude)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->GetMaxAmplitude(amplitude);
}

int32_t RecorderImpl::IsWatermarkSupported(bool &isWatermarkSupported)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->IsWatermarkSupported(isWatermarkSupported);
}

int32_t RecorderImpl::SetWatermark(std::shared_ptr<AVBuffer> &waterMarkBuffer)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetWatermark(waterMarkBuffer);
}

int32_t RecorderImpl::AddWatermark(std::shared_ptr<AVBuffer> &watermarkBuffer, int32_t width, int32_t height,
    int32_t &watermarkCount)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->AddWatermark(watermarkBuffer, width, height, watermarkCount);
}

int32_t RecorderImpl::SetUserMeta(const std::shared_ptr<Meta> &userMeta)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetUserMeta(userMeta);
}

int32_t RecorderImpl::SetWillMuteWhenInterrupted(bool muteWhenInterrupted)
{
    CHECK_AND_RETURN_RET_LOG(recorderService_ != nullptr, MSERR_NULL_POINTER_5400102, "recorderService_ is nullptr.");
    return recorderService_->SetWillMuteWhenInterrupted(muteWhenInterrupted);
}
} // namespace Media
} // namespace OHOS
