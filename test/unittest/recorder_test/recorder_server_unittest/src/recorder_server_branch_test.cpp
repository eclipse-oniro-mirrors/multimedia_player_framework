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

#include "recorder_server_unit_test.h"
#include <fcntl.h>
#include <unistd.h>
#include "media_errors.h"
#include "media_log.h"
#include "recorder_utils.h"

using namespace OHOS;
using namespace OHOS::Media;
using namespace std;
using namespace testing::ext;
using namespace OHOS::Media::RecorderTestParam;

namespace OHOS {
namespace Media {

/**
 * @tc.name: Coverage3_SetAudioDataSource_WrongStatus_001
 * @tc.desc: Coverage3 SetAudioDataSource WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetAudioDataSource_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    std::shared_ptr<IAudioDataSource> audioSource = nullptr;
    int32_t sourceId = 0;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetAudioDataSource(audioSource, sourceId));
}

/**
 * @tc.name: Coverage3_SetAudioDataSource_EngineNull_001
 * @tc.desc: Coverage3 SetAudioDataSource EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetAudioDataSource_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_INITIALIZED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    std::shared_ptr<IAudioDataSource> audioSource = nullptr;
    int32_t sourceId = 0;
    int32_t result = RS()->SetAudioDataSource(audioSource, sourceId);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetFileGenerationMode_WrongStatus_001
 * @tc.desc: Coverage3 SetFileGenerationMode WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetFileGenerationMode_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_INITIALIZED;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetFileGenerationMode(FileGenerationMode::APP_CREATE));
}

/**
 * @tc.name: Coverage3_SetFileGenerationMode_EngineNull_001
 * @tc.desc: Coverage3 SetFileGenerationMode EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetFileGenerationMode_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetFileGenerationMode(FileGenerationMode::APP_CREATE);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetFileGenerationMode_NoVideo_001
 * @tc.desc: Coverage3 SetFileGenerationMode NoVideo 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetFileGenerationMode_NoVideo_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    bool savedWithVideo = RS()->config_.withVideo;
    RS()->config_.withVideo = false;
    int32_t result = RS()->SetFileGenerationMode(FileGenerationMode::APP_CREATE);
    RS()->config_.withVideo = savedWithVideo;
    EXPECT_EQ(MSERR_INVALID_OPERATION, result);
}


/**
 * @tc.name: Coverage3_SetNextOutputFile_EngineNull_001
 * @tc.desc: Coverage3 SetNextOutputFile EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetNextOutputFile_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetNextOutputFile(1);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetMaxFileSize_EngineNull_001
 * @tc.desc: Coverage3 SetMaxFileSize EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetMaxFileSize_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetMaxFileSize(1048576);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetOutputFile_EngineNull_001
 * @tc.desc: Coverage3 SetOutputFile EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetOutputFile_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetOutputFile(1);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetMetaMimeType_EngineNull_001
 * @tc.desc: Coverage3 SetMetaMimeType EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetMetaMimeType_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetMetaMimeType(0, "test/mime");
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetMetaTimedKey_EngineNull_001
 * @tc.desc: Coverage3 SetMetaTimedKey EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetMetaTimedKey_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetMetaTimedKey(0, "test_key");
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetMetaSourceTrackMime_EngineNull_001
 * @tc.desc: Coverage3 SetMetaSourceTrackMime EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetMetaSourceTrackMime_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetMetaSourceTrackMime(0, "video/avc");
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetWatermark_EngineNull_001
 * @tc.desc: Coverage3 SetWatermark EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetWatermark_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_PREPARED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    std::shared_ptr<AVBuffer> buffer;
    int32_t result = RS()->SetWatermark(buffer);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_INVALID_VAL, result);
}

/**
 * @tc.name: Coverage3_AddWatermark_EngineNull_001
 * @tc.desc: Coverage3 AddWatermark EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_AddWatermark_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    std::shared_ptr<AVBuffer> buffer;
    int32_t watermarkCount = 0;
    int32_t result = RS()->AddWatermark(buffer, 100, 100, watermarkCount);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_INVALID_VAL, result);
}

/**
 * @tc.name: Coverage3_SetUserMeta_EngineNull_001
 * @tc.desc: Coverage3 SetUserMeta EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetUserMeta_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_PREPARED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    std::shared_ptr<Meta> userMeta = std::make_shared<Meta>();
    ASSERT_NE(nullptr, userMeta);
    int32_t result = RS()->SetUserMeta(userMeta);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetMaxDuration_EngineNull_001
 * @tc.desc: Coverage3 SetMaxDuration EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetMaxDuration_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetMaxDuration(60);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetCaptureRate_EngineNull_001
 * @tc.desc: Coverage3 SetCaptureRate EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetCaptureRate_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetCaptureRate(0, 30.0);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetFileSplitDuration_WrongStatus_001
 * @tc.desc: Coverage3 SetFileSplitDuration WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetFileSplitDuration_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_INITIALIZED;
    EXPECT_EQ(MSERR_INVALID_OPERATION,
        RS()->SetFileSplitDuration(FileSplitType::FILE_SPLIT_POST, 0, 1000));
}

/**
 * @tc.name: Coverage3_SetFileSplitDuration_EngineNull_001
 * @tc.desc: Coverage3 SetFileSplitDuration EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetFileSplitDuration_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_RECORDING;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetFileSplitDuration(FileSplitType::FILE_SPLIT_POST, 0, 1000);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_OK, result);
}

/**
 * @tc.name: Coverage3_GetMaxAmplitude_EngineNull_001
 * @tc.desc: Coverage3 GetMaxAmplitude EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_GetMaxAmplitude_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_RECORDING;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t amplitude = 0;
    int32_t result = RS()->GetMaxAmplitude(amplitude);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_GetCurrentCapturerChangeInfo_EngineNull_001
 * @tc.desc: Coverage3 GetCurrentCapturerChangeInfo EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_GetCurrentCapturerChangeInfo_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_RECORDING;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    AudioRecorderChangeInfo changeInfo;
    int32_t result = RS()->GetCurrentCapturerChangeInfo(changeInfo);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_IsWatermarkSupported_EngineNull_001
 * @tc.desc: Coverage3 IsWatermarkSupported EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_IsWatermarkSupported_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    bool supported = false;
    int32_t result = RS()->IsWatermarkSupported(supported);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_TransmitQos_EngineNull_001
 * @tc.desc: Coverage3 TransmitQos EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_TransmitQos_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->TransmitQos(QOS::QosLevel::QOS_USER_INTERACTIVE);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_OK, result);
}

/**
 * @tc.name: Coverage3_GetSurface_EngineNull_001
 * @tc.desc: Coverage3 GetSurface EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_GetSurface_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_PREPARED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    auto surface = RS()->GetSurface(0);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(nullptr, surface);
    EXPECT_EQ(RecorderServer::REC_PREPARED, RS()->status_);
}

/**
 * @tc.name: Coverage3_GetMetaSurface_EngineNull_001
 * @tc.desc: Coverage3 GetMetaSurface EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_GetMetaSurface_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_PREPARED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    auto surface = RS()->GetMetaSurface(0);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(nullptr, surface);
    EXPECT_EQ(RecorderServer::REC_PREPARED, RS()->status_);
}

/**
 * @tc.name: Coverage3_SetWillMuteWhenInterrupted_EngineNull_001
 * @tc.desc: Coverage3 SetWillMuteWhenInterrupted EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetWillMuteWhenInterrupted_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->SetWillMuteWhenInterrupted(true);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetGenre_EngineNull_001
 * @tc.desc: Coverage3 SetGenre EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetGenre_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    std::string genre = "test";
    int32_t result = RS()->SetGenre(genre);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_SetUserCustomInfo_EngineNull_001
 * @tc.desc: Coverage3 SetUserCustomInfo EngineNull 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetUserCustomInfo_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    Meta customInfo;
    int32_t result = RS()->SetUserCustomInfo(customInfo);
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
}

/**
 * @tc.name: Coverage3_OnInfo_NullCallback_001
 * @tc.desc: Coverage3 OnInfo NullCallback 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_OnInfo_NullCallback_001, TestSize.Level2)
{
    auto savedCb = RS()->recorderCb_;
    RS()->recorderCb_ = nullptr;
    RS()->OnInfo(IRecorderEngineObs::InfoType::MAX_DURATION_APPROACHING, 0);
    RS()->recorderCb_ = savedCb;
    auto cb2 = std::make_shared<RecorderCallbackTest>();
    ASSERT_NE(nullptr, cb2);
    RS()->recorderCb_ = cb2;
    RS()->OnInfo(IRecorderEngineObs::InfoType::MAX_DURATION_APPROACHING, 42);
    RS()->recorderCb_ = savedCb;
    EXPECT_EQ(42, cb2->infoExtra_);
}

/**
 * @tc.name: Coverage3_OnAudioCaptureChange_NullCallback_001
 * @tc.desc: Coverage3 OnAudioCaptureChange NullCallback 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_OnAudioCaptureChange_NullCallback_001, TestSize.Level2)
{
    auto savedCb = RS()->recorderCb_;
    RS()->recorderCb_ = nullptr;
    AudioRecorderChangeInfo changeInfo;
    RS()->OnAudioCaptureChange(changeInfo);
    RS()->recorderCb_ = savedCb;
    auto cb2 = std::make_shared<RecorderCallbackTest>();
    ASSERT_NE(nullptr, cb2);
    RS()->recorderCb_ = cb2;
    RS()->OnAudioCaptureChange(changeInfo);
    RS()->recorderCb_ = savedCb;
    EXPECT_TRUE(cb2->audioCaptureChangeCalled_);
}

/**
 * @tc.name: Coverage3_GetStatusDescription_Illegal_001
 * @tc.desc: Coverage3 GetStatusDescription Illegal 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_GetStatusDescription_Illegal_001, TestSize.Level2)
{
    const std::string& desc = RS()->GetStatusDescription(static_cast<RecorderServer::RecStatus>(999));
    EXPECT_EQ(std::string("PLAYER_STATUS_ILLEGAL"), desc);
}

/**
 * @tc.name: Coverage3_OnError_WithCallback_001
 * @tc.desc: Coverage3 OnError WithCallback 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_OnError_WithCallback_001, TestSize.Level2)
{
    auto cb = std::make_shared<RecorderCallbackTest>();
    ASSERT_NE(nullptr, cb);
    auto savedCb = RS()->recorderCb_;
    RS()->recorderCb_ = cb;
    RS()->OnError(IRecorderEngineObs::ErrorType::ERROR_INTERNAL, MSERR_UNKNOWN);
    RS()->recorderCb_ = savedCb;
    EXPECT_EQ(MSERR_UNKNOWN, cb->GetErrorCode());
}

/**
 * @tc.name: Coverage3_SetVideoSource_WrongStatus_001
 * @tc.desc: Coverage3 SetVideoSource WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetVideoSource_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    int32_t sourceId = 0;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetVideoSource(VIDEO_SOURCE_SURFACE_YUV, sourceId));
}

/**
 * @tc.name: Coverage3_SetAudioSource_WrongStatus_001
 * @tc.desc: Coverage3 SetAudioSource WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetAudioSource_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    int32_t sourceId = 0;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetAudioSource(AUDIO_SOURCE_DEFAULT, sourceId));
}

/**
 * @tc.name: Coverage3_SetOutputFormat_WrongStatus_001
 * @tc.desc: Coverage3 SetOutputFormat WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetOutputFormat_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetOutputFormat(FORMAT_MPEG_4));
}

/**
 * @tc.name: Coverage3_SetMetaSource_WrongStatus_001
 * @tc.desc: Coverage3 SetMetaSource WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetMetaSource_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    int32_t sourceId = 0;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetMetaSource(MetaSourceType::VIDEO_META_MAKER_INFO, sourceId));
}

/**
 * @tc.name: Coverage3_SetRecorderCallback_WrongStatus_001
 * @tc.desc: Coverage3 SetRecorderCallback WrongStatus 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetRecorderCallback_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_RECORDING;
    auto cb = std::make_shared<RecorderCallbackTest>();
    ASSERT_NE(nullptr, cb);
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->SetRecorderCallback(cb));
}

/**
 * @tc.name: Coverage3_SetVideoIsHdr_False_001
 * @tc.desc: Coverage3 SetVideoIsHdr False 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetVideoIsHdr_False_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->taskQue_.Stop();
    int32_t result = RS()->SetVideoIsHdr(0, false);
    RS()->taskQue_.Start();
    EXPECT_EQ(MSERR_TASK_QUEUE_ERROR_5400102, result);
}

/**
 * @tc.name: Coverage3_SetVideoEnableTemporalScale_False_001
 * @tc.desc: Coverage3 SetVideoEnableTemporalScale False 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetVideoEnableTemporalScale_False_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->taskQue_.Stop();
    int32_t result = RS()->SetVideoEnableTemporalScale(0, false);
    RS()->taskQue_.Start();
    EXPECT_EQ(MSERR_TASK_QUEUE_ERROR_5400102, result);
}

/**
 * @tc.name: Coverage3_SetVideoEnableRoi_False_001
 * @tc.desc: Coverage3 SetVideoEnableRoi False 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetVideoEnableRoi_False_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->taskQue_.Stop();
    int32_t result = RS()->SetVideoEnableRoi(0, false);
    RS()->taskQue_.Start();
    EXPECT_EQ(MSERR_TASK_QUEUE_ERROR_5400102, result);
}

/**
 * @tc.name: Coverage3_SetVideoEnableStableQualityMode_False_001
 * @tc.desc: Coverage3 SetVideoEnableStableQualityMode False 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetVideoEnableStableQualityMode_False_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->taskQue_.Stop();
    int32_t result = RS()->SetVideoEnableStableQualityMode(0, false);
    RS()->taskQue_.Start();
    EXPECT_EQ(MSERR_TASK_QUEUE_ERROR_5400102, result);
}

/**
 * @tc.name: Coverage3_SetVideoEnableBFrame_False_001
 * @tc.desc: Coverage3 SetVideoEnableBFrame False 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_SetVideoEnableBFrame_False_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->taskQue_.Stop();
    int32_t result = RS()->SetVideoEnableBFrame(0, false);
    RS()->taskQue_.Start();
    EXPECT_EQ(MSERR_TASK_QUEUE_ERROR_5400102, result);
}

#ifdef SUPPORT_RECORDER_CREATE_FILE
/**
 * @tc.name: FdLifecycle_Reset_ReleasesSelfBuiltFd_001
 * @tc.desc: FdLifecycle Reset ReleasesSelfBuiltFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_Reset_ReleasesSelfBuiltFd_001, TestSize.Level2)
{
    std::string path = RECORDER_ROOT + "fdlifecycle_reset_001.mp4";
    int32_t fd = open(path.c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(fd >= 0);
    RS()->status_ = RecorderServer::REC_RECORDING;
    RS()->config_.fileGenerationMode = FileGenerationMode::AUTO_CREATE_CAMERA_SCENE;
    RS()->config_.url = fd;
    RS()->config_.uri = "file://media/Photo/12345";
    RS()->config_.photoAssetProxy = nullptr;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    EXPECT_EQ(MSERR_OK, RS()->Reset());
    EXPECT_EQ(-1, RS()->config_.url);
    EXPECT_TRUE(RS()->config_.uri.empty());
    EXPECT_TRUE(RS()->config_.photoAssetProxy == nullptr);
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_Stop_Success_ClearsFd_001
 * @tc.desc: FdLifecycle Stop Success ClearsFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_Stop_Success_ClearsFd_001, TestSize.Level2)
{
    std::string path = RECORDER_ROOT + "fdlifecycle_stop_success_001.mp4";
    int32_t fd = open(path.c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(fd >= 0);
    RS()->status_ = RecorderServer::REC_RECORDING;
    RS()->config_.fileGenerationMode = FileGenerationMode::AUTO_CREATE_CAMERA_SCENE;
    RS()->config_.url = fd;
    RS()->config_.uri = "file://media/Photo/23456";
    RS()->config_.photoAssetProxy = nullptr;
    RS()->config_.withVideo = true;
    auto savedCb = RS()->recorderCb_;
    RS()->recorderCb_ = std::make_shared<RecorderCallbackTest>();
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    EXPECT_EQ(MSERR_OK, RS()->Stop(false));
    EXPECT_EQ(-1, RS()->config_.url);
    EXPECT_TRUE(RS()->config_.uri.empty());
    RS()->recorderCb_ = savedCb;
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_Stop_Failure_ClearsFd_001
 * @tc.desc: FdLifecycle Stop Failure ClearsFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_Stop_Failure_ClearsFd_001, TestSize.Level2)
{
    std::string path = RECORDER_ROOT + "fdlifecycle_stop_failure_001.mp4";
    int32_t fd = open(path.c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(fd >= 0);
    RS()->status_ = RecorderServer::REC_RECORDING;
    RS()->config_.fileGenerationMode = FileGenerationMode::AUTO_CREATE_CAMERA_SCENE;
    RS()->config_.url = fd;
    RS()->config_.uri = "file://media/Photo/34567";
    RS()->config_.photoAssetProxy = nullptr;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_UNKNOWN;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    int32_t ret = RS()->Stop(false);
    EXPECT_NE(MSERR_OK, ret);
    EXPECT_EQ(-1, RS()->config_.url);
    EXPECT_TRUE(RS()->config_.uri.empty());
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_SetOutputFile_Switch_ReleasesOldFd_001
 * @tc.desc: FdLifecycle SetOutputFile Switch ReleasesOldFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_SetOutputFile_Switch_ReleasesOldFd_001, TestSize.Level2)
{
    std::string path = RECORDER_ROOT + "fdlifecycle_switch_001.mp4";
    int32_t oldFd = open(path.c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(oldFd >= 0);
    int32_t appFd = open((RECORDER_ROOT + "fdlifecycle_switch_app_001.mp4").c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(appFd >= 0);
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->config_.fileGenerationMode = FileGenerationMode::AUTO_CREATE_CAMERA_SCENE;
    RS()->config_.url = oldFd;
    RS()->config_.uri = "file://media/Photo/45678";
    RS()->config_.photoAssetProxy = nullptr;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    EXPECT_EQ(MSERR_OK, RS()->SetOutputFile(appFd));
    EXPECT_EQ(appFd, RS()->config_.url);
    EXPECT_EQ(FileGenerationMode::APP_CREATE, RS()->config_.fileGenerationMode);
    EXPECT_TRUE(RS()->config_.uri.empty());
    close(appFd);
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_AppCreate_Reset_DoesNotCloseAppFd_001
 * @tc.desc: FdLifecycle AppCreate Reset DoesNotCloseAppFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_AppCreate_Reset_DoesNotCloseAppFd_001, TestSize.Level2)
{
    std::string path = RECORDER_ROOT + "fdlifecycle_appcreate_001.mp4";
    int32_t appFd = open(path.c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(appFd >= 0);
    RS()->status_ = RecorderServer::REC_RECORDING;
    RS()->config_.fileGenerationMode = FileGenerationMode::APP_CREATE;
    RS()->config_.url = appFd;
    RS()->config_.uri = "";
    RS()->config_.photoAssetProxy = nullptr;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    EXPECT_EQ(MSERR_OK, RS()->Reset());
    EXPECT_EQ(appFd, RS()->config_.url);
    EXPECT_NE(-1, lseek(appFd, 0, SEEK_CUR));
    close(appFd);
    RS()->config_.url = -1;
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_Release_ReleasesSelfBuiltFd_001
 * @tc.desc: FdLifecycle Release ReleasesSelfBuiltFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_Release_ReleasesSelfBuiltFd_001, TestSize.Level2)
{
    std::string path = RECORDER_ROOT + "fdlifecycle_release_001.mp4";
    int32_t fd = open(path.c_str(), O_RDWR | O_CREAT, 0666);
    ASSERT_TRUE(fd >= 0);
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->config_.fileGenerationMode = FileGenerationMode::AUTO_CREATE_CAMERA_SCENE;
    RS()->config_.url = fd;
    RS()->config_.uri = "file://media/Photo/56789";
    RS()->config_.photoAssetProxy = nullptr;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    EXPECT_EQ(MSERR_OK, RS()->Release());
    EXPECT_EQ(-1, RS()->config_.url);
    EXPECT_TRUE(RS()->config_.uri.empty());
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_SetFileGenerationMode_Success_001
 * @tc.desc: FdLifecycle SetFileGenerationMode Success 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_SetFileGenerationMode_Success_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    int32_t ret = RS()->SetFileGenerationMode(FileGenerationMode::AUTO_CREATE_CAMERA_SCENE);
    EXPECT_EQ(MSERR_OK, ret);
    EXPECT_TRUE(RS()->config_.url >= 0);
    EXPECT_FALSE(RS()->config_.uri.empty());
    EXPECT_TRUE(RS()->config_.photoAssetProxy != nullptr);
    EXPECT_EQ(FileGenerationMode::AUTO_CREATE_CAMERA_SCENE, RS()->config_.fileGenerationMode);
 
    int32_t resetRet = RS()->Reset();
    EXPECT_EQ(MSERR_OK, resetRet);
    EXPECT_EQ(-1, RS()->config_.url);
    EXPECT_TRUE(RS()->config_.uri.empty());
    EXPECT_TRUE(RS()->config_.photoAssetProxy == nullptr);
 
    RS()->recorderEngine_ = std::move(saved);
}
 
/**
 * @tc.name: FdLifecycle_SetFileGenerationMode_RepeatClosesPriorFd_001
 * @tc.desc: FdLifecycle SetFileGenerationMode RepeatClosesPriorFd 001
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, FdLifecycle_SetFileGenerationMode_RepeatClosesPriorFd_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->config_.withVideo = true;
 
    auto mock = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock);
    mock->retInt_ = MSERR_OK;
    auto saved = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = std::move(mock);
 
    int32_t ret1 = RS()->SetFileGenerationMode(FileGenerationMode::AUTO_CREATE_CAMERA_SCENE);
    EXPECT_EQ(MSERR_OK, ret1);
    EXPECT_TRUE(RS()->config_.url >= 0);
    EXPECT_TRUE(RS()->config_.photoAssetProxy != nullptr);
    EXPECT_EQ(MSERR_OK, RS()->Reset());
 
    RS()->status_ = RecorderServer::REC_CONFIGURED;
    RS()->config_.withVideo = true;
    auto mock2 = std::make_unique<MockRecorderEngine>();
    ASSERT_NE(nullptr, mock2);
    mock2->retInt_ = MSERR_OK;
    RS()->recorderEngine_ = std::move(mock2);
 
    int32_t ret2 = RS()->SetFileGenerationMode(FileGenerationMode::AUTO_CREATE_CAMERA_SCENE);
    EXPECT_EQ(MSERR_OK, ret2);
    EXPECT_TRUE(RS()->config_.url >= 0);
    EXPECT_TRUE(RS()->config_.photoAssetProxy != nullptr);
    EXPECT_EQ(MSERR_OK, RS()->Reset());
 
    RS()->recorderEngine_ = std::move(saved);
}
#endif // SUPPORT_RECORDER_CREATE_FILE


/**
 * @tc.name: Coverage3_Start_WrongStatus_001
 * @tc.desc: Start guard (moved before shutdown-callback registration): status_ != REC_PREPARED
 *           returns MSERR_INVALID_OPERATION and leaves status_ unchanged.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_Start_WrongStatus_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_INITIALIZED;
    EXPECT_EQ(MSERR_INVALID_OPERATION, RS()->Start());
    EXPECT_EQ(RecorderServer::REC_INITIALIZED, RS()->status_);
}

/**
 * @tc.name: Coverage3_Start_EngineNull_001
 * @tc.desc: Start guard (moved before shutdown-callback registration): null recorderEngine_
 *           returns MSERR_NULL_POINTER_5400101.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_Start_EngineNull_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_PREPARED;
    auto savedEngine = std::move(RS()->recorderEngine_);
    RS()->recorderEngine_ = nullptr;
    int32_t result = RS()->Start();
    RS()->recorderEngine_ = std::move(savedEngine);
    EXPECT_EQ(MSERR_NULL_POINTER_5400101, result);
    EXPECT_EQ(RecorderServer::REC_PREPARED, RS()->status_);
}

#ifdef SUPPORT_RECORDER_CREATE_FILE
/**
 * @tc.name: Coverage3_Start_CameraOutputStateFail_001
 * @tc.desc: Start guard (moved before shutdown-callback registration): fileGenerationMode is
 *           not APP_CREATE and camera video output is not started, so CheckCameraOutputState
 *           fails and Start returns MSERR_INVALID_OPERATION.
 * @tc.type: FUNC
 * @tc.require:
 */
HWTEST_F(RecorderServerUnitTest, Coverage3_Start_CameraOutputStateFail_001, TestSize.Level2)
{
    RS()->status_ = RecorderServer::REC_PREPARED;
    ASSERT_NE(RS()->recorderEngine_, nullptr);
    auto savedMode = RS()->config_.fileGenerationMode;
    RS()->config_.fileGenerationMode = FileGenerationMode::AUTO_CREATE_CAMERA_SCENE;
    int32_t result = RS()->Start();
    RS()->config_.fileGenerationMode = savedMode;
    EXPECT_EQ(MSERR_INVALID_OPERATION, result);
    EXPECT_EQ(RecorderServer::REC_PREPARED, RS()->status_);
}
#endif // SUPPORT_RECORDER_CREATE_FILE

} // namespace Media
} // namespace OHOS
