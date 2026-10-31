/*
 * Copyright (C) 2025 Huawei Device Co., Ltd.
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

#include "av_thumbnail_generator_unittest.h"

#include "buffer/avbuffer_common.h"
#include "common/media_source.h"
#include "ibuffer_consumer_listener.h"
#include "graphic_common_c.h"
#include "media_errors.h"
#include "media_log.h"
#include "media_description.h"
#include "meta/meta.h"
#include "meta/meta_key.h"
#include "plugin/plugin_time.h"
#include "sync_fence.h"
#include "uri_helper.h"

#include "v1_0/cm_color_space.h"
#include "v1_0/hdr_static_metadata.h"
#include "v1_0/buffer_handle_meta_key_type.h"

using namespace OHOS;
using namespace OHOS::Media;
using namespace std;
using namespace testing;
using namespace testing::ext;
 
namespace OHOS {
namespace Media {
namespace Test {
static const int32_t NUM_TEST = 1000;
static const int64_t ERR_OK = 0;
void AVThumbnailGeneratorUnitTest::SetUpTestCase(void) {}
 
void AVThumbnailGeneratorUnitTest::TearDownTestCase(void) {}
 
void AVThumbnailGeneratorUnitTest::SetUp(void)
{
    avThumbnailGenerator_ = std::make_shared<AVThumbnailGenerator>(mediaDemuxer_, 0, 0, 0, 0);
    mockMediaDemuxer_ = std::make_shared<MockMediaDemuxer>();
    avThumbnailGenerator_->mediaDemuxer_ = mockMediaDemuxer_;
}
 
void AVThumbnailGeneratorUnitTest::TearDown(void)
{
    mockMediaDemuxer_ = nullptr;
    avThumbnailGenerator_ = nullptr;
}

/**
 * @tc.name: StopTask
 * @tc.desc: Test readTask_ != nullptr
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, StopTask, TestSize.Level1)
{
    avThumbnailGenerator_->readTask_ = nullptr;
    auto ret = avThumbnailGenerator_->StopTask();
    EXPECT_EQ(ret, ERR_OK);
}

/**
 * @tc.name: OnError
 * @tc.desc: Test all
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnError, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    MediaAVCodec::AVCodecErrorType errorType = MediaAVCodec::AVCODEC_ERROR_EXTEND_START;
    int32_t errorCode = -1;
    avThumbnailGenerator_->OnError(errorType, errorCode);
    EXPECT_EQ(avThumbnailGenerator_->stopProcessing_, true);
}

/**
  * @tc.name: OnOutputFormatChanged
  * @tc.desc: Test all
  * @tc.type: FUNC
  */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputFormatChanged, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    MediaAVCodec::Format format;
    avThumbnailGenerator_->OnOutputFormatChanged(format);
    EXPECT_EQ(avThumbnailGenerator_->width_, 0);
}

/**
 * @tc.name: OnInputBufferAvailable
 * @tc.desc: Test if (stopProcessing_.load() || hasFetchedFrame_.load() || readErrorFlag_.load())
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnInputBufferAvailable_003, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 0;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(1));
    mockBuffer->meta_ = std::make_shared<Meta>();
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    mockInputBufferQueueConsumer_ = new MockAVBufferQueueConsumer();
    avThumbnailGenerator_->inputBufferQueueConsumer_ = mockInputBufferQueueConsumer_;
    avThumbnailGenerator_->stopProcessing_ = true;
    avThumbnailGenerator_->hasFetchedFrame_ = true;
    avThumbnailGenerator_->readErrorFlag_ = true;
    avThumbnailGenerator_->OnInputBufferAvailable(index, buffer);
}

/**
 * @tc.name: OnOutputBufferAvailable
 * @tc.desc: Test if (!isValidBuffer || !isValidState)
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputBufferAvailable, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 0;
    auto mockAVCodecVideoDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*(mockAVCodecVideoDecoder), ReleaseOutputBuffer(_,_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockAVCodecVideoDecoder;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(1));
    mockBuffer->flag_ = static_cast<uint32_t>(AVBufferFlag::EOS);
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(1));
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(nullptr));
    mockBuffer->memory_ = mockMemory;
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    avThumbnailGenerator_->stopProcessing_ = true;
    avThumbnailGenerator_->hasFetchedFrame_ = true;
    avThumbnailGenerator_->OnOutputBufferAvailable(index, buffer);
}

/**
 * @tc.name: OnOutputBufferAvailable
 * @tc.desc: Test if (!isAvailableFrame)
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputBufferAvailable_003, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 0;
    auto mockAVCodecVideoDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*(mockAVCodecVideoDecoder), ReleaseOutputBuffer(_,_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockAVCodecVideoDecoder;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(1));
    mockBuffer->flag_ = static_cast<uint32_t>(AVBufferFlag::NONE);
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(1));
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(nullptr));
    mockBuffer->memory_ = mockMemory;
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->hasFetchedFrame_ = false;
    avThumbnailGenerator_->seekMode_ = Plugins::SeekMode::SEEK_CLOSEST;
    buffer->pts_ = -1;
    avThumbnailGenerator_->OnOutputBufferAvailable(index, buffer);
}

/**
 * @tc.name: OnOutputBufferAvailable
 * @tc.desc: Test if (isClosest && avBuffer_ != nullptr) && buffer->flag_ & (uint32_t)(AVBufferFlag::EOS)
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputBufferAvailable_004, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 0;
    auto mockAVCodecVideoDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*(mockAVCodecVideoDecoder), ReleaseOutputBuffer(_,_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockAVCodecVideoDecoder;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(1));
    mockBuffer->flag_ = static_cast<uint32_t>(AVBufferFlag::EOS);
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(1));
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(nullptr));
    mockBuffer->memory_ = mockMemory;
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->hasFetchedFrame_ = false;

    avThumbnailGenerator_->seekMode_ = Plugins::SeekMode::SEEK_CLOSEST;
    auto mockBuffer2 = std::make_shared<AVBuffer>();
    avThumbnailGenerator_->avBuffer_ = mockBuffer2;
    avThumbnailGenerator_->OnOutputBufferAvailable(index, buffer);
}

/**
 * @tc.name: OnOutputBufferAvailable
 * @tc.desc: Test buffer->flag_ != (uint32_t)(AVBufferFlag::EOS)
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputBufferAvailable_005, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 0;
    auto mockAVCodecVideoDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*(mockAVCodecVideoDecoder), ReleaseOutputBuffer(_,_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockAVCodecVideoDecoder;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(1));
    mockBuffer->flag_ = static_cast<uint32_t>(AVBufferFlag::NONE);
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(1));
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(nullptr));
    mockBuffer->memory_ = mockMemory;
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->hasFetchedFrame_ = false;

    avThumbnailGenerator_->seekMode_ = Plugins::SeekMode::SEEK_CLOSEST;
    auto mockAVBuffer = std::make_shared<AVBuffer>();
    mockAVBuffer->pts_ = -1;
    avThumbnailGenerator_->avBuffer_ = mockAVBuffer;
    avThumbnailGenerator_->OnOutputBufferAvailable(index, buffer);
}

/**
 * @tc.name: HandleFetchFrameYuvFailed
 * @tc.desc: Test all
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, HandleFetchFrameYuvFailed, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    EXPECT_CALL(*(mockMediaDemuxer_), Pause()).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*(mockMediaDemuxer_), Flush()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->readErrorFlag_ = false;
    avThumbnailGenerator_->stopProcessing_ = false;
    auto mockAVCodecVideoDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*(mockAVCodecVideoDecoder), ReleaseOutputBuffer(_,_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Flush()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), Release()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockAVCodecVideoDecoder), SetParameter(_)).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockAVCodecVideoDecoder;

    avThumbnailGenerator_->HandleFetchFrameYuvFailed();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
}

/**
 * @tc.name: SeekToTime_001
 * @tc.desc: Test option == Plugins::SeekMode::SEEK_CLOSEST
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, SeekToTime_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int64_t timeMs = 0;
    Plugins::SeekMode option = Plugins::SeekMode::SEEK_CLOSEST;
    int64_t realSeekTime = 0;
    EXPECT_CALL(*(mockMediaDemuxer_), SeekTo(_,_,_)).WillRepeatedly(Return(Status::OK));
    auto ret = avThumbnailGenerator_->SeekToTime(timeMs, option, realSeekTime);
    EXPECT_EQ(ret, Status::OK);
}

/**
 * @tc.name: SeekToTime_002
 * @tc.desc: Test seekTimeCostMs
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, SeekToTime_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int64_t timeMs = 0;
    int64_t seekTimeCostMs = 0;
    Plugins::SeekMode option = Plugins::SeekMode::SEEK_CLOSEST;
    int64_t realSeekTime = 0;
    EXPECT_CALL(*(mockMediaDemuxer_), SeekTo(_,_,_)).WillRepeatedly(Return(Status::OK));
    auto ret = avThumbnailGenerator_->SeekToTime(timeMs, option, realSeekTime, seekTimeCostMs);
    EXPECT_EQ(ret, Status::OK);
}

/**
 * @tc.name: GetYuvDataAlignStride
 * @tc.desc: Test outputHeight < height && format = GRAPHIC_PIXEL_FMT_YCBCR_P010
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, GetYuvDataAlignStride, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    EXPECT_CALL(*(mockSurfaceBuffer), GetHeight()).WillRepeatedly(Return(NUM_TEST));
    EXPECT_CALL(*(mockSurfaceBuffer), GetFormat()).
        WillRepeatedly(Return(static_cast<int32_t>(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_YCBCR_P010)));
    EXPECT_CALL(*(mockSurfaceBuffer), GetWidth()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockSurfaceBuffer), GetStride()).WillRepeatedly(Return(0));
    EXPECT_CALL(*(mockSurfaceBuffer), GetVirAddr()).WillRepeatedly(Return(nullptr));
    EXPECT_CALL(*(mockSurfaceBuffer), GetSize()).WillRepeatedly(Return(0));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    auto ret = avThumbnailGenerator_->GetYuvDataAlignStride(surfaceBuffer);
    EXPECT_EQ(ret, MSERR_OK);
}

/**
 * @tc.name: GenerateAlignmentAvBuffer
 * @tc.desc: Test outputHeight < height
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, GenerateAlignmentAvBuffer, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    EXPECT_CALL(*(mockSurfaceBuffer), GetWidth()).WillRepeatedly(Return(NUM_TEST));
    EXPECT_CALL(*(mockSurfaceBuffer), Alloc(_, _)).WillRepeatedly(Return(GSError::GSERROR_OK));
    EXPECT_CALL(*(mockSurfaceBuffer), GetHeight()).WillRepeatedly(Return(NUM_TEST));
    EXPECT_CALL(*(mockSurfaceBuffer), GetFormat()).
        WillRepeatedly(Return(static_cast<int32_t>(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_YCBCR_P010)));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    auto mockBuffer = std::make_shared<AVBuffer>();
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(mockSurfaceBuffer));
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(NUM_TEST));
    mockBuffer->memory_ = mockMemory;
    avThumbnailGenerator_->avBuffer_ = mockBuffer;
    auto ret = avThumbnailGenerator_->GenerateAlignmentAvBuffer();
    EXPECT_EQ(ret, nullptr);
}

/**
 * @tc.name: SetSbStaticMetadata
 * @tc.desc: Test SetMetadata return GSERROR_OK
 * @tc.type: FUNC
 */
HWTEST_F(AVThumbnailGeneratorUnitTest, SetSbStaticMetadata, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    EXPECT_CALL(*(mockSurfaceBuffer), SetMetadata(_,_,_)).WillRepeatedly(Return(GSERROR_OK));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    std::vector<uint8_t> dynamicMetadata;
    auto ret = avThumbnailGenerator_->SetSbStaticMetadata(surfaceBuffer, dynamicMetadata);
    EXPECT_EQ(ret, true);
}
HWTEST_F(AVThumbnailGeneratorUnitTest, SetClientBundleName_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    std::string appName = "com.test.app";
    avThumbnailGenerator_->SetClientBundleName(appName);
    EXPECT_EQ(avThumbnailGenerator_->appName_, appName);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, CalculateTotalBytes_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int32_t outputSize = 0;
    auto ret = avThumbnailGenerator_->CalculateTotalBytesOfAVSharedMemory(100, -1, 100, 1.5, outputSize);
    EXPECT_EQ(ret, MSERR_INVALID_VAL);
    ret = avThumbnailGenerator_->CalculateTotalBytesOfAVSharedMemory(100, 100, -1, 1.5, outputSize);
    EXPECT_EQ(ret, MSERR_INVALID_VAL);
    ret = avThumbnailGenerator_->CalculateTotalBytesOfAVSharedMemory(100, 100, 100, -1.0, outputSize);
    EXPECT_EQ(ret, MSERR_INVALID_VAL);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, CalculateTotalBytes_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int32_t outputSize = 0;
    auto ret = avThumbnailGenerator_->CalculateTotalBytesOfAVSharedMemory(sizeof(int32_t), 100, 100, 1.5, outputSize);
    EXPECT_EQ(ret, MSERR_OK);
    EXPECT_EQ(outputSize, static_cast<int32_t>(sizeof(int32_t)) + 100 * 100 * 1.5);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SetDemuxerOutputBufferPts_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->SetDemuxerOutputBufferPts(nullptr);
    auto buffer = std::make_shared<AVBuffer>();
    buffer->pts_ = 100;
    buffer->dts_ = 200;
    avThumbnailGenerator_->SetDemuxerOutputBufferPts(buffer);
    EXPECT_EQ(buffer->pts_, 200);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SetDecoderOutputBufferPts_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto buffer = std::make_shared<AVBuffer>();
    buffer->pts_ = 0;
    buffer->dts_ = 500;
    avThumbnailGenerator_->inputBufferDtsQue_.clear();
    avThumbnailGenerator_->SetDecoderOutputBufferPts(buffer);
    EXPECT_EQ(buffer->pts_, 500);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SetDecoderOutputBufferPts_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto buffer = std::make_shared<AVBuffer>();
    buffer->pts_ = 0;
    buffer->dts_ = 500;
    int64_t dtsVal = 300;
    avThumbnailGenerator_->inputBufferDtsQue_.clear();
    avThumbnailGenerator_->inputBufferDtsQue_.push_back(dtsVal);
    avThumbnailGenerator_->SetDecoderOutputBufferPts(buffer);
    EXPECT_EQ(buffer->pts_, dtsVal);
    EXPECT_EQ(avThumbnailGenerator_->inputBufferDtsQue_.empty(), true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetInputBufferDts_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->GetInputBufferDts(nullptr);
    EXPECT_EQ(avThumbnailGenerator_->inputBufferDtsQue_.empty(), true);
    auto buffer = std::make_shared<AVBuffer>();
    buffer->dts_ = 777;
    size_t oldSize = avThumbnailGenerator_->inputBufferDtsQue_.size();
    avThumbnailGenerator_->GetInputBufferDts(buffer);
    EXPECT_EQ(avThumbnailGenerator_->inputBufferDtsQue_.size(), oldSize + 1);
    if (!avThumbnailGenerator_->inputBufferDtsQue_.empty()) {
        EXPECT_EQ(avThumbnailGenerator_->inputBufferDtsQue_.back(), 777);
    }
}

HWTEST_F(AVThumbnailGeneratorUnitTest, FlushBufferQueue_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->inputBufferQueueConsumer_ = nullptr;
    int64_t dtsVal = 100;
    avThumbnailGenerator_->inputBufferDtsQue_.push_back(dtsVal);
    avThumbnailGenerator_->isBufferAvailable_ = true;
    avThumbnailGenerator_->FlushBufferQueue();
    EXPECT_EQ(avThumbnailGenerator_->inputBufferDtsQue_.empty(), true);
    EXPECT_EQ(avThumbnailGenerator_->isBufferAvailable_, false);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, FlushBufferQueue_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    mockInputBufferQueueConsumer_ = new MockAVBufferQueueConsumer();
    avThumbnailGenerator_->inputBufferQueueConsumer_ = mockInputBufferQueueConsumer_;
    auto buffer = std::make_shared<AVBuffer>();
    avThumbnailGenerator_->bufferVector_.push_back(buffer);
    EXPECT_CALL(*mockInputBufferQueueConsumer_, DetachBuffer(buffer)).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*mockInputBufferQueueConsumer_, SetQueueSize(0)).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->FlushBufferQueue();
    EXPECT_EQ(avThumbnailGenerator_->bufferVector_.empty(), true);
    EXPECT_EQ(avThumbnailGenerator_->isBufferAvailable_, false);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, Destroy_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->readTask_ = nullptr;
    avThumbnailGenerator_->videoDecoder_ = nullptr;
    avThumbnailGenerator_->mediaDemuxer_ = mockMediaDemuxer_;
    avThumbnailGenerator_->Destroy();
    EXPECT_EQ(avThumbnailGenerator_->stopProcessing_, true);
    EXPECT_EQ(avThumbnailGenerator_->mediaDemuxer_, nullptr);
    EXPECT_EQ(avThumbnailGenerator_->videoDecoder_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, Destroy_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    avThumbnailGenerator_->readTask_ = nullptr;
    avThumbnailGenerator_->Destroy();
    EXPECT_EQ(avThumbnailGenerator_->videoDecoder_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, ConfigureReadSample_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->mediaDemuxer_ = nullptr;
    avThumbnailGenerator_->ConfigureReadSample(1000);
    EXPECT_EQ(avThumbnailGenerator_->mediaDemuxer_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, ConfigureReadSample_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    EXPECT_CALL(*mockMediaDemuxer_, SetReadSampleMode(_)).WillRepeatedly(Return());
    EXPECT_CALL(*mockMediaDemuxer_, SetReadSampleTimeout(_)).WillRepeatedly(Return());
    avThumbnailGenerator_->ConfigureReadSample(2000);
    EXPECT_NE(avThumbnailGenerator_->mediaDemuxer_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, DfxReport_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->mediaDemuxer_ = nullptr;
    avThumbnailGenerator_->appName_ = "test_app";
    avThumbnailGenerator_->appPid_ = 1234;
    avThumbnailGenerator_->DfxReport("test_api");
    EXPECT_EQ(avThumbnailGenerator_->mediaDemuxer_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, DfxReport_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto globalMeta = std::make_shared<Meta>();
    globalMeta->SetData(Tag::MEDIA_FILE_TYPE, Plugins::FileType::MP4);
    auto videoMeta = std::make_shared<Meta>();
    videoMeta->SetData(Tag::MIME_TYPE, "video/avc");
    videoMeta->SetData(Tag::VIDEO_WIDTH, 1920);
    videoMeta->SetData(Tag::VIDEO_HEIGHT, 1080);
    videoMeta->SetData(Tag::VIDEO_FRAME_RATE, 30.0);
    auto audioMeta = std::make_shared<Meta>();
    audioMeta->SetData(Tag::MIME_TYPE, "audio/aac");
    std::vector<std::shared_ptr<Meta>> trackInfos = {videoMeta, audioMeta};
    EXPECT_CALL(*mockMediaDemuxer_, GetGlobalMetaInfo()).WillRepeatedly(Return(globalMeta));
    EXPECT_CALL(*mockMediaDemuxer_, GetStreamMetaInfo()).WillRepeatedly(Return(trackInfos));
    avThumbnailGenerator_->DfxReport("test_api_call");
    EXPECT_NE(avThumbnailGenerator_->mediaDemuxer_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, InitMediaInfoFromGlobalMeta_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto globalMeta = std::make_shared<Meta>();
    globalMeta->SetData(Tag::MEDIA_DURATION, static_cast<int64_t>(5000000));
    globalMeta->SetData(Tag::MEDIA_FILE_TYPE, Plugins::FileType::MP4);
    EXPECT_CALL(*mockMediaDemuxer_, GetGlobalMetaInfo()).WillRepeatedly(Return(globalMeta));
    avThumbnailGenerator_->InitMediaInfoFromGlobalMeta();
    EXPECT_EQ(avThumbnailGenerator_->duration_, 5000000);
    EXPECT_EQ(avThumbnailGenerator_->fileType_, Plugins::FileType::MP4);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetVideoTrackInfo_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto cachedTrackInfo = std::make_shared<Meta>();
    avThumbnailGenerator_->trackInfo_ = cachedTrackInfo;
    auto ret = avThumbnailGenerator_->GetVideoTrackInfo();
    EXPECT_EQ(ret, cachedTrackInfo);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetVideoTrackInfo_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->trackInfo_ = nullptr;
    avThumbnailGenerator_->mediaDemuxer_ = nullptr;
    auto ret = avThumbnailGenerator_->GetVideoTrackInfo();
    EXPECT_EQ(ret, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetVideoTrackInfo_003, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->trackInfo_ = nullptr;
    auto globalMeta = std::make_shared<Meta>();
    globalMeta->SetData(Tag::MEDIA_FILE_TYPE, Plugins::FileType::MP4);
    auto videoMeta = std::make_shared<Meta>();
    videoMeta->SetData(Tag::MIME_TYPE, "video/avc");
    videoMeta->SetData(Tag::MEDIA_TYPE, Plugins::MediaType::VIDEO);
    videoMeta->SetData(Tag::VIDEO_FRAME_RATE, 30.0);
    videoMeta->SetData(Tag::VIDEO_ROTATION, Plugins::VideoRotation::VIDEO_ROTATION_90);
    std::vector<std::shared_ptr<Meta>> trackInfos = {videoMeta};
    EXPECT_CALL(*mockMediaDemuxer_, GetGlobalMetaInfo()).WillRepeatedly(Return(globalMeta));
    EXPECT_CALL(*mockMediaDemuxer_, GetStreamMetaInfo()).WillRepeatedly(Return(trackInfos));
    auto ret = avThumbnailGenerator_->GetVideoTrackInfo();
    ASSERT_NE(ret, nullptr);
    EXPECT_EQ(avThumbnailGenerator_->trackMime_, "video/avc");
    EXPECT_EQ(avThumbnailGenerator_->trackIndex_, 0);
    EXPECT_EQ(avThumbnailGenerator_->frameRate_, 30.0);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetVideoTrackInfo_004, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->trackInfo_ = nullptr;
    auto globalMeta = std::make_shared<Meta>();
    globalMeta->SetData(Tag::MEDIA_FILE_TYPE, Plugins::FileType::MP4);
    auto imageMeta = std::make_shared<Meta>();
    imageMeta->SetData(Tag::MIME_TYPE, "image/jpeg");
    imageMeta->SetData(Tag::MEDIA_COVER, "cover");
    std::vector<std::shared_ptr<Meta>> trackInfos = {imageMeta};
    EXPECT_CALL(*mockMediaDemuxer_, GetGlobalMetaInfo()).WillRepeatedly(Return(globalMeta));
    EXPECT_CALL(*mockMediaDemuxer_, GetStreamMetaInfo()).WillRepeatedly(Return(trackInfos));
    auto ret = avThumbnailGenerator_->GetVideoTrackInfo();
    EXPECT_EQ(ret, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetVideoTrackInfo_005, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->trackInfo_ = nullptr;
    auto globalMeta = std::make_shared<Meta>();
    globalMeta->SetData(Tag::MEDIA_FILE_TYPE, Plugins::FileType::MP4);
    std::vector<std::shared_ptr<Meta>> trackInfos;
    EXPECT_CALL(*mockMediaDemuxer_, GetGlobalMetaInfo()).WillRepeatedly(Return(globalMeta));
    EXPECT_CALL(*mockMediaDemuxer_, GetStreamMetaInfo()).WillRepeatedly(Return(trackInfos));
    auto ret = avThumbnailGenerator_->GetVideoTrackInfo();
    EXPECT_EQ(ret, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnError_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    MediaAVCodec::AVCodecErrorType errorType = MediaAVCodec::AVCODEC_ERROR_EXTEND_START;
    int32_t errorCode = MediaAVCodec::AVCodecServiceErrCode::AVCS_ERR_UNSUPPORTED_CODEC_SPECIFICATION;
    avThumbnailGenerator_->hasReceivedCodecErrCodeOfUnsupported_ = false;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->readTaskExited_ = true;
    avThumbnailGenerator_->OnError(errorType, errorCode);
    EXPECT_EQ(avThumbnailGenerator_->hasReceivedCodecErrCodeOfUnsupported_, true);
    EXPECT_EQ(avThumbnailGenerator_->stopProcessing_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnError_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    MediaAVCodec::AVCodecErrorType errorType = MediaAVCodec::AVCODEC_ERROR_EXTEND_START;
    int32_t errorCode = -100;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->OnError(errorType, errorCode);
    EXPECT_EQ(avThumbnailGenerator_->stopProcessing_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputFormatChanged_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    MediaAVCodec::Format format;
    int32_t testWidth = 1920;
    int32_t testHeight = 1080;
    format.PutIntValue(Tag::VIDEO_PIC_WIDTH, testWidth);
    format.PutIntValue(Tag::VIDEO_PIC_HEIGHT, testHeight);
    avThumbnailGenerator_->width_ = 0;
    avThumbnailGenerator_->height_ = 0;
    avThumbnailGenerator_->OnOutputFormatChanged(format);
    EXPECT_EQ(avThumbnailGenerator_->width_, testWidth);
    EXPECT_EQ(avThumbnailGenerator_->height_, testHeight);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputFormatChanged_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    MediaAVCodec::Format format;
    avThumbnailGenerator_->width_ = 100;
    avThumbnailGenerator_->height_ = 200;
    avThumbnailGenerator_->OnOutputFormatChanged(format);
    EXPECT_EQ(avThumbnailGenerator_->width_, 100);
    EXPECT_EQ(avThumbnailGenerator_->height_, 200);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetSbDynamicMetadata_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    std::vector<uint8_t> dynamicMetadata = {1, 2, 3};
    EXPECT_CALL(*mockSurfaceBuffer, GetMetadata(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(dynamicMetadata), Return(GSERROR_OK)));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    std::vector<uint8_t> outData;
    bool ret = avThumbnailGenerator_->GetSbDynamicMetadata(surfaceBuffer, outData);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(outData.size(), 3);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SetSbDynamicMetadata_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    EXPECT_CALL(*mockSurfaceBuffer, SetMetadata(_, _, _)).WillRepeatedly(Return(GSERROR_OK));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    std::vector<uint8_t> dynamicMetadata = {0xAA, 0xBB};
    bool ret = avThumbnailGenerator_->SetSbDynamicMetadata(surfaceBuffer, dynamicMetadata);
    EXPECT_EQ(ret, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetSbStaticMetadata_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    std::vector<uint8_t> staticMetadata = {0x10, 0x20};
    EXPECT_CALL(*mockSurfaceBuffer, GetMetadata(_, _))
        .WillOnce(DoAll(SetArgReferee<1>(staticMetadata), Return(GSERROR_OK)));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    std::vector<uint8_t> outData;
    bool ret = avThumbnailGenerator_->GetSbStaticMetadata(surfaceBuffer, outData);
    EXPECT_EQ(ret, true);
    EXPECT_EQ(outData.size(), 2);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, CopySurfaceBufferInfo_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSrc = new MockSurfaceBuffer();
    auto mockDst = new MockSurfaceBuffer();
    EXPECT_CALL(*mockSrc, GetMetadata(_, _)).WillRepeatedly(Return(GSERROR_OK));
    EXPECT_CALL(*mockDst, SetMetadata(_, _, _)).WillRepeatedly(Return(GSERROR_OK));
    sptr<SurfaceBuffer> src(mockSrc);
    sptr<SurfaceBuffer> dst(mockDst);
    avThumbnailGenerator_->CopySurfaceBufferInfo(src, dst);
    SUCCEED();
}

HWTEST_F(AVThumbnailGeneratorUnitTest, ResetParamsBeforeFetchFrame_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->avBuffer_ = std::make_shared<AVBuffer>();
    avThumbnailGenerator_->readErrorFlag_ = true;
    avThumbnailGenerator_->hasFetchedFrame_ = true;
    avThumbnailGenerator_->isBufferAvailable_ = true;
    avThumbnailGenerator_->hasReceivedCodecErrCodeOfUnsupported_ = true;
    OutputConfiguration param;
    param.dstWidth = 100;
    param.dstHeight = 200;
    avThumbnailGenerator_->ResetParamsBeforeFetchFrame(5000, 0, param);
    EXPECT_EQ(avThumbnailGenerator_->avBuffer_, nullptr);
    EXPECT_EQ(avThumbnailGenerator_->readErrorFlag_, false);
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, false);
    EXPECT_EQ(avThumbnailGenerator_->isBufferAvailable_, false);
    EXPECT_EQ(avThumbnailGenerator_->hasReceivedCodecErrCodeOfUnsupported_, false);
    EXPECT_EQ(avThumbnailGenerator_->seekTime_, 5000);
    EXPECT_EQ(avThumbnailGenerator_->outputConfig_.dstWidth, 100);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, HandleFetchFrameYuvRes_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->readErrorFlag_ = true;
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, ReleaseOutputBuffer(_, _)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Flush()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, SetParameter(_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    EXPECT_CALL(*mockMediaDemuxer_, Pause()).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*mockMediaDemuxer_, Flush()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->HandleFetchFrameYuvRes();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, HandleFetchFrameYuvRes_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->readErrorFlag_ = false;
    avThumbnailGenerator_->stopProcessing_ = true;
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, ReleaseOutputBuffer(_, _)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Flush()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, SetParameter(_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    EXPECT_CALL(*mockMediaDemuxer_, Pause()).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*mockMediaDemuxer_, Flush()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->HandleFetchFrameYuvRes();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, HandleFetchFrameAtTimeRes_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->readErrorFlag_ = true;
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, ReleaseOutputBuffer(_, _)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Flush()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, SetParameter(_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    EXPECT_CALL(*mockMediaDemuxer_, Pause()).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*mockMediaDemuxer_, Flush()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->HandleFetchFrameAtTimeRes();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, HandleFetchFrameAtTimeRes_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->readErrorFlag_ = false;
    avThumbnailGenerator_->stopProcessing_ = true;
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, ReleaseOutputBuffer(_, _)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Flush()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Stop()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, SetParameter(_)).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, Release()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    EXPECT_CALL(*mockMediaDemuxer_, Pause()).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*mockMediaDemuxer_, Flush()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->HandleFetchFrameAtTimeRes();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, Reset_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, Reset()).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    EXPECT_CALL(*mockMediaDemuxer_, Reset()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->hasFetchedFrame_ = true;
    avThumbnailGenerator_->hasReceivedCodecErrCodeOfUnsupported_ = true;
    avThumbnailGenerator_->fileType_ = FileType::MP4;
    avThumbnailGenerator_->trackInfo_ = std::make_shared<Meta>();
    avThumbnailGenerator_->Reset();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, false);
    EXPECT_EQ(avThumbnailGenerator_->hasReceivedCodecErrCodeOfUnsupported_, false);
    EXPECT_EQ(avThumbnailGenerator_->fileType_, FileType::UNKNOW);
    EXPECT_EQ(avThumbnailGenerator_->trackInfo_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, Reset_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->mediaDemuxer_ = nullptr;
    avThumbnailGenerator_->videoDecoder_ = nullptr;
    avThumbnailGenerator_->hasFetchedFrame_ = true;
    avThumbnailGenerator_->Reset();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, false);
    EXPECT_EQ(avThumbnailGenerator_->fileType_, FileType::UNKNOW);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, PauseFetchFrame_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, Flush()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockDecoder, SetParameter(_)).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    EXPECT_CALL(*mockMediaDemuxer_, Pause()).WillRepeatedly(Return(Status::OK));
    EXPECT_CALL(*mockMediaDemuxer_, Flush()).WillRepeatedly(Return(Status::OK));
    avThumbnailGenerator_->hasFetchedFrame_ = false;
    avThumbnailGenerator_->frameRate_ = 30.0;
    avThumbnailGenerator_->PauseFetchFrame();
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, IsSupportHWDecoder_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->trackInfo_ = nullptr;
    bool ret = avThumbnailGenerator_->IsSupportHWDecoder();
    EXPECT_EQ(ret, false);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, IsSupportHWDecoder_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto trackInfo = std::make_shared<Meta>();
    avThumbnailGenerator_->trackInfo_ = trackInfo;
    avThumbnailGenerator_->trackMime_ = "video/avc";
    bool ret = avThumbnailGenerator_->IsSupportHWDecoder();
    EXPECT_EQ(ret, false);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SeekToTime_003, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int64_t timeMs = 0;
    Plugins::SeekMode option = Plugins::SeekMode::SEEK_CLOSEST;
    int64_t realSeekTime = 0;
    avThumbnailGenerator_->duration_ = 10000000;
    EXPECT_CALL(*mockMediaDemuxer_, SeekToStart(_, _, _)).WillRepeatedly(Return(Status::OK));
    auto ret = avThumbnailGenerator_->SeekToTime(timeMs, option, realSeekTime);
    EXPECT_EQ(ret, Status::OK);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SeekToTime_004, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int64_t timeMs = 5000;
    Plugins::SeekMode option = Plugins::SeekMode::SEEK_PREVIOUS_SYNC;
    int64_t realSeekTime = 0;
    avThumbnailGenerator_->duration_ = 0;
    EXPECT_CALL(*mockMediaDemuxer_, SeekTo(_, _, _))
        .WillOnce(Return(Status::ERROR_UNKNOWN))
        .WillOnce(Return(Status::OK));
    auto ret = avThumbnailGenerator_->SeekToTime(timeMs, option, realSeekTime);
    EXPECT_EQ(ret, Status::OK);
    EXPECT_EQ(avThumbnailGenerator_->seekMode_, Plugins::SeekMode::SEEK_CLOSEST_SYNC);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SeekToTime_005, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int64_t timeMs = 100;
    int64_t seekTimeCostMs = 0;
    Plugins::SeekMode option = Plugins::SeekMode::SEEK_NEXT_SYNC;
    int64_t realSeekTime = 0;
    avThumbnailGenerator_->duration_ = 0;
    EXPECT_CALL(*mockMediaDemuxer_, SeekTo(_, _, _))
        .WillOnce(Return(Status::ERROR_UNKNOWN))
        .WillOnce(Return(Status::OK));
    auto ret = avThumbnailGenerator_->SeekToTime(timeMs, option, realSeekTime, seekTimeCostMs);
    EXPECT_EQ(ret, Status::OK);
    EXPECT_GE(seekTimeCostMs, 0);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, SeekToTime_006, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    int64_t timeMs = 0;
    int64_t seekTimeCostMs = 0;
    Plugins::SeekMode option = Plugins::SeekMode::SEEK_CLOSEST;
    int64_t realSeekTime = 0;
    avThumbnailGenerator_->duration_ = 10000000;
    EXPECT_CALL(*mockMediaDemuxer_, SeekToStart(_, _, _)).WillRepeatedly(Return(Status::OK));
    auto ret = avThumbnailGenerator_->SeekToTime(timeMs, option, realSeekTime, seekTimeCostMs);
    EXPECT_EQ(ret, Status::OK);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, AcquireAvailableInputBuffer_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->inputBufferQueueConsumer_ = nullptr;
    avThumbnailGenerator_->AcquireAvailableInputBuffer();
    EXPECT_EQ(avThumbnailGenerator_->inputBufferQueueConsumer_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, AcquireAvailableInputBuffer_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    mockInputBufferQueueConsumer_ = new MockAVBufferQueueConsumer();
    EXPECT_CALL(*mockInputBufferQueueConsumer_, AcquireBuffer(_)).WillOnce(Return(Status::ERROR_UNKNOWN));
    avThumbnailGenerator_->inputBufferQueueConsumer_ = mockInputBufferQueueConsumer_;
    avThumbnailGenerator_->AcquireAvailableInputBuffer();
    EXPECT_NE(avThumbnailGenerator_->inputBufferQueueConsumer_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, AcquireAvailableInputBuffer_003, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    mockInputBufferQueueConsumer_ = new MockAVBufferQueueConsumer();
    EXPECT_CALL(*mockInputBufferQueueConsumer_, AcquireBuffer(_))
        .WillOnce(Invoke([](std::shared_ptr<AVBuffer>& buffer) {
            buffer = std::make_shared<AVBuffer>();
            buffer->meta_ = std::make_shared<Meta>();
            buffer->meta_->SetData(Tag::BUFFER_INDEX, static_cast<uint32_t>(5));
            return Status::OK;
        }));
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, QueueInputBuffer(_)).WillOnce(Return(ERR_OK));
    avThumbnailGenerator_->inputBufferQueueConsumer_ = mockInputBufferQueueConsumer_;
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    avThumbnailGenerator_->AcquireAvailableInputBuffer();
    EXPECT_NE(avThumbnailGenerator_->videoDecoder_, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, StopTask_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->readTaskExited_ = false;
    avThumbnailGenerator_->readTask_ = nullptr;
    auto ret = avThumbnailGenerator_->StopTask();
    EXPECT_EQ(ret, 0);
    EXPECT_EQ(avThumbnailGenerator_->readTaskExited_, false);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnInputBufferAvailable_001, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 1;
    std::shared_ptr<AVBuffer> buffer = nullptr;
    avThumbnailGenerator_->OnInputBufferAvailable(index, buffer);
    EXPECT_EQ(buffer, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnInputBufferAvailable_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 2;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(100));
    mockBuffer->meta_ = std::make_shared<Meta>();
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    avThumbnailGenerator_->inputBufferQueueConsumer_ = nullptr;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->hasFetchedFrame_ = false;
    avThumbnailGenerator_->readErrorFlag_ = false;
    avThumbnailGenerator_->OnInputBufferAvailable(index, buffer);
    uint32_t outIndex = 0;
    buffer->meta_->GetData(Tag::BUFFER_INDEX, outIndex);
    EXPECT_EQ(outIndex, index);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, OnOutputBufferAvailable_006, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    uint32_t index = 0;
    auto mockDecoder = std::make_shared<MediaAVCodec::MockAVCodecVideoDecoder>();
    EXPECT_CALL(*mockDecoder, ReleaseOutputBuffer(_, _)).WillRepeatedly(Return(0));
    avThumbnailGenerator_->videoDecoder_ = mockDecoder;
    auto mockBuffer = std::make_shared<AVBuffer>();
    EXPECT_CALL(*mockBuffer, GetUniqueId()).WillRepeatedly(Return(1));
    mockBuffer->flag_ = static_cast<uint32_t>(AVBufferFlag::NONE);
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(0));
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(nullptr));
    mockBuffer->memory_ = mockMemory;
    std::shared_ptr<AVBuffer> buffer = mockBuffer;
    avThumbnailGenerator_->stopProcessing_ = false;
    avThumbnailGenerator_->hasFetchedFrame_ = false;
    avThumbnailGenerator_->seekMode_ = Plugins::SeekMode::SEEK_PREVIOUS_SYNC;
    avThumbnailGenerator_->seekTime_ = 100;
    buffer->pts_ = 200;
    avThumbnailGenerator_->OnOutputBufferAvailable(index, buffer);
    EXPECT_EQ(avThumbnailGenerator_->hasFetchedFrame_, true);
    EXPECT_EQ(avThumbnailGenerator_->bufferIndex_, index);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GetYuvDataAlignStride_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockSurfaceBuffer = new MockSurfaceBuffer();
    EXPECT_CALL(*mockSurfaceBuffer, GetHeight()).WillRepeatedly(Return(100));
    EXPECT_CALL(*mockSurfaceBuffer, GetWidth()).WillRepeatedly(Return(100));
    EXPECT_CALL(*mockSurfaceBuffer, GetStride()).WillRepeatedly(Return(100));
    EXPECT_CALL(*mockSurfaceBuffer, GetFormat())
        .WillRepeatedly(Return(static_cast<int32_t>(GraphicPixelFormat::GRAPHIC_PIXEL_FMT_YCBCR_420_SP)));
    EXPECT_CALL(*mockSurfaceBuffer, GetVirAddr()).WillRepeatedly(Return(nullptr));
    EXPECT_CALL(*mockSurfaceBuffer, GetSize()).WillRepeatedly(Return(100 * 100 * 2));
    sptr<SurfaceBuffer> surfaceBuffer(mockSurfaceBuffer);
    auto ret = avThumbnailGenerator_->GetYuvDataAlignStride(surfaceBuffer);
    EXPECT_NE(ret, MSERR_OK);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GenerateAlignmentAvBuffer_002, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    avThumbnailGenerator_->avBuffer_ = nullptr;
    auto ret = avThumbnailGenerator_->GenerateAlignmentAvBuffer();
    EXPECT_EQ(ret, nullptr);
}

HWTEST_F(AVThumbnailGeneratorUnitTest, GenerateAlignmentAvBuffer_003, TestSize.Level1)
{
    ASSERT_NE(avThumbnailGenerator_, nullptr);
    auto mockBuffer = std::make_shared<AVBuffer>();
    auto mockMemory = std::make_shared<AVMemory>();
    EXPECT_CALL(*mockMemory, GetSize()).WillRepeatedly(Return(100));
    EXPECT_CALL(*mockMemory, GetSurfaceBuffer()).WillRepeatedly(Return(nullptr));
    EXPECT_CALL(*mockMemory, GetAddr()).WillRepeatedly(Return(nullptr));
    mockBuffer->memory_ = mockMemory;
    avThumbnailGenerator_->avBuffer_ = mockBuffer;
    auto ret = avThumbnailGenerator_->GenerateAlignmentAvBuffer();
    EXPECT_EQ(ret, nullptr);
}

}  // namespace Test
}  // namespace Media
}  // namespace OHOS