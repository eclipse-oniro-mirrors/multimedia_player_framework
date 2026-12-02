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
#include "player_xcollie_unittest.h"

using namespace OHOS;
using namespace OHOS::Media;
using namespace std;
using namespace testing;
using namespace testing::ext;

const static int32_t TEST_SUCCESS = 0;
static constexpr uint32_t TEST_THRESHOLD_ID_MIN = 0;
static constexpr uint32_t TEST_TIMEOUT = 1000;
const std::string TEST_TIMER_NAME = "test_timer";
const std::string TEST_TIMER_LOG_NAME = "test_timer_log";

namespace OHOS {
namespace Media {
void PlayerXcollieUnitTest::SetUpTestCase(void) {}

void PlayerXcollieUnitTest::TearDownTestCase(void) {}

void PlayerXcollieUnitTest::SetUp(void) {}

void PlayerXcollieUnitTest::TearDown(void) {}

/**
 * @tc.name  : Test SetTimer
 * @tc.number: SetTimer_001
 * @tc.desc  : Test TimerCallback threadDeadlockCount_ < threshold
 *             Test SetTimer recovery = true registers timer in dfxDumper_ and CancelTimer removes it
 */
HWTEST_F(PlayerXcollieUnitTest, SetTimer_001, TestSize.Level1)
{
    PlayerXCollie::GetInstance().dfxDumper_.clear();
    auto data = std::function<void (void *)>();
    PlayerXCollie::GetInstance().threadDeadlockCount_ = TEST_THRESHOLD_ID_MIN;
    PlayerXCollie::GetInstance().TimerCallback(&data);
    EXPECT_EQ(PlayerXCollie::GetInstance().threadDeadlockCount_, 1);

    int32_t ret = PlayerXCollie::GetInstance().SetTimer(TEST_TIMER_NAME, true, TEST_TIMEOUT);
    EXPECT_NE(ret, HiviewDFX::INVALID_ID);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.count(ret), 1);
    PlayerXCollie::GetInstance().CancelTimer(ret);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.size(), 0);
}

/**
 * @tc.name  : Test SetTimerByLog
 * @tc.number: SetTimerByLog_001
 * @tc.desc  : Test SetTimerByLog id != HiviewDFX::INVALID_ID registers timer in dfxDumper_
 */
HWTEST_F(PlayerXcollieUnitTest, SetTimerByLog_001, TestSize.Level1)
{
    PlayerXCollie::GetInstance().dfxDumper_.clear();
    int32_t ret = PlayerXCollie::GetInstance().SetTimerByLog(TEST_TIMER_LOG_NAME, TEST_TIMEOUT);
    EXPECT_NE(ret, HiviewDFX::INVALID_ID);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.count(ret), 1);
}

/**
 * @tc.name  : Test SetTimerByLog
 * @tc.number: SetTimerByLog_002
 * @tc.desc  : Test SetTimerByLog registers timer with the given name in dfxDumper_
 */
HWTEST_F(PlayerXcollieUnitTest, SetTimerByLog_002, TestSize.Level1)
{
    PlayerXCollie::GetInstance().dfxDumper_.clear();
    int32_t ret = PlayerXCollie::GetInstance().SetTimerByLog(TEST_TIMER_LOG_NAME, TEST_TIMEOUT);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.at(ret), TEST_TIMER_LOG_NAME);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.size(), 1);
}

/**
 * @tc.name  : Test CancelTimer
 * @tc.number: CancelTimer_001
 * @tc.desc  : Test CancelTimer id == HiviewDFX::INVALID_ID
 *             Test CancelTimer dfxDumper_.size() == 0
 */
HWTEST_F(PlayerXcollieUnitTest, CancelTimer_001, TestSize.Level1)
{
    PlayerXCollie::GetInstance().dfxDumper_.clear();

    // Test CancelTimer id == HiviewDFX::INVALID_ID
    int32_t id = HiviewDFX::INVALID_ID;
    PlayerXCollie::GetInstance().CancelTimer(id);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.size(), 0);

    // Test CancelTimer removes timer from dfxDumper_
    id = TEST_SUCCESS;
    PlayerXCollie::GetInstance().dfxDumper_.emplace(id, "test_timer");
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.size(), 1);
    PlayerXCollie::GetInstance().CancelTimer(id);
    EXPECT_EQ(PlayerXCollie::GetInstance().dfxDumper_.size(), 0);
}
} // namespace Media
} // namespace OHOS
