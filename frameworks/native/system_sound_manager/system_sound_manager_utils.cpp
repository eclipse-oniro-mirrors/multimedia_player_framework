/*
 * Copyright (c) 2025 Huawei Device Co., Ltd.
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

#include "system_sound_manager_utils.h"

#include <fstream>
#include <sys/stat.h>

#include "ringtone_proxy_uri.h"
#include "system_sound_log.h"
#include "media_errors.h"
#include "os_account_manager.h"
#include "system_sound_manager.h"
#include "system_tone_player_impl.h"
#include "parameter.h"
#include "parameters.h"
#include "hitrace_meter.h"
#include "access_token.h"
#include "accesstoken_kit.h"
#include "directory_ex.h"
#include "ipc_skeleton.h"
#include "tokenid_kit.h"
#include "token_setproc.h"

using namespace std;
using namespace nlohmann;
using namespace OHOS::AbilityRuntime;
using namespace OHOS::DataShare;

namespace {
constexpr OHOS::HiviewDFX::HiLogLabel LABEL = {LOG_CORE, LOG_DOMAIN_AUDIO_NAPI, "SystemSoundManagerUtils"};

constexpr size_t SHORT_NAME_THRESHOLD = 4;
constexpr size_t MASK_PREFIX_LEN = 2;
constexpr size_t MASK_SUFFIX_LEN = 2;
constexpr size_t SHORT_MASK_PREFIX_LEN = 1;
constexpr size_t SHORT_MASK_SUFFIX_LEN = 1;

std::string MaskFilename(const std::string &filename)
{
    if (filename.empty()) {
        return "";
    }
    size_t dotPos = filename.find_last_of('.');
    std::string ext;
    std::string name;
    if (dotPos != std::string::npos) {
        ext = filename.substr(dotPos);
        name = filename.substr(0, dotPos);
    } else {
        name = filename;
    }
    if (name.empty()) {
        return ext;
    }
    if (name.length() <= SHORT_NAME_THRESHOLD) {
        return name.substr(0, SHORT_MASK_PREFIX_LEN) + "****" +
            name.substr(name.length() - SHORT_MASK_SUFFIX_LEN) + ext;
    }
    return name.substr(0, MASK_PREFIX_LEN) + "*****" +
        name.substr(name.length() - MASK_SUFFIX_LEN) + ext;
}
}

namespace OHOS {
namespace Media {

constexpr int32_t RETRY_TIME_S = 5;
constexpr int64_t SLEEP_TIME_S = 1;
const std::string SANDBOX_PREFIX = "/data/storage/el2/base/files/";
const char RINGTONE_PARAMETER_SCANNER_USERID_KEY[] = "ringtone.scanner.userId";
const char RINGTONE_PARAMETER_SCANNER_FIRST_KEY[] = "ringtone.scanner.first";
const char RINGTONE_PARAMETER_SCANNER_FIRST_FALSE[] = "false";
const char RINGTONE_PARAMETER_SCANNER_FIRST_TRUE[] = "true";
const int32_t RINGTONEPARA_SIZE = 64;
const int32_t INVALID_DATASHARE = -2;
const int32_t OPEN_FAILED = -3;
const int32_t QUERY_FAILED = -4;

const std::string SystemSoundManagerUtils::AUDIO_FORMAT_STR = ".ogg";
const std::string SystemSoundManagerUtils::HAPTIC_FORMAT_STR = ".json";
const std::string SystemSoundManagerUtils::RINGTONE_PATH = "/media/audio/";
const std::string SystemSoundManagerUtils::STANDARD_HAPTICS_PATH = "/media/haptics/standard/synchronized/";
const std::string SystemSoundManagerUtils::FDHEAD = "fd://";

int32_t SystemSoundManagerUtils::GetCurrentUserId()
{
    std::vector<int32_t> ids;
    int32_t currentuserId = -1;
    ErrCode result;
    int32_t retry = RETRY_TIME_S;
    while (retry--) {
        result = AccountSA::OsAccountManager::QueryActiveOsAccountIds(ids);
        if (result == ERR_OK && !ids.empty()) {
            currentuserId = ids[0];
            MEDIA_LOGD("current userId is :%{public}d", currentuserId);
            break;
        }

        // sleep and wait for 1 millisecond
        sleep(SLEEP_TIME_S);
    }
    if (result != ERR_OK || ids.empty()) {
        MEDIA_LOGW("current userId is empty");
    }
    return currentuserId;
}

shared_ptr<DataShare::DataShareHelper> SystemSoundManagerUtils::CreateDataShareHelperUri(int32_t systemAbilityId)
{
    auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (saManager == nullptr) {
        MEDIA_LOGE("Get system ability manager failed.");
        return nullptr;
    }
    auto remoteObj = saManager->GetSystemAbility(systemAbilityId);
    if (remoteObj == nullptr) {
        MEDIA_LOGE("Get system ability:[%{public}d] failed.", systemAbilityId);
        return nullptr;
    }

    int32_t useId = SystemSoundManagerUtils::GetCurrentUserId();
    std::string uri = RINGTONE_LIBRARY_PROXY_URI + "?" + "user=" + std::to_string(useId);
    std::pair<int, std::shared_ptr<DataShare::DataShareHelper>> dataShare =
        DataShare::DataShareHelper::Create(remoteObj, uri, "");
    MEDIA_LOGI("CreateDataShareHelperUri with : %{public}s. errcode : %{public}d", uri.c_str(), dataShare.first);
    return dataShare.second;
}

shared_ptr<DataShare::DataShareHelper> SystemSoundManagerUtils::CreateDataShareHelper(int32_t systemAbilityId)
{
    MEDIA_LOGI("CreateDataShareHelper: systemAbilityId %{public}d", systemAbilityId);
    auto saManager = SystemAbilityManagerClient::GetInstance().GetSystemAbilityManager();
    if (saManager == nullptr) {
        MEDIA_LOGE("Get system ability manager failed.");
        return nullptr;
    }
    auto remoteObj = saManager->GetSystemAbility(systemAbilityId);
    if (remoteObj == nullptr) {
        MEDIA_LOGE("Get system ability:[%{public}d] failed.", systemAbilityId);
        return nullptr;
    }
    return DataShare::DataShareHelper::Creator(remoteObj, RINGTONE_URI);
}

void SystemSoundManagerUtils::CreateDataShareHelper(int32_t systemAbilityId, bool &isProxy,
    shared_ptr<DataShare::DataShareHelper> &dataShareHelper)
{
    Security::AccessToken::AccessTokenID tokenCaller = IPCSkeleton::GetCallingTokenID();
    int32_t result =  Security::AccessToken::AccessTokenKit::VerifyAccessToken(tokenCaller,
        "ohos.permission.ACCESS_CUSTOM_RINGTONE");
    isProxy = (result == Security::AccessToken::PermissionState::PERMISSION_GRANTED &&
        GetScannerFirstParameter(RINGTONE_PARAMETER_SCANNER_FIRST_KEY, RINGTONEPARA_SIZE) &&
        CheckCurrentUser()) ? true : false;
    dataShareHelper = isProxy ? CreateDataShareHelperUri(systemAbilityId) : CreateDataShareHelper(systemAbilityId);
}

bool SystemSoundManagerUtils::VerifyCustomPath(const std::string &audioUri)
{
    bool flag = false;
    if (audioUri.substr(0, SANDBOX_PREFIX.size()) == SANDBOX_PREFIX) {
        flag = true;
    }
    return flag;
}

bool SystemSoundManagerUtils::IdExists(const std::string &ids, int32_t id)
{
    if (ids.empty()) {
        return false;
    }

    size_t pos = 0;
    std::string idStr = std::to_string(id);

    while ((pos = ids.find(idStr, pos)) != std::string::npos) {
        bool startPos = (pos == 0) || (ids[pos - 1] == ' ');
        bool endPos = (pos + idStr.length() == ids.length()) || (ids[pos + idStr.length()] == ' ');
        if (startPos && endPos) {
            return true;
        }
        pos += idStr.length();
    }
    MEDIA_LOGI("IdExists End.");
    return false;
}

bool SystemSoundManagerUtils::CheckCurrentUser()
{
    char paramValue[RINGTONEPARA_SIZE] = {0};
    GetParameter(RINGTONE_PARAMETER_SCANNER_USERID_KEY, "", paramValue, RINGTONEPARA_SIZE);
    std::string ids(paramValue);
    int32_t currentUserId = GetCurrentUserId();
    if (IdExists(ids, currentUserId)) {
        return true;
    }
    if (!ids.empty() && ids.back() != ' ') {
        ids += " ";
    }
    ids += std::to_string(currentUserId);
    MEDIA_LOGI("CheckCurrentUser End. SetParameter CurrentUserIds: %{private}s .", ids.c_str());
    return false;
}

bool SystemSoundManagerUtils::GetScannerFirstParameter(const char* key, int32_t maxSize)
{
    char paramValue[RINGTONEPARA_SIZE] = {0};
    maxSize = RINGTONEPARA_SIZE;
    GetParameter(key, "", paramValue, maxSize);
    std::string parameter(paramValue);
    MEDIA_LOGI("GetParameter end paramValue:%{public}s .", parameter.c_str());
    if (strcmp(paramValue, RINGTONE_PARAMETER_SCANNER_FIRST_TRUE) == 0) {
        return true;
    }
    if (strcmp(paramValue, RINGTONE_PARAMETER_SCANNER_FIRST_FALSE) == 0) {
        return false;
    }
    return false;
}

int32_t SystemSoundManagerUtils::GetTypeForSystemSoundUri(const std::string &audioUri)
{
    if (audioUri == NO_SYSTEM_SOUND || audioUri == NO_RING_SOUND) {
        return SystemToneUriType::NO_RINGTONES;
    }

    size_t pos = audioUri.find("sys_prod");
    if (pos == 0 || pos == 1) {
        // The audioUri of a preset ringtone starts with "sys prod” or "/sys prod".
        return SystemToneUriType::PRESET_RINGTONES;
    }
    pos = audioUri.find("data");
    if (pos == 0 || pos == 1) {
        // The audioUri of a custom ringtone starts with "data" or "/data".
        return SystemToneUriType::CUSTOM_RINGTONES;
    }
    return UNKNOW_RINGTONES;
}

std::string SystemSoundManagerUtils::GetErrorReason(const int32_t &errorCode)
{
    std::string errorReason = "";
    if (errorCode == MSERR_OK) {
        errorReason = "system tone playback successfully";
    } else {
        errorReason = "system tone playback failed";
    }
    return errorReason;
}

bool SystemSoundManagerUtils::IsSupportVibrator()
{
    return OHOS::system::GetBoolParameter("const.vibrator.support_vibrator", true);
}

std::string SystemSoundManagerUtils::GetTonePlaybackErrorReason(const int32_t &errorCode)
{
    std::string errorReason = "";
    if (errorCode == INVALID_DATASHARE) {
        errorReason = "Failed to CreateDataShareHelper!";
    } else if (errorCode == OPEN_FAILED) {
        errorReason = "Open audio uri failed!";
    } else if (errorCode == QUERY_FAILED) {
        errorReason = "query failed, ringtone library error!";
    } else if (errorCode == HAPTIC_SOURCE_INVALID) {
        errorReason = "Haptic source is invalid, haptic playback is muted!";
    } else {
        errorReason = "Invalid error";
    }
    return errorReason;
}

std::string SystemSoundManagerUtils::ExtractDisplayName(const std::string &uri)
{
    std::string displayName;
    size_t lastSlashPos = uri.find_last_of('/');
    if (lastSlashPos != std::string::npos) {
        displayName = uri.substr(lastSlashPos + 1);
        size_t lastDotPos = displayName.find_last_of('.');
        if (lastDotPos != std::string::npos) {
            displayName = displayName.substr(0, lastDotPos);
        }
    }
    return displayName;
}

bool SystemSoundManagerUtils::IsFileExisting(const std::string &fileUri)
{
    struct stat buffer;
    return (stat(fileUri.c_str(), &buffer) == 0);
}

std::string SystemSoundManagerUtils::GetHapticUriInHapticDir(const std::string &audioUri,
    const std::string &ringtonePath, const std::string &hapticsPath)
{
    std::string hapticUri = audioUri;
    size_t pos = hapticUri.find(ringtonePath);
    if (pos == std::string::npos) {
        return "";
    }
    hapticUri.replace(pos, ringtonePath.size(), hapticsPath);
    if (hapticUri.length() > AUDIO_FORMAT_STR.length() &&
        hapticUri.rfind(AUDIO_FORMAT_STR) == hapticUri.length() - AUDIO_FORMAT_STR.length()) {
        hapticUri.replace(hapticUri.rfind(AUDIO_FORMAT_STR), AUDIO_FORMAT_STR.length(), HAPTIC_FORMAT_STR);
        if (IsFileExisting(hapticUri)) {
            return hapticUri;
        }
    }
    return "";
}

std::string SystemSoundManagerUtils::GetHapticUriInAudioDir(const std::string &audioUri,
    const std::string &hapticsPath)
{
    std::string hapticUri = "";
    if (audioUri.length() <= AUDIO_FORMAT_STR.length() ||
        audioUri.rfind(AUDIO_FORMAT_STR) != audioUri.length() - AUDIO_FORMAT_STR.length()) {
        MEDIA_LOGW("invalid audio uri: %{public}s", audioUri.c_str());
        return hapticUri;
    }
    hapticUri = audioUri;
    if (!hapticsPath.empty()) {
        hapticUri.replace(0, hapticUri.rfind("/"), hapticsPath);
    }
    hapticUri.replace(hapticUri.rfind(AUDIO_FORMAT_STR), AUDIO_FORMAT_STR.length(), HAPTIC_FORMAT_STR);
    if (!IsFileExisting(hapticUri)) {
        MEDIA_LOGW("Failed to find the vibration json file for audioUri.");
        return "";
    }
    return hapticUri;
}

std::string SystemSoundManagerUtils::EncryptUri(const std::string &uri)
{
    if (uri.empty()) {
        return "";
    }
    size_t firstSlash = uri.find('/');
    if (firstSlash == std::string::npos) {
        return MaskFilename(uri);
    }
    size_t lastSlash = uri.find_last_of('/');
    if (lastSlash == firstSlash) {
        return "/" + MaskFilename(uri.substr(1));
    }
    size_t secondSlash = uri.find('/', firstSlash + 1);
    size_t secondLastSlash = uri.find_last_of('/', lastSlash - 1);
    if (secondSlash == lastSlash || secondSlash == secondLastSlash) {
        return uri.substr(0, lastSlash) + "/" + MaskFilename(uri.substr(lastSlash + 1));
    }
    std::string firstSegment = uri.substr(0, secondSlash);
    std::string lastDir = uri.substr(secondLastSlash, lastSlash - secondLastSlash);
    std::string filename = uri.substr(lastSlash + 1);
    return firstSegment + "/****" + lastDir + "/" + MaskFilename(filename);
}

MediaTrace::MediaTrace(const std::string &funcName)
{
    StartTrace(HITRACE_TAG_ZMEDIA, funcName);
    isSync_ = true;
}

void MediaTrace::TraceBegin(const std::string &funcName, int32_t taskId)
{
    StartAsyncTrace(HITRACE_TAG_ZMEDIA, funcName, taskId);
}

void MediaTrace::TraceEnd(const std::string &funcName, int32_t taskId)
{
    FinishAsyncTrace(HITRACE_TAG_ZMEDIA, funcName, taskId);
}

void MediaTrace::CounterTrace(const std::string &varName, int32_t val)
{
    CountTrace(HITRACE_TAG_ZMEDIA, varName, val);
}

MediaTrace::~MediaTrace()
{
    if (isSync_) {
        FinishTrace(HITRACE_TAG_ZMEDIA);
    }
}
} // namesapce Media
} // namespace OHOS