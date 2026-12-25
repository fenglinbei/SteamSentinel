#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include <GeneratedPinnedCert.h>

namespace SteamSentinel::OnlineSetup {

enum class SetupStage {
    Checking = 0,
    Downloading = 1,
    FallbackMirror = 2,
    Verifying = 3,
    Launching = 4,
    Completed = 5,
    Cancelled = 6,
    Failed = 7,
    AwaitingConfirmation = 8
};

enum class SetupErrorCode {
    None = 0,
    Cancelled = 1,
    PinnedCertInvalid = 2,
    NetworkError = 3,
    HttpError = 4,
    UnsafeUrlOrRedirect = 5,
    ManifestInvalidOrTooLarge = 6,
    ManifestSignatureInvalid = 7,
    ManifestExpired = 8,
    InstallerTooLargeOrEmpty = 9,
    DownloadFailedAllMirrors = 10,
    Sha256Mismatch = 11,
    AuthenticodeInvalid = 12,
    UnsafeLocalPath = 13,
    LaunchFailed = 14,
    InternalError = 15
};

struct ProgressUpdate {
    SetupStage stage = SetupStage::Checking;
    std::wstring mirrorHost;      // e.g. L"sentinel.yoxu.me"
    std::wstring version;         // Parsed latestAppVersion
    uint64_t bytesDownloaded = 0;
    uint64_t totalBytes = 0;      // 0 when Content-Length is unknown
    double bytesPerSecond = 0.0;
    uint32_t attemptIndex = 0;    // 1-based
    uint32_t totalAttempts = 0;
};

struct SetupResult {
    bool success = false;
    bool cancelled = false;
    SetupErrorCode errorCode = SetupErrorCode::None;
    std::wstring version;
    std::wstring sourceUrl;
    std::wstring errorDetailZh;
    std::wstring errorDetailEn;
    std::wstring launchedFilePath;
    uint64_t fileBytes = 0;
    std::string sha256Hex;
    DWORD installerExitCode = 0;
    bool hasInstallerExitCode = false;
};

struct VerifiedManifest {
    int schemaVersion = 0;
    std::string latestRuleVersion;
    std::string latestAppVersion;
    std::string minimumSupportedAppVersion;
    std::vector<std::wstring> appDownloadUrls;
    std::string appInstallerSha256; // Uppercase 64-char hex
    std::string releaseNotesZh;
    std::string releaseNotesEn;
};

class CancelToken {
public:
    CancelToken() noexcept;
    ~CancelToken();
    CancelToken(const CancelToken&) = delete;
    CancelToken& operator=(const CancelToken&) = delete;

    void Cancel() noexcept;
    bool IsCancelled() const noexcept;
    bool TryBeginLaunching() noexcept;
    HANDLE CancelEventHandle() const noexcept;

private:
    static constexpr int kStateRunning = 0;
    static constexpr int kStateCancelled = 1;
    static constexpr int kStateLaunching = 2;
    std::atomic<int> state_{ kStateRunning };
    HANDLE cancelEvent_ = nullptr;
};

struct DownloadConfirmationInfo {
    std::wstring version;
    std::wstring manifestHost;
    std::wstring primaryMirrorHost;
    uint32_t mirrorCount = 0;
    std::wstring releaseNotesZh;
    std::wstring releaseNotesEn;
};

using ProgressCallback = std::function<void(const ProgressUpdate&)>;
// Returns true to proceed with downloading and launching the installer, false to cancel.
using ConfirmDownloadCallback = std::function<bool(const DownloadConfirmationInfo&)>;

SetupResult RunOnlineSetupFlow(
    CancelToken& cancel,
    const ProgressCallback& onProgress,
    const std::function<void(const std::wstring& version)>& onLaunched,
    const ConfirmDownloadCallback& onConfirmDownload = {});

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
int RunSelfTestCli(int argc, wchar_t** argv);
#endif

} // namespace SteamSentinel::OnlineSetup
