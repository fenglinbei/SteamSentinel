// Minimal zero-dependency native Win32 bootstrapper UI for SteamSentinel OnlineSetup.
#include "SteamSentinel.OnlineSetup.Core.h"

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST

int wmain(int argc, wchar_t** argv) {
    return SteamSentinel::OnlineSetup::RunSelfTestCli(argc, argv);
}

#else

#include <GeneratedPinnedCert.h>

#include <commctrl.h>

#include <algorithm>
#include <atomic>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <deque>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <utility>

namespace {

using SteamSentinel::OnlineSetup::CancelToken;
using SteamSentinel::OnlineSetup::ConfirmDownloadCallback;
using SteamSentinel::OnlineSetup::DownloadConfirmationInfo;
using SteamSentinel::OnlineSetup::ProgressUpdate;
using SteamSentinel::OnlineSetup::SetupErrorCode;
using SteamSentinel::OnlineSetup::SetupResult;
using SteamSentinel::OnlineSetup::SetupStage;
using SteamSentinel::OnlineSetup::kAppIconResourceId;
using SteamSentinel::OnlineSetup::kFallbackReleasesUrl;

constexpr wchar_t kSingleInstanceMutexName[] = L"Local\\SteamSentinel.OnlineSetup.SingleInstance";
constexpr wchar_t kWindowClassName[] = L"SteamSentinelOnlineSetupWindow";

// Single payload-free wake message; objects live strictly in the in-process queue.
constexpr UINT kMsgDrainQueue = WM_APP + 1;

constexpr UINT_PTR kCopyResetTimerId = 1;
constexpr UINT_PTR kQueuePollTimerId = 2;
constexpr UINT kCopyResetDelayMs = 2000;
constexpr UINT kQueuePollIntervalMs = 250;
constexpr ULONGLONG kProgressThrottleMs = 50;

constexpr int kCtrlTitleId = 1001;
constexpr int kCtrlDetailId = 1002;
constexpr int kCtrlProgressId = 1003;
constexpr int kBtnCancelId = IDCANCEL;
constexpr int kBtnInstallId = IDOK;
constexpr int kBtnRetryId = 1004;
constexpr int kBtnCopyLinkId = 1005;
constexpr int kBtnCloseId = 1006;

constexpr int kBaseClientWidth = 460;
constexpr int kBaseClientHeight = 215;
constexpr int kPadX = 24;
constexpr int kPadTop = 22;
constexpr int kIconLogicalSize = 40;
constexpr int kIconGapX = 14;
constexpr int kHeaderGapY = 16;
constexpr int kDetailMinRunningHeight = 38;
constexpr int kDetailProgressGapY = 8;
constexpr int kProgressLogicalHeight = 14;
constexpr int kFooterHeight = 56;
constexpr int kButtonHeight = 30;
constexpr int kButtonGapX = 8;
constexpr int kCancelButtonWidth = 88;
constexpr int kInstallButtonWidth = 104;
constexpr int kRetryButtonWidth = 84;
constexpr int kCopyButtonWidth = 144;
constexpr int kCloseButtonWidth = 84;
constexpr int kMaxErrorDetailLogicalHeight = 320;
constexpr int kProgressRangeMax = 1000;

constexpr COLORREF kWindowBgColor = RGB(255, 255, 255);
constexpr COLORREF kFooterBgColor = RGB(246, 247, 249);
constexpr COLORREF kDividerColor = RGB(229, 231, 235);
constexpr COLORREF kTitleTextColor = RGB(20, 24, 31);
constexpr COLORREF kErrorTitleColor = RGB(185, 28, 28);
constexpr COLORREF kDetailTextColor = RGB(75, 85, 99);
constexpr COLORREF kErrorDetailColor = RGB(55, 65, 81);

struct UniqueHandle {
    HANDLE value = nullptr;
    UniqueHandle() = default;
    explicit UniqueHandle(HANDLE h) : value(h) {}
    ~UniqueHandle() { reset(); }
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    void reset(HANDLE next = nullptr) noexcept {
        if (value != nullptr && value != INVALID_HANDLE_VALUE) {
            CloseHandle(value);
        }
        value = next;
    }
};

struct UniqueBrush {
    HBRUSH value = nullptr;
    UniqueBrush() = default;
    explicit UniqueBrush(HBRUSH b) : value(b) {}
    ~UniqueBrush() { reset(); }
    UniqueBrush(const UniqueBrush&) = delete;
    UniqueBrush& operator=(const UniqueBrush&) = delete;
    void reset(HBRUSH next = nullptr) noexcept {
        if (value != nullptr) {
            DeleteObject(value);
        }
        value = next;
    }
};

struct UniqueFont {
    HFONT value = nullptr;
    ~UniqueFont() { reset(); }
    void reset(HFONT next = nullptr) noexcept {
        if (value != nullptr) {
            DeleteObject(value);
        }
        value = next;
    }
};

struct UniqueIcon {
    HICON value = nullptr;
    ~UniqueIcon() { reset(); }
    void reset(HICON next = nullptr) noexcept {
        if (value != nullptr) {
            DestroyIcon(value);
        }
        value = next;
    }
};

struct UiStrings {
    bool isChinese = false;
    const wchar_t* windowTitle;
    const wchar_t* titleChecking;
    const wchar_t* titleConfirmPrefix;
    const wchar_t* titleDownloadingPrefix;
    const wchar_t* titleDownloadingFallback;
    const wchar_t* titleFallbackMirror;
    const wchar_t* titleVerifying;
    const wchar_t* titleLaunching;
    const wchar_t* titleCancelling;
    const wchar_t* titleFailed;
    const wchar_t* detailConnecting;
    const wchar_t* detailPreparingDownload;
    const wchar_t* detailVerifying;
    const wchar_t* detailPleaseWait;
    const wchar_t* detailCancelling;
    const wchar_t* detailFallbackFailed;
    const wchar_t* confirmSourcePrefix;
    const wchar_t* confirmSourceSuffix;
    const wchar_t* confirmNotesPrefix;
    const wchar_t* confirmPrompt;
    const wchar_t* errorCodePrefix;
    const wchar_t* btnCancel;
    const wchar_t* btnInstall;
    const wchar_t* btnRetry;
    const wchar_t* btnCopyLink;
    const wchar_t* btnCopied;
    const wchar_t* btnCopyFailed;
    const wchar_t* btnClose;
    const wchar_t* fontFace;
};

UiStrings SelectUiStrings() noexcept {
    const bool zh = PRIMARYLANGID(GetUserDefaultUILanguage()) == LANG_CHINESE;
    if (zh) {
        return {
            true,
            L"SteamSentinel 在线安装",
            L"检查最新版本",
            L"发现最新版本 SteamSentinel ",
            L"正在下载 SteamSentinel ",
            L"正在下载 SteamSentinel",
            L"切换备用镜像重试中",
            L"正在校验安装包安全性",
            L"正在启动安装向导",
            L"正在取消",
            L"安装未能完成",
            L"正在连接更新服务器...",
            L"正在连接下载服务器...",
            L"正在校验 SHA-256 与数字签名...",
            L"请稍候...",
            L"正在停止下载并清理临时文件...",
            L"无法下载或验证安装包，请重试或前往官网手动下载。",
            L"来源：",
            L"（已通过官方数字签名验证）",
            L"更新说明：",
            L"点击“开始安装”后将自动下载、校验并启动安装向导。",
            L"错误代码：",
            L"取消",
            L"开始安装",
            L"重试",
            L"复制官网下载链接",
            L"已复制",
            L"复制失败",
            L"关闭",
            L"Microsoft YaHei UI"
        };
    }
    return {
        false,
        L"SteamSentinel Online Setup",
        L"Checking for the latest version",
        L"Ready to install SteamSentinel ",
        L"Downloading SteamSentinel ",
        L"Downloading SteamSentinel",
        L"Switching to backup mirror",
        L"Verifying installer security",
        L"Launching setup wizard",
        L"Cancelling",
        L"Setup could not continue",
        L"Connecting to update server...",
        L"Connecting to download server...",
        L"Verifying SHA-256 hash and digital signature...",
        L"Please wait...",
        L"Stopping download and cleaning up temporary files...",
        L"Unable to download or verify the installer. Retry or download it from the official releases page.",
        L"Source: ",
        L" (verified official signature)",
        L"Release notes: ",
        L"Click \"Install\" to download, verify, and launch the setup wizard.",
        L"Error code: ",
        L"Cancel",
        L"Install",
        L"Retry",
        L"Copy release link",
        L"Copied",
        L"Copy failed",
        L"Close",
        L"Segoe UI"
    };
}

UINT QuerySystemDpi() noexcept {
    using GetDpiForSystemFn = UINT(WINAPI*)();
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32 != nullptr) {
        auto fn = reinterpret_cast<GetDpiForSystemFn>(GetProcAddress(user32, "GetDpiForSystem"));
        if (fn != nullptr) {
            const UINT dpi = fn();
            if (dpi != 0) return dpi;
        }
    }
    HDC hdc = GetDC(nullptr);
    if (hdc != nullptr) {
        const int dpiX = GetDeviceCaps(hdc, LOGPIXELSX);
        ReleaseDC(nullptr, hdc);
        if (dpiX > 0) return static_cast<UINT>(dpiX);
    }
    return 96;
}

UINT QueryWindowDpi(HWND hwnd) noexcept {
    using GetDpiForWindowFn = UINT(WINAPI*)(HWND);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32 != nullptr) {
        auto fn = reinterpret_cast<GetDpiForWindowFn>(GetProcAddress(user32, "GetDpiForWindow"));
        if (fn != nullptr) {
            const UINT dpi = fn(hwnd);
            if (dpi != 0) return dpi;
        }
    }
    return QuerySystemDpi();
}

int QuerySystemMetricForDpi(int index, UINT dpi) noexcept {
    using GetSystemMetricsForDpiFn = int(WINAPI*)(int, UINT);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32 != nullptr) {
        auto fn = reinterpret_cast<GetSystemMetricsForDpiFn>(GetProcAddress(user32, "GetSystemMetricsForDpi"));
        if (fn != nullptr) {
            const int value = fn(index, dpi);
            if (value > 0) return value;
        }
    }
    return GetSystemMetrics(index);
}

bool AdjustRectForDpi(RECT* rect, DWORD style, DWORD exStyle, UINT dpi) noexcept {
    using AdjustWindowRectExForDpiFn = BOOL(WINAPI*)(LPRECT, DWORD, BOOL, DWORD, UINT);
    HMODULE user32 = GetModuleHandleW(L"user32.dll");
    if (user32 != nullptr) {
        auto fn = reinterpret_cast<AdjustWindowRectExForDpiFn>(GetProcAddress(user32, "AdjustWindowRectExForDpi"));
        if (fn != nullptr) {
            return fn(rect, style, FALSE, exStyle, dpi) != FALSE;
        }
    }
    return AdjustWindowRectEx(rect, style, FALSE, exStyle) != FALSE;
}

int ScalePx(int logicalPx, UINT dpi) noexcept {
    return MulDiv(logicalPx, static_cast<int>(dpi), 96);
}

std::wstring FormatBytes(uint64_t bytes) {
    wchar_t buffer[64]{};
    constexpr double kKiB = 1024.0;
    constexpr double kMiB = 1024.0 * 1024.0;
    const double value = static_cast<double>(bytes);
    if (value >= kMiB * 10.0) {
        swprintf_s(buffer, L"%.1f MB", value / kMiB);
    } else if (value >= kMiB) {
        swprintf_s(buffer, L"%.2f MB", value / kMiB);
    } else if (value >= kKiB) {
        swprintf_s(buffer, L"%.0f KB", value / kKiB);
    } else {
        swprintf_s(buffer, L"%llu B", static_cast<unsigned long long>(bytes));
    }
    return buffer;
}

std::wstring FormatSpeed(double bytesPerSecond) {
    if (!std::isfinite(bytesPerSecond) || bytesPerSecond <= 0.0) {
        return {};
    }
    constexpr double kMiB = 1024.0 * 1024.0;
    const double mibPerSec = bytesPerSecond / kMiB;
    wchar_t buffer[64]{};
    if (mibPerSec >= 10.0) {
        swprintf_s(buffer, L"%.1f MB/s", mibPerSec);
    } else if (mibPerSec >= 0.01) {
        swprintf_s(buffer, L"%.2f MB/s", mibPerSec);
    } else {
        swprintf_s(buffer, L"< 0.01 MB/s");
    }
    return buffer;
}

std::wstring NormalizeLineEndings(const std::wstring& input) {
    std::wstring output;
    output.reserve(input.size() + 8);
    for (size_t i = 0; i < input.size(); ++i) {
        if (input[i] == L'\n' && (i == 0 || input[i - 1] != L'\r')) {
            output.push_back(L'\r');
        }
        output.push_back(input[i]);
    }
    return output;
}

void AppendSegment(std::wstring& target, const std::wstring& segment) {
    if (segment.empty()) return;
    if (!target.empty()) {
        target.append(L"  \u00B7  ");
    }
    target.append(segment);
}

std::wstring FormatAttempt(const UiStrings& strings, uint32_t attemptIndex, uint32_t totalAttempts) {
    // Only show backup mirror badge after the primary attempt failed to avoid confusing first-run users.
    if (attemptIndex <= 1 || totalAttempts <= 1) return {};
    wchar_t buffer[64]{};
    if (strings.isChinese) {
        swprintf_s(buffer, L"备用镜像 %u/%u", static_cast<unsigned>(attemptIndex), static_cast<unsigned>(totalAttempts));
    } else {
        swprintf_s(buffer, L"Backup mirror %u/%u", static_cast<unsigned>(attemptIndex), static_cast<unsigned>(totalAttempts));
    }
    return buffer;
}

std::wstring FormatReleaseNotesPreview(const std::wstring& raw) {
    auto isSpace = [](wchar_t ch) noexcept {
        return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n';
    };
    std::wstring collapsed;
    collapsed.reserve(std::min<size_t>(raw.size(), 200u));
    bool prevSpace = true;
    for (wchar_t ch : raw) {
        if (isSpace(ch)) {
            if (!prevSpace) {
                collapsed.push_back(L' ');
                prevSpace = true;
            }
        } else {
            collapsed.push_back(ch);
            prevSpace = false;
        }
    }
    while (!collapsed.empty() && collapsed.back() == L' ') {
        collapsed.pop_back();
    }
    constexpr size_t kMaxPreviewChars = 180u;
    if (collapsed.size() > kMaxPreviewChars) {
        collapsed.resize(kMaxPreviewChars);
        collapsed.append(L"...");
    }
    return collapsed;
}

enum class UiMode {
    Running,
    AwaitingConfirm,
    Failed
};

struct ConfirmSync {
    UniqueHandle decisionEvent;
    std::atomic<int> decision{ 0 }; // 0=pending, 1=approved, 2=declined
};

struct UiEvent {
    enum class Kind {
        Progress,
        ConfirmRequired,
        Launched,
        Finished
    };

    Kind kind = Kind::Progress;
    WPARAM generation = 0;
    ProgressUpdate progress{};
    DownloadConfirmationInfo confirmInfo{};
    std::wstring launchedVersion;
    SetupResult result{};
};

struct UiEventQueue {
    std::mutex mutex;
    std::deque<UiEvent> events;
};

void EnqueueUiEvent(HWND hwnd, const std::shared_ptr<UiEventQueue>& queue, UiEvent event) noexcept {
    if (!queue) return;
    try {
        {
            std::lock_guard<std::mutex> lock(queue->mutex);
            if (event.kind == UiEvent::Kind::Progress && !queue->events.empty()) {
                UiEvent& tail = queue->events.back();
                if (tail.kind == UiEvent::Kind::Progress &&
                    tail.generation == event.generation &&
                    tail.progress.stage == event.progress.stage &&
                    tail.progress.attemptIndex == event.progress.attemptIndex) {
                    tail = std::move(event);
                } else {
                    queue->events.push_back(std::move(event));
                }
            } else {
                queue->events.push_back(std::move(event));
            }
        }
        // Best-effort wake; the fallback poll timer guarantees eventual delivery even if the queue is full.
        PostMessageW(hwnd, kMsgDrainQueue, 0, 0);
    } catch (...) {
    }
}

bool CopyTextToClipboard(HWND hwnd, const wchar_t* text) noexcept {
    if (text == nullptr) return false;
    const size_t charCount = wcslen(text) + 1;
    const size_t byteCount = charCount * sizeof(wchar_t);

    bool opened = false;
    for (int attempt = 0; attempt < 3; ++attempt) {
        if (OpenClipboard(hwnd)) {
            opened = true;
            break;
        }
        Sleep(20);
    }
    if (!opened) return false;

    bool copied = false;
    if (EmptyClipboard()) {
        HGLOBAL mem = GlobalAlloc(GMEM_MOVEABLE, byteCount);
        if (mem != nullptr) {
            void* dst = GlobalLock(mem);
            if (dst != nullptr) {
                std::memcpy(dst, text, byteCount);
                GlobalUnlock(mem);
                if (SetClipboardData(CF_UNICODETEXT, mem) != nullptr) {
                    copied = true;
                    mem = nullptr; // Ownership transferred to the clipboard.
                }
            }
            if (mem != nullptr) {
                GlobalFree(mem);
            }
        }
    }
    CloseClipboard();
    return copied;
}

struct AppState {
    HINSTANCE instance = nullptr;
    UiStrings strings = SelectUiStrings();
    UINT dpi = 96;

    HWND titleLabel = nullptr;
    HWND detailLabel = nullptr;
    HWND progressBar = nullptr;
    HWND cancelButton = nullptr;
    HWND installButton = nullptr;
    HWND retryButton = nullptr;
    HWND copyLinkButton = nullptr;
    HWND closeButton = nullptr;

    UniqueFont titleFont;
    UniqueFont bodyFont;
    UniqueBrush bgBrush;
    UniqueBrush footerBrush;
    UniqueBrush dividerBrush;
    COLORREF windowBgColor = kWindowBgColor;
    COLORREF titleTextColor = kTitleTextColor;
    COLORREF errorTitleColor = kErrorTitleColor;
    COLORREF detailTextColor = kDetailTextColor;
    COLORREF errorDetailColor = kErrorDetailColor;
    bool highContrast = false;
    UniqueIcon bigIcon;
    UniqueIcon smallIcon;
    UniqueIcon headerIcon;

    UiMode mode = UiMode::Running;
    bool isMarquee = true;
    bool isCancelling = false;
    bool isLaunching = false;
    bool launched = false;
    bool workerRunning = false;
    bool copyTimerActive = false;
    bool pollTimerActive = false;
    bool needsRelayoutOnRestore = false;
    WPARAM runGeneration = 0;
    int exitCode = 0;

    std::wstring currentTitle;
    std::wstring currentDetail;
    DownloadConfirmationInfo pendingConfirm{};

    std::shared_ptr<CancelToken> cancelToken;
    std::shared_ptr<ConfirmSync> confirmSync;
    std::shared_ptr<UiEventQueue> eventQueue = std::make_shared<UiEventQueue>();
    std::thread worker;

    ~AppState() {
        if (confirmSync) {
            confirmSync->decision.store(2, std::memory_order_release);
            if (confirmSync->decisionEvent.value != nullptr && confirmSync->decisionEvent.value != INVALID_HANDLE_VALUE) {
                SetEvent(confirmSync->decisionEvent.value);
            }
        }
        if (cancelToken) {
            cancelToken->Cancel();
        }
        if (worker.joinable()) {
            worker.join();
        }
    }
};

void RejectPendingConfirm(AppState& state) noexcept {
    if (!state.confirmSync) return;
    state.confirmSync->decision.store(2, std::memory_order_release);
    if (state.confirmSync->decisionEvent.value != nullptr &&
        state.confirmSync->decisionEvent.value != INVALID_HANDLE_VALUE) {
        SetEvent(state.confirmSync->decisionEvent.value);
    }
}

void JoinWorker(AppState& state) noexcept {
    if (state.worker.joinable()) {
        state.worker.join();
    }
    state.workerRunning = false;
}

void ApplyIconResources(HWND hwnd, AppState& state) noexcept {
    const int bigSize = QuerySystemMetricForDpi(SM_CXICON, state.dpi);
    const int smallSize = QuerySystemMetricForDpi(SM_CXSMICON, state.dpi);
    const int headerSize = ScalePx(kIconLogicalSize, state.dpi);

    HICON nextBig = static_cast<HICON>(LoadImageW(
        state.instance, MAKEINTRESOURCEW(kAppIconResourceId), IMAGE_ICON,
        bigSize, bigSize, LR_DEFAULTCOLOR));
    HICON nextSmall = static_cast<HICON>(LoadImageW(
        state.instance, MAKEINTRESOURCEW(kAppIconResourceId), IMAGE_ICON,
        smallSize, smallSize, LR_DEFAULTCOLOR));
    HICON nextHeader = static_cast<HICON>(LoadImageW(
        state.instance, MAKEINTRESOURCEW(kAppIconResourceId), IMAGE_ICON,
        headerSize, headerSize, LR_DEFAULTCOLOR));

    if (nextBig != nullptr) {
        SendMessageW(hwnd, WM_SETICON, ICON_BIG, reinterpret_cast<LPARAM>(nextBig));
        state.bigIcon.reset(nextBig);
    }
    if (nextSmall != nullptr) {
        SendMessageW(hwnd, WM_SETICON, ICON_SMALL, reinterpret_cast<LPARAM>(nextSmall));
        state.smallIcon.reset(nextSmall);
    }
    if (nextHeader != nullptr) {
        state.headerIcon.reset(nextHeader);
    }
}

void ApplyFonts(AppState& state) noexcept {
    const int titleHeight = -MulDiv(12, static_cast<int>(state.dpi), 72);
    const int bodyHeight = -MulDiv(9, static_cast<int>(state.dpi), 72);

    HFONT nextTitle = CreateFontW(
        titleHeight, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, state.strings.fontFace);
    HFONT nextBody = CreateFontW(
        bodyHeight, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
        DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
        CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_DONTCARE, state.strings.fontFace);

    HWND bodyControls[] = {
        state.detailLabel,
        state.cancelButton,
        state.installButton,
        state.retryButton,
        state.copyLinkButton,
        state.closeButton
    };

    if (nextTitle != nullptr && state.titleLabel != nullptr) {
        SendMessageW(state.titleLabel, WM_SETFONT, reinterpret_cast<WPARAM>(nextTitle), MAKELPARAM(TRUE, 0));
        state.titleFont.reset(nextTitle);
    } else if (nextTitle != nullptr) {
        DeleteObject(nextTitle);
    }

    if (nextBody != nullptr) {
        for (HWND ctrl : bodyControls) {
            if (ctrl != nullptr) {
                SendMessageW(ctrl, WM_SETFONT, reinterpret_cast<WPARAM>(nextBody), MAKELPARAM(TRUE, 0));
            }
        }
        state.bodyFont.reset(nextBody);
    }
}

void SetProgressMarquee(AppState& state, bool enable) noexcept {
    if (state.progressBar == nullptr) return;
    if (state.isMarquee == enable) return;

    LONG_PTR style = GetWindowLongPtrW(state.progressBar, GWL_STYLE);
    if (enable) {
        SetWindowLongPtrW(state.progressBar, GWL_STYLE, style | PBS_MARQUEE);
        SendMessageW(state.progressBar, PBM_SETMARQUEE, TRUE, 30);
    } else {
        SendMessageW(state.progressBar, PBM_SETMARQUEE, FALSE, 0);
        SetWindowLongPtrW(state.progressBar, GWL_STYLE, style & ~static_cast<LONG_PTR>(PBS_MARQUEE));
        SendMessageW(state.progressBar, PBM_SETRANGE32, 0, kProgressRangeMax);
    }
    state.isMarquee = enable;
}

void SetProgressPercent(AppState& state, int permille) noexcept {
    if (state.progressBar == nullptr) return;
    const int clamped = std::max(0, std::min(kProgressRangeMax, permille));
    SetProgressMarquee(state, false);
    SendMessageW(state.progressBar, PBM_SETPOS, static_cast<WPARAM>(clamped), 0);
}

void SetLabelText(HWND ctrl, std::wstring& cache, const std::wstring& next) {
    if (cache == next) return;
    cache = next;
    if (ctrl != nullptr) {
        SetWindowTextW(ctrl, cache.c_str());
    }
}

int MeasureDetailTextHeight(HWND hwnd, const AppState& state, int contentWidth) noexcept {
    const int minHeight = ScalePx(kDetailMinRunningHeight, state.dpi);
    if (state.currentDetail.empty()) return minHeight;

    HDC hdc = GetDC(hwnd);
    if (hdc == nullptr) return minHeight;

    HGDIOBJ oldFont = nullptr;
    if (state.bodyFont.value != nullptr) {
        oldFont = SelectObject(hdc, state.bodyFont.value);
    }
    RECT calc{ 0, 0, contentWidth, 0 };
    DrawTextW(
        hdc,
        state.currentDetail.c_str(),
        -1,
        &calc,
        DT_CALCRECT | DT_WORDBREAK | DT_EDITCONTROL | DT_NOPREFIX);
    if (oldFont != nullptr) {
        SelectObject(hdc, oldFont);
    }
    ReleaseDC(hwnd, hdc);

    const int measured = (calc.bottom - calc.top) + ScalePx(10, state.dpi);
    const int maxHeight = ScalePx(kMaxErrorDetailLogicalHeight, state.dpi);
    return std::max(minHeight, std::min(maxHeight, measured));
}

bool IsHighContrastEnabled() noexcept {
    HIGHCONTRASTW hc{};
    hc.cbSize = sizeof(hc);
    if (!SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(hc), &hc, 0)) {
        return false;
    }
    return (hc.dwFlags & HCF_HIGHCONTRASTON) != 0;
}

void RefreshThemeResources(AppState& state) noexcept {
    const bool hc = IsHighContrastEnabled();
    state.highContrast = hc;
    if (hc) {
        state.windowBgColor = GetSysColor(COLOR_WINDOW);
        state.titleTextColor = GetSysColor(COLOR_WINDOWTEXT);
        state.errorTitleColor = GetSysColor(COLOR_HOTLIGHT);
        state.detailTextColor = GetSysColor(COLOR_WINDOWTEXT);
        state.errorDetailColor = GetSysColor(COLOR_WINDOWTEXT);
        state.bgBrush.reset(CreateSolidBrush(state.windowBgColor));
        state.footerBrush.reset(CreateSolidBrush(GetSysColor(COLOR_BTNFACE)));
        state.dividerBrush.reset(CreateSolidBrush(GetSysColor(COLOR_WINDOWFRAME)));
    } else {
        state.windowBgColor = kWindowBgColor;
        state.titleTextColor = kTitleTextColor;
        state.errorTitleColor = kErrorTitleColor;
        state.detailTextColor = kDetailTextColor;
        state.errorDetailColor = kErrorDetailColor;
        state.bgBrush.reset(CreateSolidBrush(kWindowBgColor));
        state.footerBrush.reset(CreateSolidBrush(kFooterBgColor));
        state.dividerBrush.reset(CreateSolidBrush(kDividerColor));
    }
}

void SyncDefaultButtonStyle(AppState& state, HWND defaultBtn) noexcept {
    HWND buttons[] = {
        state.cancelButton,
        state.installButton,
        state.retryButton,
        state.copyLinkButton,
        state.closeButton
    };
    for (HWND btn : buttons) {
        if (btn == nullptr) continue;
        LONG_PTR style = GetWindowLongPtrW(btn, GWL_STYLE);
        const bool isDefault = (defaultBtn != nullptr && btn == defaultBtn);
        const LONG_PTR nextType = isDefault ? BS_DEFPUSHBUTTON : BS_PUSHBUTTON;
        const LONG_PTR baseType = style & static_cast<LONG_PTR>(BS_TYPEMASK);
        if (baseType != nextType) {
            SendMessageW(btn, BM_SETSTYLE, static_cast<WPARAM>((style & ~static_cast<LONG_PTR>(BS_TYPEMASK)) | nextType), TRUE);
        }
    }
}

void FocusControlWithDefault(AppState& state, HWND target) noexcept {
    if (target == nullptr || !IsWindowVisible(target) || !IsWindowEnabled(target)) {
        return;
    }
    if (state.mode == UiMode::Failed) {
        const bool isActionButton =
            target == state.retryButton ||
            target == state.copyLinkButton ||
            target == state.closeButton;
        SyncDefaultButtonStyle(state, isActionButton ? target : state.retryButton);
    } else if (state.mode == UiMode::AwaitingConfirm) {
        const bool isActionButton =
            target == state.installButton ||
            target == state.cancelButton;
        SyncDefaultButtonStyle(state, isActionButton ? target : state.installButton);
    } else {
        SyncDefaultButtonStyle(state, nullptr);
    }
    SetFocus(target);
}

HWND PreferredFocusButton(const AppState& state) noexcept {
    if (state.mode == UiMode::Failed) return state.retryButton;
    if (state.mode == UiMode::AwaitingConfirm) return state.installButton;
    return state.cancelButton;
}

void ClampRectToWorkArea(const RECT& refRect, int& x, int& y, int width, int height) noexcept {
    HMONITOR monitor = MonitorFromRect(&refRect, MONITOR_DEFAULTTONEAREST);
    MONITORINFO info{};
    info.cbSize = sizeof(info);
    if (!GetMonitorInfoW(monitor, &info)) return;

    const RECT& work = info.rcWork;
    if (x + width > work.right) x = work.right - width;
    if (y + height > work.bottom) y = work.bottom - height;
    if (x < work.left) x = work.left;
    if (y < work.top) y = work.top;
}

void LayoutControls(HWND hwnd, AppState& state, bool centerOnMonitor, bool useProvidedOrigin, int providedX, int providedY) noexcept {
    if (IsIconic(hwnd)) {
        state.needsRelayoutOnRestore = true;
        return;
    }
    state.needsRelayoutOnRestore = false;

    const UINT dpi = state.dpi;
    const int clientW = ScalePx(kBaseClientWidth, dpi);
    const int padX = ScalePx(kPadX, dpi);
    const int padTop = ScalePx(kPadTop, dpi);
    const int iconSize = ScalePx(kIconLogicalSize, dpi);
    const int iconGap = ScalePx(kIconGapX, dpi);
    const int headerGap = ScalePx(kHeaderGapY, dpi);
    const int contentW = clientW - padX * 2;
    const int titleX = padX + iconSize + iconGap;
    const int titleW = clientW - padX - titleX;
    const int detailY = padTop + iconSize + headerGap;
    const int footerH = ScalePx(kFooterHeight, dpi);

    const DWORD style = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_STYLE));
    const DWORD exStyle = static_cast<DWORD>(GetWindowLongPtrW(hwnd, GWL_EXSTYLE));

    RECT probeRect{};
    if (useProvidedOrigin) {
        probeRect = RECT{ providedX, providedY, providedX + 1, providedY + 1 };
    } else {
        GetWindowRect(hwnd, &probeRect);
    }
    RECT work{};
    HMONITOR targetMonitor = centerOnMonitor
        ? MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY)
        : MonitorFromRect(&probeRect, MONITOR_DEFAULTTONEAREST);
    MONITORINFO monInfo{};
    monInfo.cbSize = sizeof(monInfo);
    if (GetMonitorInfoW(targetMonitor, &monInfo)) {
        work = monInfo.rcWork;
    } else {
        SystemParametersInfoW(SPI_GETWORKAREA, 0, &work, 0);
    }

    int detailH = ScalePx(kDetailMinRunningHeight, dpi);
    int clientH = ScalePx(kBaseClientHeight, dpi);

    const bool showExpandedDetail = (state.mode == UiMode::Failed || state.mode == UiMode::AwaitingConfirm);
    if (showExpandedDetail) {
        detailH = MeasureDetailTextHeight(hwnd, state, contentW);
        const int bodyBottomPad = ScalePx(20, dpi);
        RECT ncProbe{ 0, 0, clientW, ScalePx(kBaseClientHeight, dpi) };
        AdjustRectForDpi(&ncProbe, style, exStyle, dpi);
        const int ncH = (ncProbe.bottom - ncProbe.top) - ScalePx(kBaseClientHeight, dpi);
        const int workH = work.bottom - work.top;
        const int availableDetailH = workH - ncH - detailY - bodyBottomPad - footerH - ScalePx(24, dpi);
        const int dynamicMaxDetailH = std::min(
            ScalePx(kMaxErrorDetailLogicalHeight, dpi),
            std::max(ScalePx(kDetailMinRunningHeight, dpi), availableDetailH));
        detailH = std::max(ScalePx(kDetailMinRunningHeight, dpi), std::min(dynamicMaxDetailH, detailH));
        const int desiredH = detailY + detailH + bodyBottomPad + footerH;
        clientH = std::max(ScalePx(kBaseClientHeight, dpi), desiredH);
    }

    const int progressY = detailY + detailH + ScalePx(kDetailProgressGapY, dpi);
    const int progressH = ScalePx(kProgressLogicalHeight, dpi);

    RECT windowRect{ 0, 0, clientW, clientH };
    AdjustRectForDpi(&windowRect, style, exStyle, dpi);
    const int winW = windowRect.right - windowRect.left;
    const int winH = windowRect.bottom - windowRect.top;

    int targetX = providedX;
    int targetY = providedY;
    if (centerOnMonitor) {
        targetX = work.left + ((work.right - work.left) - winW) / 2;
        targetY = work.top + ((work.bottom - work.top) - winH) / 2;
        RECT ref{ targetX, targetY, targetX + winW, targetY + winH };
        ClampRectToWorkArea(ref, targetX, targetY, winW, winH);
    } else if (!useProvidedOrigin) {
        RECT current{};
        GetWindowRect(hwnd, &current);
        targetX = current.left;
        targetY = current.top;
        ClampRectToWorkArea(current, targetX, targetY, winW, winH);
    }

    SetWindowPos(hwnd, nullptr, targetX, targetY, winW, winH, SWP_NOZORDER | SWP_NOACTIVATE);

    const int btnH = ScalePx(kButtonHeight, dpi);
    const int btnY = (clientH - footerH) + (footerH - btnH) / 2;
    const int btnGap = ScalePx(kButtonGapX, dpi);

    if (state.titleLabel != nullptr) {
        MoveWindow(state.titleLabel, titleX, padTop, titleW, iconSize, TRUE);
    }
    if (state.detailLabel != nullptr) {
        MoveWindow(state.detailLabel, padX, detailY, contentW, detailH, TRUE);
    }
    if (state.progressBar != nullptr) {
        MoveWindow(state.progressBar, padX, progressY, contentW, progressH, TRUE);
        ShowWindow(state.progressBar, state.mode == UiMode::Running ? SW_SHOW : SW_HIDE);
    }

    const int cancelW = ScalePx(kCancelButtonWidth, dpi);
    const int cancelX = clientW - padX - cancelW;
    if (state.cancelButton != nullptr) {
        MoveWindow(state.cancelButton, cancelX, btnY, cancelW, btnH, TRUE);
        ShowWindow(state.cancelButton, state.mode == UiMode::Failed ? SW_HIDE : SW_SHOW);
    }

    const int installW = ScalePx(kInstallButtonWidth, dpi);
    const int installX = cancelX - btnGap - installW;
    if (state.installButton != nullptr) {
        MoveWindow(state.installButton, installX, btnY, installW, btnH, TRUE);
        ShowWindow(state.installButton, state.mode == UiMode::AwaitingConfirm ? SW_SHOW : SW_HIDE);
    }

    const int closeW = ScalePx(kCloseButtonWidth, dpi);
    const int copyW = ScalePx(kCopyButtonWidth, dpi);
    const int retryW = ScalePx(kRetryButtonWidth, dpi);
    const int closeX = clientW - padX - closeW;
    const int copyX = closeX - btnGap - copyW;
    const int retryX = copyX - btnGap - retryW;

    if (state.closeButton != nullptr) {
        MoveWindow(state.closeButton, closeX, btnY, closeW, btnH, TRUE);
        ShowWindow(state.closeButton, state.mode == UiMode::Failed ? SW_SHOW : SW_HIDE);
    }
    if (state.copyLinkButton != nullptr) {
        MoveWindow(state.copyLinkButton, copyX, btnY, copyW, btnH, TRUE);
        ShowWindow(state.copyLinkButton, state.mode == UiMode::Failed ? SW_SHOW : SW_HIDE);
    }
    if (state.retryButton != nullptr) {
        MoveWindow(state.retryButton, retryX, btnY, retryW, btnH, TRUE);
        ShowWindow(state.retryButton, state.mode == UiMode::Failed ? SW_SHOW : SW_HIDE);
    }

    InvalidateRect(hwnd, nullptr, TRUE);
}

void ResetCopyButtonLabel(HWND hwnd, AppState& state) noexcept {
    if (state.copyTimerActive) {
        KillTimer(hwnd, kCopyResetTimerId);
        state.copyTimerActive = false;
    }
    if (state.copyLinkButton != nullptr) {
        SetWindowTextW(state.copyLinkButton, state.strings.btnCopyLink);
    }
}

void StopQueuePollTimer(HWND hwnd, AppState& state) noexcept {
    if (state.pollTimerActive) {
        KillTimer(hwnd, kQueuePollTimerId);
        state.pollTimerActive = false;
    }
}

void EnterRunningState(HWND hwnd, AppState& state) {
    ResetCopyButtonLabel(hwnd, state);
    state.mode = UiMode::Running;
    state.pendingConfirm = DownloadConfirmationInfo{};
    state.isCancelling = false;
    state.isLaunching = false;
    state.launched = false;

    SetLabelText(state.titleLabel, state.currentTitle, state.strings.titleChecking);
    SetLabelText(state.detailLabel, state.currentDetail, state.strings.detailConnecting);

    if (state.cancelButton != nullptr) {
        EnableWindow(state.cancelButton, TRUE);
    }
    if (state.progressBar != nullptr) {
        state.isMarquee = false;
        SetProgressMarquee(state, true);
    }

    LayoutControls(hwnd, state, false, false, 0, 0);
    if (state.cancelButton != nullptr && !IsIconic(hwnd)) {
        FocusControlWithDefault(state, state.cancelButton);
    }
}

void EnterConfirmState(HWND hwnd, AppState& state, const DownloadConfirmationInfo& info) {
    ResetCopyButtonLabel(hwnd, state);
    state.mode = UiMode::AwaitingConfirm;
    state.pendingConfirm = info;
    state.isCancelling = false;
    state.isLaunching = false;

    if (state.progressBar != nullptr && state.isMarquee) {
        SendMessageW(state.progressBar, PBM_SETMARQUEE, FALSE, 0);
        state.isMarquee = false;
    }
    if (state.installButton != nullptr) {
        EnableWindow(state.installButton, TRUE);
    }
    if (state.cancelButton != nullptr) {
        EnableWindow(state.cancelButton, TRUE);
    }

    const UiStrings& s = state.strings;
    std::wstring nextTitle = std::wstring(s.titleConfirmPrefix) + info.version;

    std::wstring sourceHost = !info.primaryMirrorHost.empty() ? info.primaryMirrorHost : info.manifestHost;
    std::wstring detail = std::wstring(s.confirmSourcePrefix) + sourceHost + s.confirmSourceSuffix;
    const std::wstring& rawNotes = s.isChinese
        ? (!info.releaseNotesZh.empty() ? info.releaseNotesZh : info.releaseNotesEn)
        : (!info.releaseNotesEn.empty() ? info.releaseNotesEn : info.releaseNotesZh);
    const std::wstring notesPreview = FormatReleaseNotesPreview(rawNotes);
    if (!notesPreview.empty()) {
        detail.append(L"\r\n");
        detail.append(s.confirmNotesPrefix);
        detail.append(notesPreview);
    }
    detail.append(L"\r\n");
    detail.append(s.confirmPrompt);

    SetLabelText(state.titleLabel, state.currentTitle, nextTitle);
    SetLabelText(state.detailLabel, state.currentDetail, detail);

    LayoutControls(hwnd, state, false, false, 0, 0);
    if (state.installButton != nullptr && !IsIconic(hwnd)) {
        FocusControlWithDefault(state, state.installButton);
    }
}

void ApproveConfirmAndResume(HWND hwnd, AppState& state) {
    if (state.mode != UiMode::AwaitingConfirm || !state.workerRunning ||
        state.isCancelling || state.launched || !state.confirmSync) {
        return;
    }

    const UiStrings& s = state.strings;
    const std::wstring version = state.pendingConfirm.version;
    const std::wstring mirrorHost = !state.pendingConfirm.primaryMirrorHost.empty()
        ? state.pendingConfirm.primaryMirrorHost
        : state.pendingConfirm.manifestHost;

    state.mode = UiMode::Running;
    std::wstring nextTitle = !version.empty()
        ? (std::wstring(s.titleDownloadingPrefix) + version)
        : std::wstring(s.titleDownloadingFallback);
    std::wstring nextDetail;
    AppendSegment(nextDetail, mirrorHost);
    AppendSegment(nextDetail, s.detailPreparingDownload);

    SetLabelText(state.titleLabel, state.currentTitle, nextTitle);
    SetLabelText(state.detailLabel, state.currentDetail, nextDetail);

    if (state.installButton != nullptr) {
        EnableWindow(state.installButton, FALSE);
    }
    if (state.cancelButton != nullptr) {
        EnableWindow(state.cancelButton, TRUE);
    }
    if (state.progressBar != nullptr) {
        state.isMarquee = false;
        SetProgressMarquee(state, true);
    }

    LayoutControls(hwnd, state, false, false, 0, 0);
    if (state.cancelButton != nullptr && !IsIconic(hwnd)) {
        FocusControlWithDefault(state, state.cancelButton);
    }

    state.confirmSync->decision.store(1, std::memory_order_release);
    if (state.confirmSync->decisionEvent.value != nullptr &&
        state.confirmSync->decisionEvent.value != INVALID_HANDLE_VALUE) {
        SetEvent(state.confirmSync->decisionEvent.value);
    }
}

void EnterFailureState(HWND hwnd, AppState& state, const SetupResult& result) {
    ResetCopyButtonLabel(hwnd, state);
    state.mode = UiMode::Failed;
    state.pendingConfirm = DownloadConfirmationInfo{};
    state.isCancelling = false;
    state.isLaunching = false;
    if (state.cancelButton != nullptr) {
        EnableWindow(state.cancelButton, TRUE);
    }

    if (state.progressBar != nullptr && state.isMarquee) {
        SendMessageW(state.progressBar, PBM_SETMARQUEE, FALSE, 0);
        state.isMarquee = false;
    }

    std::wstring detail = state.strings.isChinese ? result.errorDetailZh : result.errorDetailEn;
    if (detail.empty()) {
        detail = state.strings.isChinese ? result.errorDetailEn : result.errorDetailZh;
    }
    if (detail.empty()) {
        detail = state.strings.detailFallbackFailed;
    } else {
        detail = NormalizeLineEndings(detail);
    }

    if (result.errorCode != SetupErrorCode::None) {
        detail.append(L"\r\n");
        detail.append(state.strings.errorCodePrefix);
        detail.append(std::to_wstring(static_cast<int>(result.errorCode)));
    }
    detail.append(L"\r\n");
    detail.append(state.strings.isChinese ? L"手动下载：" : L"Manual download: ");
    detail.append(kFallbackReleasesUrl);

    SetLabelText(state.titleLabel, state.currentTitle, state.strings.titleFailed);
    SetLabelText(state.detailLabel, state.currentDetail, detail);

    LayoutControls(hwnd, state, false, false, 0, 0);
    if (state.retryButton != nullptr && !IsIconic(hwnd)) {
        FocusControlWithDefault(state, state.retryButton);
    }
}

void TriggerCancel(HWND hwnd, AppState& state) {
    if (!state.workerRunning || state.launched || state.isLaunching || state.isCancelling) return;
    const bool wasConfirming = (state.mode == UiMode::AwaitingConfirm);
    state.isCancelling = true;
    state.mode = UiMode::Running;
    RejectPendingConfirm(state);
    if (state.cancelToken) {
        state.cancelToken->Cancel();
    }
    if (state.installButton != nullptr) {
        EnableWindow(state.installButton, FALSE);
    }
    if (state.cancelButton != nullptr) {
        EnableWindow(state.cancelButton, FALSE);
    }
    SetLabelText(state.titleLabel, state.currentTitle, state.strings.titleCancelling);
    SetLabelText(state.detailLabel, state.currentDetail, state.strings.detailCancelling);
    if (wasConfirming) {
        LayoutControls(hwnd, state, false, false, 0, 0);
    }
    SetProgressMarquee(state, true);
}

void ApplyProgressUpdate(AppState& state, const ProgressUpdate& update) {
    if (state.mode == UiMode::Failed || state.launched) return;
    if (state.isCancelling && update.stage != SetupStage::Launching) return;

    const UiStrings& s = state.strings;
    std::wstring nextTitle;
    std::wstring nextDetail;

    switch (update.stage) {
        case SetupStage::Checking:
            nextTitle = s.titleChecking;
            nextDetail = update.mirrorHost.empty() ? s.detailConnecting : update.mirrorHost;
            SetProgressMarquee(state, true);
            break;

        case SetupStage::AwaitingConfirmation:
            return;

        case SetupStage::Downloading:
            if (!update.version.empty()) {
                nextTitle = std::wstring(s.titleDownloadingPrefix) + update.version;
            } else {
                nextTitle = s.titleDownloadingFallback;
            }
            AppendSegment(nextDetail, update.mirrorHost);
            if (update.totalBytes > 0) {
                AppendSegment(nextDetail, FormatBytes(update.bytesDownloaded) + L" / " + FormatBytes(update.totalBytes));
            } else if (update.bytesDownloaded > 0) {
                AppendSegment(nextDetail, FormatBytes(update.bytesDownloaded));
            }
            AppendSegment(nextDetail, FormatSpeed(update.bytesPerSecond));
            AppendSegment(nextDetail, FormatAttempt(s, update.attemptIndex, update.totalAttempts));

            if (update.totalBytes > 0) {
                const double rawRatio = static_cast<double>(update.bytesDownloaded) / static_cast<double>(update.totalBytes);
                const double ratio = std::max(0.0, std::min(1.0, rawRatio));
                const int permille = static_cast<int>(std::llround(ratio * static_cast<double>(kProgressRangeMax)));
                SetProgressPercent(state, permille);
            } else {
                SetProgressMarquee(state, true);
            }
            break;

        case SetupStage::FallbackMirror:
            nextTitle = s.titleFallbackMirror;
            AppendSegment(nextDetail, update.mirrorHost);
            AppendSegment(nextDetail, FormatAttempt(s, update.attemptIndex, update.totalAttempts));
            SetProgressMarquee(state, true);
            break;

        case SetupStage::Verifying:
            nextTitle = s.titleVerifying;
            nextDetail = s.detailVerifying;
            SetProgressMarquee(state, true);
            break;

        case SetupStage::Launching:
            state.isCancelling = false;
            state.isLaunching = true;
            if (state.cancelButton != nullptr) {
                EnableWindow(state.cancelButton, FALSE);
            }
            nextTitle = s.titleLaunching;
            if (!update.version.empty()) {
                nextDetail = std::wstring(L"SteamSentinel ") + update.version;
            } else {
                nextDetail = s.detailPleaseWait;
            }
            SetProgressPercent(state, kProgressRangeMax);
            break;

        case SetupStage::Cancelled:
            nextTitle = s.titleCancelling;
            nextDetail = s.detailCancelling;
            SetProgressMarquee(state, true);
            break;

        case SetupStage::Completed:
        case SetupStage::Failed:
            return;
    }

    if (!nextTitle.empty()) {
        SetLabelText(state.titleLabel, state.currentTitle, nextTitle);
    }
    SetLabelText(state.detailLabel, state.currentDetail, nextDetail);
}

void StartWorker(HWND hwnd, AppState& state) {
    RejectPendingConfirm(state);
    JoinWorker(state);
    StopQueuePollTimer(hwnd, state);
    EnterRunningState(hwnd, state);

    state.runGeneration += 1;
    const WPARAM generation = state.runGeneration;
    auto cancel = std::make_shared<CancelToken>();
    auto confirmSync = std::make_shared<ConfirmSync>();
    confirmSync->decisionEvent.reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (confirmSync->decisionEvent.value == nullptr) {
        SetupResult failure;
        failure.success = false;
        failure.errorCode = SetupErrorCode::InternalError;
        failure.errorDetailZh = L"无法初始化安装确认同步事件。";
        failure.errorDetailEn = L"Unable to initialize the confirmation sync event.";
        EnterFailureState(hwnd, state, failure);
        return;
    }

    auto queue = state.eventQueue;
    state.cancelToken = cancel;
    state.confirmSync = confirmSync;
    state.workerRunning = true;
    state.pollTimerActive = SetTimer(hwnd, kQueuePollTimerId, kQueuePollIntervalMs, nullptr) != 0;

    try {
        state.worker = std::thread([hwnd, generation, cancel, confirmSync, queue]() {
            ULONGLONG lastProgressTick = 0;
            SetupStage lastStage = SetupStage::Checking;
            uint32_t lastAttempt = 0;
            bool hasSentProgress = false;

            auto onProgress = [hwnd, generation, queue, &lastProgressTick, &lastStage, &lastAttempt, &hasSentProgress](const ProgressUpdate& update) {
                const ULONGLONG now = GetTickCount64();
                const bool stageChanged = !hasSentProgress || update.stage != lastStage || update.attemptIndex != lastAttempt;
                const bool finishedDownload = update.totalBytes > 0 && update.bytesDownloaded >= update.totalBytes;
                if (!stageChanged && !finishedDownload && (now - lastProgressTick) < kProgressThrottleMs) {
                    return;
                }
                lastProgressTick = now;
                lastStage = update.stage;
                lastAttempt = update.attemptIndex;
                hasSentProgress = true;
                UiEvent ev;
                ev.kind = UiEvent::Kind::Progress;
                ev.generation = generation;
                ev.progress = update;
                EnqueueUiEvent(hwnd, queue, std::move(ev));
            };

            auto onConfirmDownload = [hwnd, generation, cancel, confirmSync, queue](const DownloadConfirmationInfo& info) -> bool {
                if (cancel->IsCancelled()) {
                    return false;
                }
                UiEvent ev;
                ev.kind = UiEvent::Kind::ConfirmRequired;
                ev.generation = generation;
                ev.confirmInfo = info;
                EnqueueUiEvent(hwnd, queue, std::move(ev));

                HANDLE waitHandles[2] = { confirmSync->decisionEvent.value, cancel->CancelEventHandle() };
                const DWORD handleCount = (waitHandles[1] != nullptr) ? 2u : 1u;
                for (;;) {
                    const DWORD waitMs = (handleCount == 2u) ? INFINITE : 50u;
                    const DWORD ws = WaitForMultipleObjects(handleCount, waitHandles, FALSE, waitMs);
                    if (ws == WAIT_OBJECT_0) {
                        return confirmSync->decision.load(std::memory_order_acquire) == 1 && !cancel->IsCancelled();
                    }
                    if (ws == WAIT_TIMEOUT) {
                        if (cancel->IsCancelled()) {
                            return false;
                        }
                        continue;
                    }
                    return false;
                }
            };

            auto onLaunched = [hwnd, generation, queue](const std::wstring& version) {
                UiEvent ev;
                ev.kind = UiEvent::Kind::Launched;
                ev.generation = generation;
                ev.launchedVersion = version;
                EnqueueUiEvent(hwnd, queue, std::move(ev));
            };

            SetupResult result;
            try {
                result = SteamSentinel::OnlineSetup::RunOnlineSetupFlow(*cancel, onProgress, onLaunched, onConfirmDownload);
            } catch (...) {
                result.success = false;
                result.errorCode = SetupErrorCode::InternalError;
                result.errorDetailZh = L"安装引导程序发生未预期的内部错误。";
                result.errorDetailEn = L"An unexpected internal error occurred in the online bootstrapper.";
            }

            UiEvent doneEvent;
            doneEvent.kind = UiEvent::Kind::Finished;
            doneEvent.generation = generation;
            doneEvent.result = std::move(result);
            EnqueueUiEvent(hwnd, queue, std::move(doneEvent));
        });
    } catch (...) {
        StopQueuePollTimer(hwnd, state);
        RejectPendingConfirm(state);
        state.workerRunning = false;
        SetupResult failure;
        failure.success = false;
        failure.errorCode = SetupErrorCode::InternalError;
        failure.errorDetailZh = L"无法启动下载工作线程。";
        failure.errorDetailEn = L"Unable to start the download worker thread.";
        EnterFailureState(hwnd, state, failure);
    }
}

void DrainUiEvents(HWND hwnd, AppState& state) {
    if (!state.eventQueue) return;
    std::deque<UiEvent> batch;
    {
        std::lock_guard<std::mutex> lock(state.eventQueue->mutex);
        batch.swap(state.eventQueue->events);
    }
    for (UiEvent& ev : batch) {
        if (ev.generation != state.runGeneration) {
            continue;
        }
        if (ev.kind == UiEvent::Kind::Progress) {
            ApplyProgressUpdate(state, ev.progress);
        } else if (ev.kind == UiEvent::Kind::ConfirmRequired) {
            if (!state.isCancelling && !state.launched && state.mode == UiMode::Running) {
                EnterConfirmState(hwnd, state, ev.confirmInfo);
            }
        } else if (ev.kind == UiEvent::Kind::Launched) {
            state.isLaunching = true;
            state.launched = true;
            if (state.copyTimerActive) {
                KillTimer(hwnd, kCopyResetTimerId);
                state.copyTimerActive = false;
            }
            ShowWindow(hwnd, SW_HIDE);
        } else if (ev.kind == UiEvent::Kind::Finished) {
            StopQueuePollTimer(hwnd, state);
            RejectPendingConfirm(state);
            JoinWorker(state);
            if (state.launched) {
                if (ev.result.hasInstallerExitCode) {
                    state.exitCode = static_cast<int>(ev.result.installerExitCode);
                } else {
                    state.exitCode = ev.result.success ? 0 : 1;
                }
                DestroyWindow(hwnd);
                return;
            }
            if (ev.result.cancelled || ev.result.errorCode == SetupErrorCode::Cancelled) {
                state.exitCode = ERROR_CANCELLED;
                DestroyWindow(hwnd);
                return;
            }
            if (ev.result.success) {
                state.exitCode = 0;
                DestroyWindow(hwnd);
                return;
            }
            state.exitCode = 1;
            EnterFailureState(hwnd, state, ev.result);
        }
    }
}

void CreateChildControls(HWND hwnd, AppState& state) {
    HINSTANCE inst = state.instance;
    state.titleLabel = CreateWindowExW(
        0, L"STATIC", state.strings.titleChecking,
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_CENTERIMAGE | SS_NOPREFIX | SS_ENDELLIPSIS,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlTitleId)), inst, nullptr);

    state.detailLabel = CreateWindowExW(
        0, L"STATIC", state.strings.detailConnecting,
        WS_CHILD | WS_VISIBLE | SS_LEFT | SS_NOPREFIX | SS_EDITCONTROL,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlDetailId)), inst, nullptr);

    state.progressBar = CreateWindowExW(
        0, PROGRESS_CLASSW, nullptr,
        WS_CHILD | WS_VISIBLE | PBS_SMOOTH | PBS_MARQUEE,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kCtrlProgressId)), inst, nullptr);
    if (state.progressBar != nullptr) {
        SendMessageW(state.progressBar, PBM_SETRANGE32, 0, kProgressRangeMax);
        SendMessageW(state.progressBar, PBM_SETMARQUEE, TRUE, 30);
    }

    state.cancelButton = CreateWindowExW(
        0, L"BUTTON", state.strings.btnCancel,
        WS_CHILD | WS_VISIBLE | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnCancelId)), inst, nullptr);

    state.installButton = CreateWindowExW(
        0, L"BUTTON", state.strings.btnInstall,
        WS_CHILD | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnInstallId)), inst, nullptr);

    state.retryButton = CreateWindowExW(
        0, L"BUTTON", state.strings.btnRetry,
        WS_CHILD | WS_TABSTOP | BS_DEFPUSHBUTTON,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnRetryId)), inst, nullptr);

    state.copyLinkButton = CreateWindowExW(
        0, L"BUTTON", state.strings.btnCopyLink,
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnCopyLinkId)), inst, nullptr);

    state.closeButton = CreateWindowExW(
        0, L"BUTTON", state.strings.btnClose,
        WS_CHILD | WS_TABSTOP | BS_PUSHBUTTON,
        0, 0, 10, 10, hwnd, reinterpret_cast<HMENU>(static_cast<INT_PTR>(kBtnCloseId)), inst, nullptr);

    state.currentTitle = state.strings.titleChecking;
    state.currentDetail = state.strings.detailConnecting;
}

void PaintWindow(HWND hwnd, const AppState& state) noexcept {
    PAINTSTRUCT ps{};
    HDC hdc = BeginPaint(hwnd, &ps);
    if (hdc == nullptr) return;

    RECT client{};
    GetClientRect(hwnd, &client);
    const int footerTop = client.bottom - ScalePx(kFooterHeight, state.dpi);

    RECT bodyRect{ client.left, client.top, client.right, std::max(0, footerTop) };
    FillRect(hdc, &bodyRect, state.bgBrush.value);

    RECT dividerRect{ client.left, std::max(0, footerTop), client.right, std::max(0, footerTop) + 1 };
    FillRect(hdc, &dividerRect, state.dividerBrush.value);

    RECT footerRect{ client.left, std::max(0, footerTop) + 1, client.right, client.bottom };
    FillRect(hdc, &footerRect, state.footerBrush.value);

    if (state.headerIcon.value != nullptr) {
        const int iconX = ScalePx(kPadX, state.dpi);
        const int iconY = ScalePx(kPadTop, state.dpi);
        const int iconSize = ScalePx(kIconLogicalSize, state.dpi);
        DrawIconEx(hdc, iconX, iconY, state.headerIcon.value, iconSize, iconSize, 0, nullptr, DI_NORMAL);
    }

    EndPaint(hwnd, &ps);
}

LRESULT CALLBACK MainWndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    auto* state = reinterpret_cast<AppState*>(GetWindowLongPtrW(hwnd, GWLP_USERDATA));

    if (msg == WM_NCCREATE) {
        const auto* create = reinterpret_cast<const CREATESTRUCTW*>(lParam);
        state = static_cast<AppState*>(create->lpCreateParams);
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(state));
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    if (state == nullptr) {
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    switch (msg) {
        case WM_CREATE:
            RefreshThemeResources(*state);
            state->dpi = QueryWindowDpi(hwnd);
            CreateChildControls(hwnd, *state);
            ApplyFonts(*state);
            ApplyIconResources(hwnd, *state);
            LayoutControls(hwnd, *state, true, false, 0, 0);
            return 0;

        case WM_SYSCOLORCHANGE:
        case WM_SETTINGCHANGE:
            RefreshThemeResources(*state);
            InvalidateRect(hwnd, nullptr, TRUE);
            if (state->titleLabel != nullptr) InvalidateRect(state->titleLabel, nullptr, TRUE);
            if (state->detailLabel != nullptr) InvalidateRect(state->detailLabel, nullptr, TRUE);
            break;

        case WM_DPICHANGED: {
            const UINT newDpi = HIWORD(wParam);
            if (newDpi != 0) {
                state->dpi = newDpi;
                ApplyFonts(*state);
                ApplyIconResources(hwnd, *state);
                const auto* suggested = reinterpret_cast<const RECT*>(lParam);
                LayoutControls(hwnd, *state, false, true, suggested->left, suggested->top);
            }
            return 0;
        }

        case WM_SIZE:
            if (wParam == SIZE_RESTORED || wParam == SIZE_MAXIMIZED) {
                if (state->needsRelayoutOnRestore) {
                    LayoutControls(hwnd, *state, false, false, 0, 0);
                    if (GetActiveWindow() == hwnd && !state->launched) {
                        FocusControlWithDefault(*state, PreferredFocusButton(*state));
                    }
                }
            }
            return 0;

        case DM_GETDEFID:
            if (state->mode == UiMode::AwaitingConfirm) {
                return MAKELRESULT(kBtnInstallId, DC_HASDEFID);
            }
            if (state->mode == UiMode::Failed) {
                return MAKELRESULT(kBtnRetryId, DC_HASDEFID);
            }
            return 0;

        case DM_SETDEFID: {
            HWND target = GetDlgItem(hwnd, static_cast<int>(wParam));
            if (target != nullptr) {
                SyncDefaultButtonStyle(*state, target);
            }
            return TRUE;
        }

        case WM_NEXTDLGCTL:
            if (LOWORD(lParam) != 0) {
                FocusControlWithDefault(*state, reinterpret_cast<HWND>(wParam));
            }
            return 0;

        case WM_ACTIVATE: {
            const LRESULT result = DefWindowProcW(hwnd, msg, wParam, lParam);
            if (LOWORD(wParam) != WA_INACTIVE && HIWORD(wParam) == 0 && !state->launched) {
                HWND focused = GetFocus();
                if (focused == nullptr || focused == hwnd) {
                    FocusControlWithDefault(*state, PreferredFocusButton(*state));
                }
            }
            return result;
        }

        case WM_PAINT:
            PaintWindow(hwnd, *state);
            return 0;

        case WM_ERASEBKGND:
            return 1;

        case WM_CTLCOLORSTATIC: {
            HDC hdc = reinterpret_cast<HDC>(wParam);
            const HWND control = reinterpret_cast<HWND>(lParam);
            SetBkMode(hdc, OPAQUE);
            SetBkColor(hdc, state->windowBgColor);
            if (control == state->titleLabel) {
                SetTextColor(hdc, state->mode == UiMode::Failed ? state->errorTitleColor : state->titleTextColor);
            } else {
                SetTextColor(hdc, state->mode == UiMode::Failed ? state->errorDetailColor : state->detailTextColor);
            }
            return reinterpret_cast<LRESULT>(state->bgBrush.value);
        }

        case WM_COMMAND: {
            const int controlId = LOWORD(wParam);
            switch (controlId) {
                case kBtnInstallId:
                    if (state->mode == UiMode::AwaitingConfirm && state->workerRunning) {
                        ApproveConfirmAndResume(hwnd, *state);
                    }
                    return 0;

                case kBtnCancelId:
                    if (state->workerRunning) {
                        TriggerCancel(hwnd, *state);
                    } else if (state->mode == UiMode::Failed) {
                        state->exitCode = 1;
                        DestroyWindow(hwnd);
                    }
                    return 0;

                case kBtnRetryId:
                    if (state->mode == UiMode::Failed && !state->workerRunning) {
                        StartWorker(hwnd, *state);
                    }
                    return 0;

                case kBtnCopyLinkId:
                    if (state->mode == UiMode::Failed) {
                        const bool copied = CopyTextToClipboard(hwnd, kFallbackReleasesUrl);
                        SetWindowTextW(state->copyLinkButton, copied ? state->strings.btnCopied : state->strings.btnCopyFailed);
                        if (state->copyTimerActive) {
                            KillTimer(hwnd, kCopyResetTimerId);
                        }
                        state->copyTimerActive = SetTimer(hwnd, kCopyResetTimerId, kCopyResetDelayMs, nullptr) != 0;
                    }
                    return 0;

                case kBtnCloseId:
                    if (!state->workerRunning) {
                        state->exitCode = 1;
                        DestroyWindow(hwnd);
                    }
                    return 0;

                default:
                    break;
            }
            break;
        }

        case WM_TIMER:
            if (wParam == kCopyResetTimerId) {
                ResetCopyButtonLabel(hwnd, *state);
                return 0;
            }
            if (wParam == kQueuePollTimerId) {
                DrainUiEvents(hwnd, *state);
                return 0;
            }
            break;

        case kMsgDrainQueue:
            DrainUiEvents(hwnd, *state);
            return 0;

        case WM_CLOSE:
            if (state->workerRunning) {
                if (!state->launched && !state->isLaunching) {
                    TriggerCancel(hwnd, *state);
                }
                return 0;
            }
            state->exitCode = state->mode == UiMode::Failed ? 1 : 0;
            DestroyWindow(hwnd);
            return 0;

        case WM_DESTROY:
            if (state->copyTimerActive) {
                KillTimer(hwnd, kCopyResetTimerId);
                state->copyTimerActive = false;
            }
            StopQueuePollTimer(hwnd, *state);
            RejectPendingConfirm(*state);
            if (state->cancelToken && !state->launched && !state->isLaunching) {
                state->cancelToken->Cancel();
            }
            JoinWorker(*state);
            if (state->eventQueue) {
                std::lock_guard<std::mutex> lock(state->eventQueue->mutex);
                state->eventQueue->events.clear();
            }
            PostQuitMessage(state->exitCode);
            return 0;

        default:
            break;
    }

    return DefWindowProcW(hwnd, msg, wParam, lParam);
}

void ActivateExistingInstance(const UiStrings& strings) noexcept {
    for (int attempt = 0; attempt < 5; ++attempt) {
        HWND existing = FindWindowW(kWindowClassName, nullptr);
        if (existing != nullptr) {
            if (IsWindowVisible(existing)) {
                if (IsIconic(existing)) {
                    ShowWindow(existing, SW_RESTORE);
                }
                SetForegroundWindow(existing);
            } else {
                MessageBoxW(
                    nullptr,
                    strings.isChinese
                        ? L"SteamSentinel 安装向导已在运行，请查看任务栏或管理员权限（UAC）提示。"
                        : L"SteamSentinel setup wizard is already running. Please check the taskbar or any UAC prompt.",
                    strings.windowTitle,
                    MB_OK | MB_ICONINFORMATION | MB_SETFOREGROUND);
            }
            return;
        }
        Sleep(100);
    }
}

} // namespace

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int nCmdShow) {
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX);
    SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32);

    const UiStrings startupStrings = SelectUiStrings();
    UniqueHandle singleInstanceMutex(CreateMutexW(nullptr, FALSE, kSingleInstanceMutexName));
    if (singleInstanceMutex.value != nullptr && GetLastError() == ERROR_ALREADY_EXISTS) {
        ActivateExistingInstance(startupStrings);
        return 0;
    }

    INITCOMMONCONTROLSEX icc{};
    icc.dwSize = sizeof(icc);
    icc.dwICC = ICC_PROGRESS_CLASS | ICC_STANDARD_CLASSES;
    InitCommonControlsEx(&icc);

    AppState state;
    state.instance = hInstance;
    state.strings = startupStrings;
    state.dpi = QuerySystemDpi();

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = MainWndProc;
    wc.hInstance = hInstance;
    wc.hCursor = LoadCursorW(nullptr, IDC_ARROW);
    wc.hbrBackground = nullptr;
    wc.lpszClassName = kWindowClassName;
    wc.hIcon = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(kAppIconResourceId), IMAGE_ICON, 0, 0, LR_DEFAULTSIZE | LR_SHARED));
    wc.hIconSm = static_cast<HICON>(LoadImageW(
        hInstance, MAKEINTRESOURCEW(kAppIconResourceId), IMAGE_ICON,
        QuerySystemMetricForDpi(SM_CXSMICON, state.dpi),
        QuerySystemMetricForDpi(SM_CYSMICON, state.dpi), LR_SHARED));

    if (RegisterClassExW(&wc) == 0) {
        return 1;
    }

    const DWORD windowStyle = WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX;
    const wchar_t* windowTitle = state.strings.windowTitle;

    HWND hwnd = CreateWindowExW(
        0,
        kWindowClassName,
        windowTitle,
        windowStyle,
        CW_USEDEFAULT,
        CW_USEDEFAULT,
        ScalePx(kBaseClientWidth, state.dpi),
        ScalePx(kBaseClientHeight, state.dpi),
        nullptr,
        nullptr,
        hInstance,
        &state);

    if (hwnd == nullptr) {
        return 1;
    }

    ShowWindow(hwnd, nCmdShow == 0 ? SW_SHOWNORMAL : nCmdShow);
    UpdateWindow(hwnd);

    StartWorker(hwnd, state);

    MSG msg{};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        if (state.mode == UiMode::Failed && !state.workerRunning &&
            msg.message == WM_KEYDOWN && msg.wParam == VK_ESCAPE) {
            SendMessageW(hwnd, WM_CLOSE, 0, 0);
            continue;
        }
        if (!IsDialogMessageW(hwnd, &msg)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    JoinWorker(state);
    return state.exitCode;
}

#endif // STEAMSENTINEL_ONLINESETUP_SELFTEST
