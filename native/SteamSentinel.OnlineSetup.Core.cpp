#include "SteamSentinel.OnlineSetup.Core.h"

#include <winhttp.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <wintrust.h>
#include <softpub.h>
#include <shellapi.h>
#include <shlobj.h>
#include <objbase.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <cwchar>
#include <exception>
#include <limits>
#include <map>
#include <memory>
#include <sstream>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

#ifndef WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3
#define WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3 0x00002000
#endif

namespace SteamSentinel::OnlineSetup {

CancelToken::CancelToken() noexcept
    : cancelEvent_(CreateEventW(nullptr, TRUE, FALSE, nullptr)) {}

CancelToken::~CancelToken() {
    if (cancelEvent_ != nullptr) {
        CloseHandle(cancelEvent_);
        cancelEvent_ = nullptr;
    }
}

void CancelToken::Cancel() noexcept {
    int expected = kStateRunning;
    if (!state_.compare_exchange_strong(expected, kStateCancelled, std::memory_order_acq_rel)) {
        return;
    }
    if (cancelEvent_ != nullptr) {
        SetEvent(cancelEvent_);
    }
}

bool CancelToken::IsCancelled() const noexcept {
    return state_.load(std::memory_order_acquire) == kStateCancelled;
}

bool CancelToken::TryBeginLaunching() noexcept {
    int expected = kStateRunning;
    return state_.compare_exchange_strong(expected, kStateLaunching, std::memory_order_acq_rel);
}

HANDLE CancelToken::CancelEventHandle() const noexcept {
    return cancelEvent_;
}

namespace {

constexpr size_t kMaxManifestBytes = 4u * 1024u * 1024u;
constexpr size_t kMaxPayloadBytes = 3u * 1024u * 1024u;
constexpr uint64_t kMaxInstallerBytes = 256ULL * 1024ULL * 1024ULL;
constexpr size_t kMaxCertDerBytes = 64u * 1024u;
constexpr DWORD kMaxLeafCertBytes = 1024u * 1024u;
constexpr size_t kMaxUrlChars = 2048u;
constexpr size_t kMaxReleaseNotesUnits = 32768u;
constexpr size_t kMaxJsonDepth = 8u;
constexpr uint32_t kMaxRedirects = 5u;
constexpr ULONG kRsaPssSha256SaltBytes = 32u;
constexpr int64_t kTicksPerSecond = 10000000LL;
constexpr int64_t kTicksPerDay = 86400LL * kTicksPerSecond;
constexpr int64_t kWindowsToUnixEpochTicks = 116444736000000000LL;
constexpr int kManifestTimeoutMs = 15000;
constexpr ULONGLONG kManifestOverallTimeoutMs = 15000ULL;
constexpr int kInstallerConnectTimeoutMs = 15000;
constexpr int kInstallerIoTimeoutMs = 30000;
constexpr ULONGLONG kInstallerOverallTimeoutMs = 10ULL * 60ULL * 1000ULL;
constexpr int kFastFallbackConnectTimeoutMs = 5000;
constexpr ULONGLONG kFastFallbackHeaderDeadlineMs = 8000ULL;
constexpr int kFastFallbackReadTimeoutMs = 8000;
constexpr ULONGLONG kFastFallbackMinSpeedGraceMs = 8000ULL;
constexpr uint64_t kFastFallbackMinBytesPerSec = 150ULL * 1024ULL; // 150 KiB/s

enum class HttpTimeoutProfile {
    Manifest,
    InstallerWithFallback,
    InstallerFinal
};

struct FastFallbackPolicy {
    int connectTimeoutMs = kFastFallbackConnectTimeoutMs;
    ULONGLONG headerDeadlineMs = kFastFallbackHeaderDeadlineMs;
    int readTimeoutMs = kFastFallbackReadTimeoutMs;
    ULONGLONG minSpeedGraceMs = kFastFallbackMinSpeedGraceMs;
    uint64_t minBytesPerSec = kFastFallbackMinBytesPerSec;
};

// ============================================================================
// RAII Wrappers
// ============================================================================

struct Handle {
    HANDLE value = INVALID_HANDLE_VALUE;

    Handle() = default;
    explicit Handle(HANDLE h) noexcept : value(h) {}
    ~Handle() { Reset(); }

    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;

    Handle(Handle&& other) noexcept : value(other.value) {
        other.value = INVALID_HANDLE_VALUE;
    }

    Handle& operator=(Handle&& other) noexcept {
        if (this != &other) {
            Reset();
            value = other.value;
            other.value = INVALID_HANDLE_VALUE;
        }
        return *this;
    }

    bool Valid() const noexcept {
        return value != INVALID_HANDLE_VALUE && value != nullptr;
    }

    void Reset(HANDLE next = INVALID_HANDLE_VALUE) noexcept {
        if (Valid()) {
            CloseHandle(value);
        }
        value = next;
    }
};

struct WinHttpHandle {
    HINTERNET value = nullptr;

    WinHttpHandle() = default;
    explicit WinHttpHandle(HINTERNET h) noexcept : value(h) {}
    ~WinHttpHandle() { Reset(); }

    WinHttpHandle(const WinHttpHandle&) = delete;
    WinHttpHandle& operator=(const WinHttpHandle&) = delete;

    WinHttpHandle(WinHttpHandle&& other) noexcept : value(other.value) {
        other.value = nullptr;
    }

    WinHttpHandle& operator=(WinHttpHandle&& other) noexcept {
        if (this != &other) {
            Reset();
            value = other.value;
            other.value = nullptr;
        }
        return *this;
    }

    bool Valid() const noexcept { return value != nullptr; }

    HINTERNET Release() noexcept {
        HINTERNET h = value;
        value = nullptr;
        return h;
    }

    void Reset(HINTERNET next = nullptr) noexcept {
        if (value != nullptr) {
            WinHttpCloseHandle(value);
        }
        value = next;
    }
};

struct BCryptAlgHandle {
    BCRYPT_ALG_HANDLE value = nullptr;

    ~BCryptAlgHandle() {
        if (value != nullptr) {
            BCryptCloseAlgorithmProvider(value, 0);
        }
    }

    BCryptAlgHandle() = default;
    BCryptAlgHandle(const BCryptAlgHandle&) = delete;
    BCryptAlgHandle& operator=(const BCryptAlgHandle&) = delete;
};

struct BCryptHashHandle {
    BCRYPT_HASH_HANDLE value = nullptr;

    ~BCryptHashHandle() {
        if (value != nullptr) {
            BCryptDestroyHash(value);
        }
    }

    BCryptHashHandle() = default;
    BCryptHashHandle(const BCryptHashHandle&) = delete;
    BCryptHashHandle& operator=(const BCryptHashHandle&) = delete;
};

struct BCryptKeyHandle {
    BCRYPT_KEY_HANDLE value = nullptr;

    BCryptKeyHandle() = default;
    ~BCryptKeyHandle() { Reset(); }

    BCryptKeyHandle(const BCryptKeyHandle&) = delete;
    BCryptKeyHandle& operator=(const BCryptKeyHandle&) = delete;

    BCryptKeyHandle(BCryptKeyHandle&& other) noexcept : value(other.value) {
        other.value = nullptr;
    }

    BCryptKeyHandle& operator=(BCryptKeyHandle&& other) noexcept {
        if (this != &other) {
            Reset();
            value = other.value;
            other.value = nullptr;
        }
        return *this;
    }

    void Reset() noexcept {
        if (value != nullptr) {
            BCryptDestroyKey(value);
            value = nullptr;
        }
    }
};

struct CertContextHandle {
    PCCERT_CONTEXT value = nullptr;

    CertContextHandle() = default;
    explicit CertContextHandle(PCCERT_CONTEXT ctx) noexcept : value(ctx) {}
    ~CertContextHandle() {
        if (value != nullptr) {
            CertFreeCertificateContext(value);
        }
    }

    CertContextHandle(const CertContextHandle&) = delete;
    CertContextHandle& operator=(const CertContextHandle&) = delete;
};

struct ComInitGuard {
    bool initialized = false;

    ComInitGuard() noexcept {
        HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
        initialized = SUCCEEDED(hr);
    }

    ~ComInitGuard() {
        if (initialized) {
            CoUninitialize();
        }
    }

    ComInitGuard(const ComInitGuard&) = delete;
    ComInitGuard& operator=(const ComInitGuard&) = delete;
};

struct WinTrustStateGuard {
    GUID* actionId = nullptr;
    WINTRUST_DATA* data = nullptr;
    bool active = false;

    ~WinTrustStateGuard() {
        if (active && actionId != nullptr && data != nullptr) {
            data->dwStateAction = WTD_STATEACTION_CLOSE;
            WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), actionId, data);
        }
    }
};

// ============================================================================
// String / Encoding / Hex / Constant-Time Helpers
// ============================================================================

bool ConstantTimeEquals(const uint8_t* a, const uint8_t* b, size_t len) noexcept {
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= static_cast<uint8_t>(a[i] ^ b[i]);
    }
    return diff == 0;
}

wchar_t ToLowerAsciiW(wchar_t c) noexcept {
    return (c >= L'A' && c <= L'Z') ? static_cast<wchar_t>(c + (L'a' - L'A')) : c;
}

std::wstring ToLowerAsciiStringW(std::wstring_view s) {
    std::wstring out;
    out.reserve(s.size());
    for (wchar_t c : s) {
        out.push_back(ToLowerAsciiW(c));
    }
    return out;
}

bool EqualsAsciiIgnoreCaseW(std::wstring_view a, std::wstring_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (ToLowerAsciiW(a[i]) != ToLowerAsciiW(b[i])) {
            return false;
        }
    }
    return true;
}

bool StartsWithAsciiIgnoreCaseW(std::wstring_view text, std::wstring_view prefix) noexcept {
    if (text.size() < prefix.size()) {
        return false;
    }
    for (size_t i = 0; i < prefix.size(); ++i) {
        if (ToLowerAsciiW(text[i]) != ToLowerAsciiW(prefix[i])) {
            return false;
        }
    }
    return true;
}

bool IsValidUtf8(const uint8_t* data, size_t len) noexcept {
    size_t i = 0;
    while (i < len) {
        uint8_t b0 = data[i];
        if (b0 <= 0x7Fu) {
            ++i;
            continue;
        }
        if (b0 >= 0xC2u && b0 <= 0xDFu) {
            if (i + 1 >= len) return false;
            uint8_t b1 = data[i + 1];
            if ((b1 & 0xC0u) != 0x80u) return false;
            i += 2;
            continue;
        }
        if (b0 == 0xE0u) {
            if (i + 2 >= len) return false;
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            if (b1 < 0xA0u || b1 > 0xBFu || (b2 & 0xC0u) != 0x80u) return false;
            i += 3;
            continue;
        }
        if ((b0 >= 0xE1u && b0 <= 0xECu) || (b0 >= 0xEEu && b0 <= 0xEFu)) {
            if (i + 2 >= len) return false;
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u) return false;
            i += 3;
            continue;
        }
        if (b0 == 0xEDu) {
            if (i + 2 >= len) return false;
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            // Reject UTF-16 surrogates U+D800..U+DFFF (0xED 0xA0..0xBF)
            if (b1 < 0x80u || b1 > 0x9Fu || (b2 & 0xC0u) != 0x80u) return false;
            i += 3;
            continue;
        }
        if (b0 == 0xF0u) {
            if (i + 3 >= len) return false;
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            uint8_t b3 = data[i + 3];
            if (b1 < 0x90u || b1 > 0xBFu || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
            i += 4;
            continue;
        }
        if (b0 >= 0xF1u && b0 <= 0xF3u) {
            if (i + 3 >= len) return false;
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            uint8_t b3 = data[i + 3];
            if ((b1 & 0xC0u) != 0x80u || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
            i += 4;
            continue;
        }
        if (b0 == 0xF4u) {
            if (i + 3 >= len) return false;
            uint8_t b1 = data[i + 1];
            uint8_t b2 = data[i + 2];
            uint8_t b3 = data[i + 3];
            if (b1 < 0x80u || b1 > 0x8Fu || (b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return false;
            i += 4;
            continue;
        }
        return false;
    }
    return true;
}

bool Utf8ToWide(const std::string& utf8, std::wstring& outWide) {
    outWide.clear();
    if (utf8.empty()) {
        return true;
    }
    if (utf8.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    if (!IsValidUtf8(reinterpret_cast<const uint8_t*>(utf8.data()), utf8.size())) {
        return false;
    }
    int needed = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        nullptr,
        0);
    if (needed <= 0) {
        return false;
    }
    std::wstring result(static_cast<size_t>(needed), L'\0');
    int written = MultiByteToWideChar(
        CP_UTF8,
        MB_ERR_INVALID_CHARS,
        utf8.data(),
        static_cast<int>(utf8.size()),
        result.data(),
        needed);
    if (written != needed) {
        return false;
    }
    outWide = std::move(result);
    return true;
}

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
bool WideToUtf8(const std::wstring& wide, std::string& outUtf8) {
    outUtf8.clear();
    if (wide.empty()) {
        return true;
    }
    if (wide.size() > static_cast<size_t>(std::numeric_limits<int>::max())) {
        return false;
    }
    int needed = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        wide.data(),
        static_cast<int>(wide.size()),
        nullptr,
        0,
        nullptr,
        nullptr);
    if (needed <= 0) {
        return false;
    }
    std::string result(static_cast<size_t>(needed), '\0');
    int written = WideCharToMultiByte(
        CP_UTF8,
        WC_ERR_INVALID_CHARS,
        wide.data(),
        static_cast<int>(wide.size()),
        result.data(),
        needed,
        nullptr,
        nullptr);
    if (written != needed) {
        return false;
    }
    outUtf8 = std::move(result);
    return true;
}
#endif

std::string ToUpperHex(const uint8_t* data, size_t len) {
    static constexpr char kDigits[] = "0123456789ABCDEF";
    std::string out;
    out.reserve(len * 2u);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kDigits[(data[i] >> 4u) & 0x0Fu]);
        out.push_back(kDigits[data[i] & 0x0Fu]);
    }
    return out;
}

std::wstring ToLowerHexW(const uint8_t* data, size_t len) {
    static constexpr wchar_t kDigits[] = L"0123456789abcdef";
    std::wstring out;
    out.reserve(len * 2u);
    for (size_t i = 0; i < len; ++i) {
        out.push_back(kDigits[(data[i] >> 4u) & 0x0Fu]);
        out.push_back(kDigits[data[i] & 0x0Fu]);
    }
    return out;
}

int HexNibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

int HexNibbleW(wchar_t c) noexcept {
    if (c >= L'0' && c <= L'9') return static_cast<int>(c - L'0');
    if (c >= L'a' && c <= L'f') return 10 + static_cast<int>(c - L'a');
    if (c >= L'A' && c <= L'F') return 10 + static_cast<int>(c - L'A');
    return -1;
}

bool TryParseSha256Hex(const std::string& hex, std::array<uint8_t, 32>& outBytes, std::string& outNormalizedUpper) {
    if (hex.size() != 64u) {
        return false;
    }
    for (size_t i = 0; i < 32u; ++i) {
        int hi = HexNibble(hex[i * 2u]);
        int lo = HexNibble(hex[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            return false;
        }
        outBytes[i] = static_cast<uint8_t>((hi << 4) | lo);
    }
    outNormalizedUpper = ToUpperHex(outBytes.data(), outBytes.size());
    return true;
}

std::wstring FormatHexDwordW(DWORD value) {
    static constexpr wchar_t kDigits[] = L"0123456789ABCDEF";
    std::wstring out = L"0x";
    out.reserve(10u);
    for (int shift = 28; shift >= 0; shift -= 4) {
        out.push_back(kDigits[(value >> static_cast<unsigned int>(shift)) & 0x0Fu]);
    }
    return out;
}

SetupResult MakeFailure(SetupErrorCode code, std::wstring detailZh, std::wstring detailEn) {
    SetupResult result;
    result.success = false;
    result.cancelled = (code == SetupErrorCode::Cancelled);
    result.errorCode = code;
    result.errorDetailZh = std::move(detailZh);
    result.errorDetailEn = std::move(detailEn);
    return result;
}

SetupResult MakeCancelled() {
    return MakeFailure(
        SetupErrorCode::Cancelled,
        L"操作已由用户取消。",
        L"The setup operation was cancelled by the user.");
}

// ============================================================================
// CNG Crypto & Certificate Key Management
// ============================================================================

bool ComputeCngDigest(LPCWSTR algId, const uint8_t* data, size_t len, uint8_t* outDigest, ULONG digestLen) {
    BCryptAlgHandle alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.value, algId, nullptr, 0))) {
        return false;
    }
    BCryptHashHandle hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg.value, &hash.value, nullptr, 0, nullptr, 0, 0))) {
        return false;
    }
    size_t offset = 0;
    while (offset < len) {
        size_t chunk = std::min<size_t>(len - offset, 64u * 1024u * 1024u);
        if (!BCRYPT_SUCCESS(BCryptHashData(
                hash.value,
                const_cast<PUCHAR>(data + offset),
                static_cast<ULONG>(chunk),
                0))) {
            return false;
        }
        offset += chunk;
    }
    return BCRYPT_SUCCESS(BCryptFinishHash(hash.value, outDigest, digestLen, 0));
}

bool ComputeSha1(const uint8_t* data, size_t len, std::array<uint8_t, 20>& outDigest) {
    return ComputeCngDigest(BCRYPT_SHA1_ALGORITHM, data, len, outDigest.data(), static_cast<ULONG>(outDigest.size()));
}

bool ComputeSha256Buffer(const uint8_t* data, size_t len, std::array<uint8_t, 32>& outDigest) {
    return ComputeCngDigest(BCRYPT_SHA256_ALGORITHM, data, len, outDigest.data(), static_cast<ULONG>(outDigest.size()));
}

struct TrustedSigningKey {
    BCryptKeyHandle publicKey;
    DWORD keyBits = 0;
    std::array<uint8_t, 20> expectedCertSha1{};
    std::string expectedKeyId;
};

bool ImportRsaPublicKeyFromCertDer(const uint8_t* der, size_t derLen, TrustedSigningKey& outKey) {
    if (der == nullptr || derLen == 0 || derLen > kMaxCertDerBytes) {
        return false;
    }
    CertContextHandle cert(CertCreateCertificateContext(
        X509_ASN_ENCODING,
        der,
        static_cast<DWORD>(derLen)));
    if (cert.value == nullptr || cert.value->pCertInfo == nullptr) {
        return false;
    }
    if (cert.value->cbCertEncoded != static_cast<DWORD>(derLen)) {
        return false;
    }
    const CERT_PUBLIC_KEY_INFO& spki = cert.value->pCertInfo->SubjectPublicKeyInfo;
    if (spki.Algorithm.pszObjId == nullptr || std::strcmp(spki.Algorithm.pszObjId, szOID_RSA_RSA) != 0) {
        return false;
    }
    BCryptKeyHandle imported;
    if (!CryptImportPublicKeyInfoEx2(
            X509_ASN_ENCODING,
            const_cast<PCERT_PUBLIC_KEY_INFO>(&spki),
            0,
            nullptr,
            &imported.value)) {
        return false;
    }
    DWORD keyBits = 0;
    ULONG cbOut = 0;
    if (!BCRYPT_SUCCESS(BCryptGetProperty(
            imported.value,
            BCRYPT_KEY_STRENGTH,
            reinterpret_cast<PUCHAR>(&keyBits),
            sizeof(keyBits),
            &cbOut,
            0))) {
        return false;
    }
    if (cbOut != sizeof(keyBits) || keyBits < 2048u || keyBits > 16384u || (keyBits % 8u) != 0u) {
        return false;
    }
    outKey.publicKey = std::move(imported);
    outKey.keyBits = keyBits;
    return true;
}

bool LoadEmbeddedPinnedSigningKey(TrustedSigningKey& outKey) {
    static_assert(kPinnedCertDerLen > 0 && kPinnedCertDerLen <= kMaxCertDerBytes,
        "Pinned certificate DER length out of range.");
    std::array<uint8_t, 20> computedSha1{};
    if (!ComputeSha1(kPinnedCertDer, kPinnedCertDerLen, computedSha1)) {
        return false;
    }
    if (!ConstantTimeEquals(computedSha1.data(), kPinnedCertSha1, computedSha1.size())) {
        return false;
    }
    std::string computedKeyId = ToUpperHex(computedSha1.data(), computedSha1.size());
    if (computedKeyId != std::string(kPinnedSigningKeyId)) {
        return false;
    }
    if (!ImportRsaPublicKeyFromCertDer(kPinnedCertDer, kPinnedCertDerLen, outKey)) {
        return false;
    }
    outKey.expectedCertSha1 = computedSha1;
    outKey.expectedKeyId = std::move(computedKeyId);
    return true;
}

bool VerifyRsaPssSha256(
    const TrustedSigningKey& key,
    const std::vector<uint8_t>& payload,
    const std::vector<uint8_t>& signature) {
    if (key.publicKey.value == nullptr || key.keyBits < 2048u || (key.keyBits % 8u) != 0u) {
        return false;
    }
    if (signature.size() != static_cast<size_t>(key.keyBits / 8u)) {
        return false;
    }
    std::array<uint8_t, 32> digest{};
    if (!ComputeSha256Buffer(payload.data(), payload.size(), digest)) {
        return false;
    }
    BCRYPT_PSS_PADDING_INFO pssInfo{};
    pssInfo.pszAlgId = BCRYPT_SHA256_ALGORITHM;
    pssInfo.cbSalt = kRsaPssSha256SaltBytes;

    NTSTATUS status = BCryptVerifySignature(
        key.publicKey.value,
        &pssInfo,
        digest.data(),
        static_cast<ULONG>(digest.size()),
        const_cast<PUCHAR>(signature.data()),
        static_cast<ULONG>(signature.size()),
        BCRYPT_PAD_PSS);
    return status == 0;
}

// ============================================================================
// Strict RFC 4648 Base64 Decoder
// ============================================================================

int DecodeBase64Char(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return 26 + (c - 'a');
    if (c >= '0' && c <= '9') return 52 + (c - '0');
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

bool TryDecodeBase64Strict(const std::string& input, size_t maxDecodedBytes, std::vector<uint8_t>& outBytes) {
    outBytes.clear();
    if (input.empty() || (input.size() % 4u) != 0u) {
        return false;
    }
    const size_t n = input.size();
    size_t pad = 0;
    if (input[n - 1u] == '=') {
        ++pad;
        if (input[n - 2u] == '=') {
            ++pad;
        }
    }
    const size_t decodedSize = (n / 4u) * 3u - pad;
    if (decodedSize == 0 || decodedSize > maxDecodedBytes) {
        return false;
    }

    outBytes.reserve(decodedSize);
    for (size_t i = 0; i < n; i += 4u) {
        const bool isLast = (i + 4u == n);
        int v0 = DecodeBase64Char(input[i]);
        int v1 = DecodeBase64Char(input[i + 1u]);
        if (v0 < 0 || v1 < 0) {
            outBytes.clear();
            return false;
        }
        char c2 = input[i + 2u];
        char c3 = input[i + 3u];
        if (isLast && c2 == '=' && c3 == '=') {
            // 2 pad chars: lower 4 bits of v1 must be zero (canonical Base64)
            if ((v1 & 0x0F) != 0) {
                outBytes.clear();
                return false;
            }
            outBytes.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
        } else if (isLast && c3 == '=') {
            int v2 = DecodeBase64Char(c2);
            if (v2 < 0 || (v2 & 0x03) != 0) {
                // 1 pad char: lower 2 bits of v2 must be zero (canonical Base64)
                outBytes.clear();
                return false;
            }
            outBytes.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
            outBytes.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
        } else {
            int v2 = DecodeBase64Char(c2);
            int v3 = DecodeBase64Char(c3);
            if (v2 < 0 || v3 < 0) {
                outBytes.clear();
                return false;
            }
            outBytes.push_back(static_cast<uint8_t>((v0 << 2) | (v1 >> 4)));
            outBytes.push_back(static_cast<uint8_t>(((v1 & 0x0F) << 4) | (v2 >> 2)));
            outBytes.push_back(static_cast<uint8_t>(((v2 & 0x03) << 6) | v3));
        }
    }
    return outBytes.size() == decodedSize;
}

// ============================================================================
// Strict Hand-Written RFC 8259 JSON Parser
// (No duplicate keys, max depth 8, strict UTF-8 & \uXXXX/surrogates,
//  no trailing commas, no comments)
// ============================================================================

struct JsonValue {
    enum class Type {
        Null,
        Bool,
        Int64,
        Double,
        String,
        Array,
        Object
    };

    Type type = Type::Null;
    bool boolVal = false;
    int64_t intVal = 0;
    double doubleVal = 0.0;
    std::string stringVal;
    std::vector<JsonValue> arrayVal;
    std::map<std::string, JsonValue> objectVal;
};

struct JsonLimits {
    size_t maxTotalNodes = 64u;
    size_t maxObjectEntries = 16u;
    size_t maxArrayElements = 16u;
    size_t maxKeyBytes = 128u;
};

class StrictJsonParser {
public:
    StrictJsonParser(const uint8_t* data, size_t len, JsonLimits limits = JsonLimits{}) noexcept
        : data_(data), len_(len), limits_(limits) {}

    bool Parse(JsonValue& outRoot) {
        nodeCount_ = 0u;
        if (data_ == nullptr || len_ == 0) {
            return false;
        }
        if (!IsValidUtf8(data_, len_)) {
            return false;
        }
        SkipWhitespace();
        if (!ParseValue(outRoot, 0)) {
            return false;
        }
        SkipWhitespace();
        return pos_ == len_;
    }

private:
    const uint8_t* data_ = nullptr;
    size_t len_ = 0;
    size_t pos_ = 0;
    JsonLimits limits_{};
    size_t nodeCount_ = 0u;

    static bool IsJsonWhitespace(uint8_t b) noexcept {
        return b == 0x20u || b == 0x09u || b == 0x0Au || b == 0x0Du;
    }

    void SkipWhitespace() noexcept {
        while (pos_ < len_ && IsJsonWhitespace(data_[pos_])) {
            ++pos_;
        }
    }

    static void AppendUtf8CodePoint(std::string& out, uint32_t cp) {
        if (cp <= 0x7Fu) {
            out.push_back(static_cast<char>(cp));
        } else if (cp <= 0x7FFu) {
            out.push_back(static_cast<char>(0xC0u | (cp >> 6u)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else if (cp <= 0xFFFFu) {
            out.push_back(static_cast<char>(0xE0u | (cp >> 12u)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        } else {
            out.push_back(static_cast<char>(0xF0u | (cp >> 18u)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 12u) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | ((cp >> 6u) & 0x3Fu)));
            out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
        }
    }

    bool ParseHex4(uint16_t& outUnit) noexcept {
        if (pos_ + 4u > len_) {
            return false;
        }
        uint16_t val = 0;
        for (size_t i = 0; i < 4u; ++i) {
            int nib = HexNibble(static_cast<char>(data_[pos_ + i]));
            if (nib < 0) {
                return false;
            }
            val = static_cast<uint16_t>((val << 4u) | static_cast<uint16_t>(nib));
        }
        pos_ += 4u;
        outUnit = val;
        return true;
    }

    bool ParseString(std::string& out) {
        out.clear();
        if (pos_ >= len_ || data_[pos_] != '"') {
            return false;
        }
        ++pos_;
        while (pos_ < len_) {
            uint8_t ch = data_[pos_++];
            if (ch == '"') {
                return true;
            }
            if (ch < 0x20u) {
                // Unescaped control characters are forbidden by RFC 8259
                return false;
            }
            if (ch == '\\') {
                if (pos_ >= len_) {
                    return false;
                }
                uint8_t esc = data_[pos_++];
                switch (esc) {
                case '"': out.push_back('"'); break;
                case '\\': out.push_back('\\'); break;
                case '/': out.push_back('/'); break;
                case 'b': out.push_back('\b'); break;
                case 'f': out.push_back('\f'); break;
                case 'n': out.push_back('\n'); break;
                case 'r': out.push_back('\r'); break;
                case 't': out.push_back('\t'); break;
                case 'u': {
                    uint16_t u1 = 0;
                    if (!ParseHex4(u1)) {
                        return false;
                    }
                    if (u1 >= 0xD800u && u1 <= 0xDBFFu) {
                        // High surrogate MUST be followed by \uXXXX low surrogate
                        if (pos_ + 2u > len_ || data_[pos_] != '\\' || data_[pos_ + 1u] != 'u') {
                            return false;
                        }
                        pos_ += 2u;
                        uint16_t u2 = 0;
                        if (!ParseHex4(u2) || u2 < 0xDC00u || u2 > 0xDFFFu) {
                            return false;
                        }
                        uint32_t cp = 0x10000u +
                            ((static_cast<uint32_t>(u1) - 0xD800u) << 10u) +
                            (static_cast<uint32_t>(u2) - 0xDC00u);
                        AppendUtf8CodePoint(out, cp);
                    } else if (u1 >= 0xDC00u && u1 <= 0xDFFFu) {
                        // Unpaired low surrogate is invalid
                        return false;
                    } else {
                        AppendUtf8CodePoint(out, static_cast<uint32_t>(u1));
                    }
                    break;
                }
                default:
                    return false;
                }
            } else {
                out.push_back(static_cast<char>(ch));
            }
        }
        return false;
    }

    bool ParseNumber(JsonValue& out) {
        const size_t start = pos_;
        bool negative = false;
        if (pos_ < len_ && data_[pos_] == '-') {
            negative = true;
            ++pos_;
        }
        if (pos_ >= len_) {
            return false;
        }
        if (data_[pos_] == '0') {
            ++pos_;
            if (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                // Leading zero forbidden
                return false;
            }
        } else if (data_[pos_] >= '1' && data_[pos_] <= '9') {
            while (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                ++pos_;
            }
        } else {
            return false;
        }

        bool isFloat = false;
        if (pos_ < len_ && data_[pos_] == '.') {
            isFloat = true;
            ++pos_;
            if (pos_ >= len_ || data_[pos_] < '0' || data_[pos_] > '9') {
                return false;
            }
            while (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                ++pos_;
            }
        }
        if (pos_ < len_ && (data_[pos_] == 'e' || data_[pos_] == 'E')) {
            isFloat = true;
            ++pos_;
            if (pos_ < len_ && (data_[pos_] == '+' || data_[pos_] == '-')) {
                ++pos_;
            }
            if (pos_ >= len_ || data_[pos_] < '0' || data_[pos_] > '9') {
                return false;
            }
            while (pos_ < len_ && data_[pos_] >= '0' && data_[pos_] <= '9') {
                ++pos_;
            }
        }

        if (!isFloat) {
            size_t digitPos = negative ? (start + 1u) : start;
            uint64_t acc = 0;
            const uint64_t limit = negative
                ? (static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL)
                : static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
            bool overflow = false;
            for (size_t i = digitPos; i < pos_; ++i) {
                uint64_t d = static_cast<uint64_t>(data_[i] - '0');
                if (acc > (limit - d) / 10ULL) {
                    overflow = true;
                    break;
                }
                acc = acc * 10ULL + d;
            }
            if (!overflow) {
                out.type = JsonValue::Type::Int64;
                if (negative) {
                    if (acc == static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL) {
                        out.intVal = std::numeric_limits<int64_t>::min();
                    } else {
                        out.intVal = -static_cast<int64_t>(acc);
                    }
                } else {
                    out.intVal = static_cast<int64_t>(acc);
                }
                return true;
            }
        }

        std::string token(reinterpret_cast<const char*>(data_ + start), pos_ - start);
        try {
            size_t parsedChars = 0;
            double d = std::stod(token, &parsedChars);
            if (parsedChars != token.size()) {
                return false;
            }
            out.type = JsonValue::Type::Double;
            out.doubleVal = d;
            return true;
        } catch (...) {
            return false;
        }
    }

    bool MatchLiteral(const char* lit, size_t litLen) noexcept {
        if (pos_ + litLen > len_) {
            return false;
        }
        if (std::memcmp(data_ + pos_, lit, litLen) != 0) {
            return false;
        }
        pos_ += litLen;
        return true;
    }

    bool ParseArray(JsonValue& out, size_t depth) {
        if (depth >= kMaxJsonDepth) {
            return false;
        }
        ++pos_; // consume '['
        out.type = JsonValue::Type::Array;
        out.arrayVal.clear();
        SkipWhitespace();
        if (pos_ < len_ && data_[pos_] == ']') {
            ++pos_;
            return true;
        }
        for (;;) {
            if (out.arrayVal.size() >= limits_.maxArrayElements) {
                return false;
            }
            JsonValue elem;
            if (!ParseValue(elem, depth + 1u)) {
                return false;
            }
            out.arrayVal.push_back(std::move(elem));
            SkipWhitespace();
            if (pos_ >= len_) {
                return false;
            }
            if (data_[pos_] == ']') {
                ++pos_;
                return true;
            }
            if (data_[pos_] != ',') {
                return false;
            }
            ++pos_;
            SkipWhitespace();
            // Reject trailing comma
            if (pos_ >= len_ || data_[pos_] == ']') {
                return false;
            }
        }
    }

    bool ParseObject(JsonValue& out, size_t depth) {
        if (depth >= kMaxJsonDepth) {
            return false;
        }
        ++pos_; // consume '{'
        out.type = JsonValue::Type::Object;
        out.objectVal.clear();
        SkipWhitespace();
        if (pos_ < len_ && data_[pos_] == '}') {
            ++pos_;
            return true;
        }
        for (;;) {
            if (out.objectVal.size() >= limits_.maxObjectEntries) {
                return false;
            }
            if (pos_ >= len_ || data_[pos_] != '"') {
                return false;
            }
            std::string key;
            if (!ParseString(key) || key.size() > limits_.maxKeyBytes) {
                return false;
            }
            SkipWhitespace();
            if (pos_ >= len_ || data_[pos_] != ':') {
                return false;
            }
            ++pos_;
            SkipWhitespace();
            JsonValue val;
            if (!ParseValue(val, depth + 1u)) {
                return false;
            }
            auto inserted = out.objectVal.emplace(std::move(key), std::move(val));
            if (!inserted.second) {
                // Duplicate JSON object key rejected
                return false;
            }
            SkipWhitespace();
            if (pos_ >= len_) {
                return false;
            }
            if (data_[pos_] == '}') {
                ++pos_;
                return true;
            }
            if (data_[pos_] != ',') {
                return false;
            }
            ++pos_;
            SkipWhitespace();
            // Reject trailing comma
            if (pos_ >= len_ || data_[pos_] != '"') {
                return false;
            }
        }
    }

    bool ParseValue(JsonValue& out, size_t depth) {
        if (pos_ >= len_ || nodeCount_ >= limits_.maxTotalNodes) {
            return false;
        }
        ++nodeCount_;
        uint8_t c = data_[pos_];
        if (c == '{') {
            return ParseObject(out, depth);
        }
        if (c == '[') {
            return ParseArray(out, depth);
        }
        if (c == '"') {
            out.type = JsonValue::Type::String;
            return ParseString(out.stringVal);
        }
        if (c == 't') {
            if (!MatchLiteral("true", 4u)) return false;
            out.type = JsonValue::Type::Bool;
            out.boolVal = true;
            return true;
        }
        if (c == 'f') {
            if (!MatchLiteral("false", 5u)) return false;
            out.type = JsonValue::Type::Bool;
            out.boolVal = false;
            return true;
        }
        if (c == 'n') {
            if (!MatchLiteral("null", 4u)) return false;
            out.type = JsonValue::Type::Null;
            return true;
        }
        if (c == '-' || (c >= '0' && c <= '9')) {
            return ParseNumber(out);
        }
        return false;
    }
};

// ============================================================================
// ISO-8601 UTC Parsing & Numeric Version Comparison
// ============================================================================

bool ParseFixedDigits(const std::string& s, size_t pos, size_t count, int& outVal) noexcept {
    if (pos + count > s.size()) {
        return false;
    }
    int v = 0;
    for (size_t i = 0; i < count; ++i) {
        char c = s[pos + i];
        if (c < '0' || c > '9') {
            return false;
        }
        v = v * 10 + (c - '0');
    }
    outVal = v;
    return true;
}

bool IsLeapYear(int year) noexcept {
    return (year % 4 == 0) && ((year % 100 != 0) || (year % 400 == 0));
}

int DaysInMonth(int year, int month) noexcept {
    static constexpr int kDays[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) return 0;
    if (month == 2 && IsLeapYear(year)) return 29;
    return kDays[month - 1];
}

int64_t DaysFromCivil(int64_t y, unsigned m, unsigned d) noexcept {
    y -= (m <= 2u) ? 1 : 0;
    const int64_t era = (y >= 0 ? y : y - 399) / 400;
    const unsigned yoe = static_cast<unsigned>(y - era * 400);
    const unsigned mp = (m > 2u) ? (m - 3u) : (m + 9u);
    const unsigned doy = (153u * mp + 2u) / 5u + d - 1u;
    const unsigned doe = yoe * 365u + yoe / 4u - yoe / 100u + doy;
    return era * 146097 + static_cast<int64_t>(doe) - 719468;
}

bool TryParseIso8601UtcTicks(const std::string& text, int64_t& outUtcTicks100ns) noexcept {
    // Expected: YYYY-MM-DDTHH:MM:SS[.f{1..9}](Z|[+-]HH:MM)
    if (text.size() < 20u || text.size() > 64u) {
        return false;
    }
    int year = 0, month = 0, day = 0, hour = 0, minute = 0, second = 0;
    if (!ParseFixedDigits(text, 0, 4, year) ||
        text[4] != '-' ||
        !ParseFixedDigits(text, 5, 2, month) ||
        text[7] != '-' ||
        !ParseFixedDigits(text, 8, 2, day) ||
        (text[10] != 'T' && text[10] != 't') ||
        !ParseFixedDigits(text, 11, 2, hour) ||
        text[13] != ':' ||
        !ParseFixedDigits(text, 14, 2, minute) ||
        text[16] != ':' ||
        !ParseFixedDigits(text, 17, 2, second)) {
        return false;
    }
    if (year < 1970 || year > 9999 ||
        month < 1 || month > 12 ||
        day < 1 || day > DaysInMonth(year, month) ||
        hour < 0 || hour > 23 ||
        minute < 0 || minute > 59 ||
        second < 0 || second > 59) {
        return false;
    }

    size_t pos = 19u;
    int64_t fracTicks = 0;
    if (pos < text.size() && text[pos] == '.') {
        ++pos;
        size_t fracCount = 0;
        int64_t weight = 1000000LL;
        while (pos < text.size() && text[pos] >= '0' && text[pos] <= '9') {
            if (fracCount < 7u) {
                fracTicks += static_cast<int64_t>(text[pos] - '0') * weight;
                weight /= 10LL;
            }
            ++fracCount;
            ++pos;
        }
        if (fracCount == 0u || fracCount > 9u) {
            return false;
        }
    }

    if (pos >= text.size()) {
        return false;
    }

    int64_t offsetSeconds = 0;
    if (text[pos] == 'Z' || text[pos] == 'z') {
        ++pos;
        if (pos != text.size()) {
            return false;
        }
    } else if (text[pos] == '+' || text[pos] == '-') {
        int sign = (text[pos] == '+') ? 1 : -1;
        ++pos;
        int offH = 0, offM = 0;
        if (pos + 5u != text.size() ||
            !ParseFixedDigits(text, pos, 2, offH) ||
            text[pos + 2u] != ':' ||
            !ParseFixedDigits(text, pos + 3u, 2, offM)) {
            return false;
        }
        if (offH < 0 || offH > 14 || offM < 0 || offM > 59 || (offH == 14 && offM > 0)) {
            return false;
        }
        offsetSeconds = static_cast<int64_t>(sign) * (static_cast<int64_t>(offH) * 3600LL + static_cast<int64_t>(offM) * 60LL);
    } else {
        return false;
    }

    int64_t days = DaysFromCivil(year, static_cast<unsigned>(month), static_cast<unsigned>(day));
    int64_t localSec = days * 86400LL +
        static_cast<int64_t>(hour) * 3600LL +
        static_cast<int64_t>(minute) * 60LL +
        static_cast<int64_t>(second);
    int64_t utcSec = localSec - offsetSeconds;
    outUtcTicks100ns = utcSec * kTicksPerSecond + fracTicks;
    return true;
}

int64_t GetCurrentUtcTicks100ns() noexcept {
    FILETIME ft{};
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli{};
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    return static_cast<int64_t>(uli.QuadPart) - kWindowsToUnixEpochTicks;
}

struct NumericVersion {
    // Match .NET System.Version semantics: an omitted revision is -1 (< 0).
    int32_t parts[4] = { 0, 0, 0, -1 };
    int count = 0;
};

bool TryParseNumericVersion(const std::string& text, int minParts, int maxParts, NumericVersion& outVer) noexcept {
    outVer = NumericVersion{};
    if (text.empty() || text.size() > 64u) {
        return false;
    }
    int partIndex = 0;
    size_t pos = 0;
    while (pos <= text.size()) {
        if (partIndex >= 4) {
            return false;
        }
        size_t dot = text.find('.', pos);
        size_t end = (dot == std::string::npos) ? text.size() : dot;
        if (end <= pos) {
            return false;
        }
        uint64_t val = 0;
        for (size_t i = pos; i < end; ++i) {
            char c = text[i];
            if (c < '0' || c > '9') {
                return false;
            }
            val = val * 10u + static_cast<uint64_t>(static_cast<unsigned int>(c - '0'));
            if (val > static_cast<uint64_t>(std::numeric_limits<int32_t>::max())) {
                return false;
            }
        }
        outVer.parts[partIndex++] = static_cast<int32_t>(val);
        if (dot == std::string::npos) {
            break;
        }
        pos = dot + 1u;
    }
    if (partIndex < minParts || partIndex > maxParts) {
        return false;
    }
    outVer.count = partIndex;
    return true;
}

int CompareNumericVersions(const NumericVersion& a, const NumericVersion& b) noexcept {
    for (int i = 0; i < 4; ++i) {
        if (a.parts[i] < b.parts[i]) return -1;
        if (a.parts[i] > b.parts[i]) return 1;
    }
    return 0;
}

bool TryParseSchemaVersionValue(const JsonValue& val, int& outVersion) noexcept {
    if (val.type == JsonValue::Type::Int64) {
        if (val.intVal == 1 || val.intVal == 2) {
            outVersion = static_cast<int>(val.intVal);
            return true;
        }
        return false;
    }
    if (val.type == JsonValue::Type::String) {
        if (val.stringVal == "1") {
            outVersion = 1;
            return true;
        }
        if (val.stringVal == "2") {
            outVersion = 2;
            return true;
        }
    }
    return false;
}

bool IsValidReleaseNotesText(const std::string& utf8) {
    if (utf8.empty()) {
        return true;
    }
    std::wstring wide;
    if (!Utf8ToWide(utf8, wide)) {
        return false;
    }
    if (wide.size() > kMaxReleaseNotesUnits) {
        return false;
    }
    for (wchar_t ch : wide) {
        if (ch == L'\r' || ch == L'\n' || ch == L'\t') {
            continue;
        }
        if (ch < 0x20 || ch == 0x7F || (ch >= 0x80 && ch <= 0x9F)) {
            return false;
        }
    }
    return true;
}

// ============================================================================
// URL Validation, Whitelist & Manual Redirect Resolution
// ============================================================================

struct ParsedUrl {
    bool isHttps = false;
    std::wstring host;           // Hostname as passed to WinHttpConnect (brackets stripped for IPv6)
    std::wstring displayHost;    // Hostname for display/Origin (brackets preserved for IPv6)
    INTERNET_PORT port = 0;
    std::wstring path;           // Path component starting with '/'
    std::wstring pathAndQuery;   // Path + query for WinHttpOpenRequest
    std::wstring normalizedOrigin; // scheme://host[:port]
};

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
bool IsLoopbackHostW(const std::wstring& host) noexcept {
    return EqualsAsciiIgnoreCaseW(host, L"127.0.0.1") ||
           EqualsAsciiIgnoreCaseW(host, L"localhost") ||
           EqualsAsciiIgnoreCaseW(host, L"::1") ||
           EqualsAsciiIgnoreCaseW(host, L"[::1]");
}
#endif

bool HasUnsafeUrlPath(const std::wstring& path) {
    if (path.empty() || path[0] != L'/') {
        return true;
    }
    std::wstring decoded;
    decoded.reserve(path.size());
    for (size_t i = 0; i < path.size(); ++i) {
        wchar_t ch = path[i];
        if (ch <= 0x1F || ch == 0x7F || ch == L'\\' || ch == L'#') {
            return true;
        }
        if (ch == L'%') {
            if (i + 2u >= path.size()) {
                return true;
            }
            int hi = HexNibbleW(path[i + 1u]);
            int lo = HexNibbleW(path[i + 2u]);
            if (hi < 0 || lo < 0) {
                return true;
            }
            unsigned char byte = static_cast<unsigned char>((hi << 4) | lo);
            if (byte == 0x00u || byte == '/' || byte == '\\' || byte <= 0x1Fu || byte == 0x7Fu) {
                return true;
            }
            decoded.push_back(static_cast<wchar_t>(byte));
            i += 2u;
        } else {
            decoded.push_back(ch);
        }
    }

    size_t pos = 0;
    while (pos < decoded.size()) {
        size_t next = decoded.find(L'/', pos);
        size_t end = (next == std::wstring::npos) ? decoded.size() : next;
        std::wstring_view seg(decoded.data() + pos, end - pos);
        if (seg == L"." || seg == L"..") {
            return true;
        }
        if (next == std::wstring::npos) {
            break;
        }
        pos = next + 1u;
    }
    return false;
}

bool ValidateAndParseUrl(
    const std::wstring& rawUrl,
    bool isRedirect,
    bool disallowHttpDowngrade,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool allowHttpLoopback,
#endif
    ParsedUrl& outUrl) {
    outUrl = ParsedUrl{};
    if (rawUrl.empty() || rawUrl.size() > kMaxUrlChars) {
        return false;
    }
    for (wchar_t ch : rawUrl) {
        if (ch <= 0x20 || ch == 0x7F || ch == L'#') {
            return false;
        }
    }
    size_t schemeSep = rawUrl.find(L"://");
    if (schemeSep == std::wstring::npos) {
        return false;
    }
    size_t authStart = schemeSep + 3u;
    size_t authEnd = rawUrl.find_first_of(L"/?#", authStart);
    std::wstring_view authority(
        rawUrl.data() + authStart,
        (authEnd == std::wstring::npos) ? (rawUrl.size() - authStart) : (authEnd - authStart));
    if (authority.empty() || authority.find(L'@') != std::wstring_view::npos) {
        return false;
    }

    const size_t bufCap = rawUrl.size() + 2u;
    std::vector<wchar_t> schemeBuf(bufCap, L'\0');
    std::vector<wchar_t> hostBuf(bufCap, L'\0');
    std::vector<wchar_t> userBuf(bufCap, L'\0');
    std::vector<wchar_t> passBuf(bufCap, L'\0');
    std::vector<wchar_t> pathBuf(bufCap, L'\0');
    std::vector<wchar_t> extraBuf(bufCap, L'\0');

    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszScheme = schemeBuf.data();
    uc.dwSchemeLength = static_cast<DWORD>(schemeBuf.size());
    uc.lpszHostName = hostBuf.data();
    uc.dwHostNameLength = static_cast<DWORD>(hostBuf.size());
    uc.lpszUserName = userBuf.data();
    uc.dwUserNameLength = static_cast<DWORD>(userBuf.size());
    uc.lpszPassword = passBuf.data();
    uc.dwPasswordLength = static_cast<DWORD>(passBuf.size());
    uc.lpszUrlPath = pathBuf.data();
    uc.dwUrlPathLength = static_cast<DWORD>(pathBuf.size());
    uc.lpszExtraInfo = extraBuf.data();
    uc.dwExtraInfoLength = static_cast<DWORD>(extraBuf.size());

    if (!WinHttpCrackUrl(rawUrl.c_str(), static_cast<DWORD>(rawUrl.size()), 0, &uc)) {
        return false;
    }
    if (uc.dwUserNameLength != 0 || uc.dwPasswordLength != 0 || uc.dwHostNameLength == 0) {
        return false;
    }

    std::wstring rawHost(hostBuf.data(), uc.dwHostNameLength);
    std::wstring path(pathBuf.data(), uc.dwUrlPathLength);
    std::wstring extra(extraBuf.data(), uc.dwExtraInfoLength);
    if (path.empty()) {
        path = L"/";
    }
    if (HasUnsafeUrlPath(path)) {
        return false;
    }
    for (wchar_t ch : extra) {
        if (ch <= 0x1F || ch == 0x7F || ch == L'#') {
            return false;
        }
    }

    if (uc.nScheme == INTERNET_SCHEME_HTTPS) {
        if (uc.nPort != INTERNET_DEFAULT_HTTPS_PORT) {
            return false;
        }
        bool allowed = false;
        if (EqualsAsciiIgnoreCaseW(rawHost, L"sentinel.yoxu.me")) {
            allowed = path.rfind(L"/v1/updates/", 0) == 0;
        } else if (EqualsAsciiIgnoreCaseW(rawHost, L"github.com")) {
            allowed = path.rfind(L"/fenglinbei/SteamSentinel/releases/download/", 0) == 0;
        } else if (isRedirect &&
                   (EqualsAsciiIgnoreCaseW(rawHost, L"objects.githubusercontent.com") ||
                    EqualsAsciiIgnoreCaseW(rawHost, L"release-assets.githubusercontent.com"))) {
            allowed = (!path.empty() && path[0] == L'/');
        }
        if (!allowed) {
            return false;
        }

        outUrl.isHttps = true;
        outUrl.host = ToLowerAsciiStringW(rawHost);
        outUrl.displayHost = outUrl.host;
        outUrl.port = uc.nPort;
        outUrl.path = std::move(path);
        outUrl.pathAndQuery = outUrl.path + extra;
        outUrl.normalizedOrigin = L"https://" + outUrl.displayHost;
        return true;
    }

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (allowHttpLoopback && !disallowHttpDowngrade && uc.nScheme == INTERNET_SCHEME_HTTP) {
        if (uc.nPort == 0 || !IsLoopbackHostW(rawHost)) {
            return false;
        }
        std::wstring lowerHost = ToLowerAsciiStringW(rawHost);
        std::wstring connectHost = lowerHost;
        std::wstring originHost = lowerHost;
        if (connectHost.size() >= 2u && connectHost.front() == L'[' && connectHost.back() == L']') {
            connectHost = connectHost.substr(1u, connectHost.size() - 2u);
        } else if (connectHost.find(L':') != std::wstring::npos) {
            originHost = L"[" + connectHost + L"]";
        }
        outUrl.isHttps = false;
        outUrl.host = std::move(connectHost);
        outUrl.displayHost = std::move(originHost);
        outUrl.port = uc.nPort;
        outUrl.path = std::move(path);
        outUrl.pathAndQuery = outUrl.path + extra;
        outUrl.normalizedOrigin = L"http://" + outUrl.displayHost;
        if (uc.nPort != INTERNET_DEFAULT_HTTP_PORT) {
            outUrl.normalizedOrigin += L":" + std::to_wstring(uc.nPort);
        }
        return true;
    }
#else
    (void)disallowHttpDowngrade;
#endif

    return false;
}

bool ValidateRulePackageUrl(
    const std::wstring& rawUrl
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    , bool allowHttpLoopback
#endif
) {
    if (rawUrl.empty() || rawUrl.size() > kMaxUrlChars) {
        return false;
    }
    for (wchar_t ch : rawUrl) {
        if (ch <= 0x20 || ch == 0x7F || ch == L'#') {
            return false;
        }
    }
    size_t schemeSep = rawUrl.find(L"://");
    if (schemeSep == std::wstring::npos) {
        return false;
    }
    size_t authStart = schemeSep + 3u;
    size_t authEnd = rawUrl.find_first_of(L"/?#", authStart);
    std::wstring_view authority(
        rawUrl.data() + authStart,
        (authEnd == std::wstring::npos) ? (rawUrl.size() - authStart) : (authEnd - authStart));
    if (authority.empty() || authority.find(L'@') != std::wstring_view::npos) {
        return false;
    }

    const size_t bufCap = rawUrl.size() + 2u;
    std::vector<wchar_t> hostBuf(bufCap, L'\0');
    std::vector<wchar_t> userBuf(bufCap, L'\0');
    std::vector<wchar_t> passBuf(bufCap, L'\0');
    URL_COMPONENTSW uc{};
    uc.dwStructSize = sizeof(uc);
    uc.lpszHostName = hostBuf.data();
    uc.dwHostNameLength = static_cast<DWORD>(hostBuf.size());
    uc.lpszUserName = userBuf.data();
    uc.dwUserNameLength = static_cast<DWORD>(userBuf.size());
    uc.lpszPassword = passBuf.data();
    uc.dwPasswordLength = static_cast<DWORD>(passBuf.size());
    if (!WinHttpCrackUrl(rawUrl.c_str(), static_cast<DWORD>(rawUrl.size()), 0, &uc)) {
        return false;
    }
    if (uc.dwUserNameLength != 0 || uc.dwPasswordLength != 0 || uc.dwHostNameLength == 0) {
        return false;
    }
    if (uc.nScheme == INTERNET_SCHEME_HTTPS) {
        return true;
    }
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (allowHttpLoopback && uc.nScheme == INTERNET_SCHEME_HTTP) {
        std::wstring host(hostBuf.data(), uc.dwHostNameLength);
        return IsLoopbackHostW(host);
    }
#endif
    return false;
}

bool ResolveRedirectUrl(const ParsedUrl& current, const std::wstring& location, std::wstring& outResolved) {
    outResolved.clear();
    if (location.empty() || location.size() > kMaxUrlChars) {
        return false;
    }
    for (wchar_t ch : location) {
        if (ch <= 0x20 || ch == 0x7F || ch == L'#') {
            return false;
        }
    }
    if (StartsWithAsciiIgnoreCaseW(location, L"https://") ||
        StartsWithAsciiIgnoreCaseW(location, L"http://")) {
        outResolved = location;
        return true;
    }
    if (location.size() >= 2u && location[0] == L'/' && location[1] == L'/') {
        outResolved = (current.isHttps ? L"https:" : L"http:") + location;
        return true;
    }
    // Reject non-HTTP(S) schemes such as file:, javascript:, ftp:
    size_t colon = location.find(L':');
    size_t firstDelim = location.find_first_of(L"/?#");
    if (colon != std::wstring::npos && (firstDelim == std::wstring::npos || colon < firstDelim)) {
        return false;
    }
    if (location[0] == L'/') {
        outResolved = current.normalizedOrigin + location;
        return true;
    }
    if (location[0] == L'?') {
        outResolved = current.normalizedOrigin + current.path + location;
        return true;
    }
    size_t lastSlash = current.path.find_last_of(L'/');
    std::wstring baseDir = (lastSlash == std::wstring::npos) ? L"/" : current.path.substr(0, lastSlash + 1u);
    outResolved = current.normalizedOrigin + baseDir + location;
    return true;
}

// ============================================================================
// Signed Manifest Verification
// ============================================================================

const JsonValue* FindObjectMember(const std::map<std::string, JsonValue>& obj, const char* key) {
    auto it = obj.find(key);
    return (it == obj.end()) ? nullptr : &it->second;
}

bool IsAllowedManifestKey(const std::string& key) noexcept {
    static constexpr const char* kKeys[] = {
        "schemaVersion",
        "publishedAtUtc",
        "expiresAtUtc",
        "latestRuleVersion",
        "rulePackageUrl",
        "rulePackageSha256",
        "latestAppVersion",
        "minimumSupportedAppVersion",
        "appDownloadUrls",
        "appInstallerSha256",
        "releaseNotesZh",
        "releaseNotesEn"
    };
    for (const char* allowed : kKeys) {
        if (key == allowed) {
            return true;
        }
    }
    return false;
}

bool VerifySignedManifest(
    const std::vector<uint8_t>& envelopeBytes,
    const TrustedSigningKey& signingKey,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool allowHttpLoopback,
#endif
    VerifiedManifest& outManifest,
    std::array<uint8_t, 32>& outExpectedInstallerSha256,
    int64_t& outExpiresUtcTicks,
    SetupErrorCode& outError,
    std::wstring& outZh,
    std::wstring& outEn) {
    outManifest = VerifiedManifest{};
    outExpectedInstallerSha256.fill(0);
    outExpiresUtcTicks = 0;

    if (envelopeBytes.empty() || envelopeBytes.size() > kMaxManifestBytes) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单为空或体积超过 4 MiB 安全限制。";
        outEn = L"Update manifest is empty or exceeds the 4 MiB size limit.";
        return false;
    }

    JsonValue envelopeRoot;
    StrictJsonParser envelopeParser(
        envelopeBytes.data(),
        envelopeBytes.size(),
        JsonLimits{ 16u, 4u, 0u, 64u });
    if (!envelopeParser.Parse(envelopeRoot) || envelopeRoot.type != JsonValue::Type::Object) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单签名信封 JSON 格式无效或包含重复字段。";
        outEn = L"Update manifest envelope JSON is malformed or contains duplicate keys.";
        return false;
    }

    // Envelope must have exact 4 schema keys
    const auto& envObj = envelopeRoot.objectVal;
    if (envObj.size() != 4u) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单签名信封缺少必需字段或包含未授权字段。";
        outEn = L"Update manifest envelope is missing required fields or contains unexpected keys.";
        return false;
    }
    const JsonValue* envSchemaVal = FindObjectMember(envObj, "schemaVersion");
    const JsonValue* envKeyIdVal = FindObjectMember(envObj, "keyId");
    const JsonValue* envPayloadVal = FindObjectMember(envObj, "payloadBase64");
    const JsonValue* envSigVal = FindObjectMember(envObj, "signatureBase64");
    if (envSchemaVal == nullptr || envKeyIdVal == nullptr || envPayloadVal == nullptr || envSigVal == nullptr) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单签名信封缺少必需字段。";
        outEn = L"Update manifest envelope is missing required fields.";
        return false;
    }

    int envSchema = 0;
    if (!TryParseSchemaVersionValue(*envSchemaVal, envSchema)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单信封架构版本不受支持。";
        outEn = L"Unsupported update manifest envelope schemaVersion.";
        return false;
    }
    if (envKeyIdVal->type != JsonValue::Type::String || envKeyIdVal->stringVal != signingKey.expectedKeyId) {
        outError = SetupErrorCode::ManifestSignatureInvalid;
        outZh = L"更新清单签名密钥标识与内置发布者证书不匹配，已拒绝继续。";
        outEn = L"Update manifest signing keyId does not match the pinned publisher certificate.";
        return false;
    }
    if (envPayloadVal->type != JsonValue::Type::String || envSigVal->type != JsonValue::Type::String) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单载荷或签名字段类型无效。";
        outEn = L"Update manifest payloadBase64 or signatureBase64 has an invalid type.";
        return false;
    }

    std::vector<uint8_t> payloadBytes;
    if (!TryDecodeBase64Strict(envPayloadVal->stringVal, kMaxPayloadBytes, payloadBytes)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单 Base64 载荷格式无效或超过体积上限。";
        outEn = L"Update manifest Base64 payload is invalid or exceeds the maximum size.";
        return false;
    }

    std::vector<uint8_t> signatureBytes;
    const size_t expectedSigLen = static_cast<size_t>(signingKey.keyBits / 8u);
    if (!TryDecodeBase64Strict(envSigVal->stringVal, expectedSigLen, signatureBytes) ||
        signatureBytes.size() != expectedSigLen) {
        outError = SetupErrorCode::ManifestSignatureInvalid;
        outZh = L"更新清单签名编码格式或长度无效。";
        outEn = L"Update manifest signature encoding or length is invalid.";
        return false;
    }

    if (!VerifyRsaPssSha256(signingKey, payloadBytes, signatureBytes)) {
        outError = SetupErrorCode::ManifestSignatureInvalid;
        outZh = L"更新清单 RSA-PSS/SHA-256 数字签名校验失败，文件可能已被篡改。";
        outEn = L"Update manifest RSA-PSS/SHA-256 signature verification failed.";
        return false;
    }

    JsonValue payloadRoot;
    StrictJsonParser payloadParser(
        payloadBytes.data(),
        payloadBytes.size(),
        JsonLimits{ 64u, 16u, 16u, 64u });
    if (!payloadParser.Parse(payloadRoot) || payloadRoot.type != JsonValue::Type::Object) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单载荷 JSON 格式无效或包含重复字段。";
        outEn = L"Update manifest payload JSON is malformed or contains duplicate keys.";
        return false;
    }

    const auto& obj = payloadRoot.objectVal;
    for (const auto& kv : obj) {
        if (!IsAllowedManifestKey(kv.first)) {
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单包含未定义的扩展字段，已按安全策略拒绝。";
            outEn = L"Update manifest contains an unexpected field and was rejected.";
            return false;
        }
    }

    const JsonValue* schemaVal = FindObjectMember(obj, "schemaVersion");
    const JsonValue* pubVal = FindObjectMember(obj, "publishedAtUtc");
    const JsonValue* expVal = FindObjectMember(obj, "expiresAtUtc");
    const JsonValue* latestAppVal = FindObjectMember(obj, "latestAppVersion");
    const JsonValue* urlsVal = FindObjectMember(obj, "appDownloadUrls");
    const JsonValue* shaVal = FindObjectMember(obj, "appInstallerSha256");

    int manifestSchema = 0;
    if (schemaVal == nullptr || !TryParseSchemaVersionValue(*schemaVal, manifestSchema)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单架构版本无效或不受支持。";
        outEn = L"Update manifest schemaVersion is missing or unsupported.";
        return false;
    }

    int64_t publishedTicks = 0;
    int64_t expiresTicks = 0;
    if (pubVal == nullptr || pubVal->type != JsonValue::Type::String ||
        expVal == nullptr || expVal->type != JsonValue::Type::String ||
        !TryParseIso8601UtcTicks(pubVal->stringVal, publishedTicks) ||
        !TryParseIso8601UtcTicks(expVal->stringVal, expiresTicks)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单发布时间或过期时间格式无效。";
        outEn = L"Update manifest publishedAtUtc or expiresAtUtc timestamp is invalid.";
        return false;
    }

    const int64_t nowTicks = GetCurrentUtcTicks100ns();
    if (expiresTicks <= publishedTicks || (expiresTicks - publishedTicks) > (366LL * kTicksPerDay)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单有效期跨度不合法。";
        outEn = L"Update manifest validity window is invalid or exceeds 366 days.";
        return false;
    }
    if (expiresTicks <= nowTicks) {
        outError = SetupErrorCode::ManifestExpired;
        outZh = L"更新清单已过期，请检查系统时钟或稍后重试。";
        outEn = L"The signed update manifest has expired. Please check your system clock or try again later.";
        return false;
    }
    if (publishedTicks > nowTicks + 2LL * kTicksPerDay) {
        outError = SetupErrorCode::ManifestExpired;
        outZh = L"更新清单发布时间超前于本机时钟过多，请校准系统时间后重试。";
        outEn = L"The update manifest publication timestamp is too far in the future. Please check your system clock.";
        return false;
    }

    NumericVersion latestAppVer{};
    if (latestAppVal == nullptr || latestAppVal->type != JsonValue::Type::String ||
        !TryParseNumericVersion(latestAppVal->stringVal, 3, 4, latestAppVer)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单中的应用版本号格式无效。";
        outEn = L"Update manifest latestAppVersion is invalid.";
        return false;
    }

    const JsonValue* minAppVal = FindObjectMember(obj, "minimumSupportedAppVersion");
    NumericVersion minAppVer{};
    if (minAppVal == nullptr || minAppVal->type != JsonValue::Type::String ||
        !TryParseNumericVersion(minAppVal->stringVal, 3, 4, minAppVer) ||
        CompareNumericVersions(minAppVer, latestAppVer) > 0) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单中的最低支持版本号缺失、无效或高于最新版本。";
        outEn = L"Update manifest minimumSupportedAppVersion is missing, invalid, or greater than latestAppVersion.";
        return false;
    }
    std::string minAppVerText = minAppVal->stringVal;

    const JsonValue* ruleVerVal = FindObjectMember(obj, "latestRuleVersion");
    NumericVersion ruleVer{};
    if (ruleVerVal == nullptr || ruleVerVal->type != JsonValue::Type::String ||
        !TryParseNumericVersion(ruleVerVal->stringVal, 4, 4, ruleVer)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单中的规则库版本号缺失或格式无效。";
        outEn = L"Update manifest latestRuleVersion is missing or invalid.";
        return false;
    }
    std::string latestRuleVerText = ruleVerVal->stringVal;

    const JsonValue* ruleUrlVal = FindObjectMember(obj, "rulePackageUrl");
    if (ruleUrlVal == nullptr || ruleUrlVal->type != JsonValue::Type::String) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单中的规则包地址缺失或格式无效。";
        outEn = L"Update manifest rulePackageUrl is missing or invalid.";
        return false;
    }
    {
        std::wstring ruleUrlW;
        if (!Utf8ToWide(ruleUrlVal->stringVal, ruleUrlW) ||
            !ValidateRulePackageUrl(
                ruleUrlW
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
                , allowHttpLoopback
#endif
            )) {
            outError = SetupErrorCode::UnsafeUrlOrRedirect;
            outZh = L"更新清单中的规则包地址不符合安全策略。";
            outEn = L"Update manifest rulePackageUrl violates URL security rules.";
            return false;
        }
    }

    const JsonValue* ruleShaVal = FindObjectMember(obj, "rulePackageSha256");
    {
        std::array<uint8_t, 32> dummyRuleSha{};
        std::string dummyNorm;
        if (ruleShaVal == nullptr || ruleShaVal->type != JsonValue::Type::String ||
            !TryParseSha256Hex(ruleShaVal->stringVal, dummyRuleSha, dummyNorm)) {
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单中的规则包 SHA-256 摘要缺失或格式无效。";
            outEn = L"Update manifest rulePackageSha256 is missing or not a valid 64-char hex SHA-256.";
            return false;
        }
    }

    std::string normalizedInstallerSha;
    if (shaVal == nullptr || shaVal->type != JsonValue::Type::String ||
        !TryParseSha256Hex(shaVal->stringVal, outExpectedInstallerSha256, normalizedInstallerSha)) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单中的安装包 SHA-256 摘要格式无效。";
        outEn = L"Update manifest appInstallerSha256 is not a valid 64-char hex SHA-256.";
        return false;
    }

    if (urlsVal == nullptr || urlsVal->type != JsonValue::Type::Array ||
        urlsVal->arrayVal.empty() || urlsVal->arrayVal.size() > 8u) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单中的安装包镜像列表为空或超过 8 条上限。";
        outEn = L"Update manifest appDownloadUrls must contain 1 to 8 entries.";
        return false;
    }

    std::vector<std::wstring> validatedUrls;
    std::vector<std::wstring> seenLowerUrls;
    validatedUrls.reserve(urlsVal->arrayVal.size());
    seenLowerUrls.reserve(urlsVal->arrayVal.size());

    for (const JsonValue& urlEntry : urlsVal->arrayVal) {
        if (urlEntry.type != JsonValue::Type::String) {
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单中的下载地址条目不是有效字符串。";
            outEn = L"An entry in appDownloadUrls is not a string.";
            return false;
        }
        std::wstring urlW;
        if (!Utf8ToWide(urlEntry.stringVal, urlW)) {
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单中的下载地址包含无效 UTF-8 编码。";
            outEn = L"An entry in appDownloadUrls contains invalid UTF-8.";
            return false;
        }
        ParsedUrl parsed{};
        if (!ValidateAndParseUrl(
                urlW,
                /*isRedirect=*/false,
                /*disallowHttpDowngrade=*/false,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
                allowHttpLoopback,
#endif
                parsed)) {
            outError = SetupErrorCode::UnsafeUrlOrRedirect;
            outZh = L"更新清单包含非 HTTPS 或不在安全白名单内的下载地址，已拒绝下载。";
            outEn = L"Update manifest contains a non-HTTPS or non-whitelisted download URL.";
            return false;
        }
        std::wstring lowerUrl = ToLowerAsciiStringW(urlW);
        for (const std::wstring& prev : seenLowerUrls) {
            if (prev == lowerUrl) {
                outError = SetupErrorCode::ManifestInvalidOrTooLarge;
                outZh = L"更新清单包含重复的下载地址。";
                outEn = L"Update manifest contains duplicate download URLs.";
                return false;
            }
        }
        seenLowerUrls.push_back(std::move(lowerUrl));
        validatedUrls.push_back(std::move(urlW));
    }

    std::string notesZh;
    if (const JsonValue* notesZhVal = FindObjectMember(obj, "releaseNotesZh")) {
        if (notesZhVal->type == JsonValue::Type::String) {
            if (!IsValidReleaseNotesText(notesZhVal->stringVal)) {
                outError = SetupErrorCode::ManifestInvalidOrTooLarge;
                outZh = L"更新清单中的中文更新说明包含非法控制字符或超长。";
                outEn = L"Update manifest releaseNotesZh contains invalid control characters or is too long.";
                return false;
            }
            notesZh = notesZhVal->stringVal;
        } else if (notesZhVal->type != JsonValue::Type::Null) {
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单中的中文更新说明字段类型无效。";
            outEn = L"Update manifest releaseNotesZh has an invalid type.";
            return false;
        }
    }

    std::string notesEn;
    if (const JsonValue* notesEnVal = FindObjectMember(obj, "releaseNotesEn")) {
        if (notesEnVal->type == JsonValue::Type::String) {
            if (!IsValidReleaseNotesText(notesEnVal->stringVal)) {
                outError = SetupErrorCode::ManifestInvalidOrTooLarge;
                outZh = L"更新清单中的英文更新说明包含非法控制字符或超长。";
                outEn = L"Update manifest releaseNotesEn contains invalid control characters or is too long.";
                return false;
            }
            notesEn = notesEnVal->stringVal;
        } else if (notesEnVal->type != JsonValue::Type::Null) {
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单中的英文更新说明字段类型无效。";
            outEn = L"Update manifest releaseNotesEn has an invalid type.";
            return false;
        }
    }

    outManifest.schemaVersion = manifestSchema;
    outManifest.latestRuleVersion = std::move(latestRuleVerText);
    outManifest.latestAppVersion = latestAppVal->stringVal;
    outManifest.minimumSupportedAppVersion = std::move(minAppVerText);
    outManifest.appDownloadUrls = std::move(validatedUrls);
    outManifest.appInstallerSha256 = std::move(normalizedInstallerSha);
    outManifest.releaseNotesZh = std::move(notesZh);
    outManifest.releaseNotesEn = std::move(notesEn);
    outExpiresUtcTicks = expiresTicks;
    return true;
}

// ============================================================================
// WinHTTP Secure Client (No Cookies, TLS 1.2/1.3, Manual Whitelisted Redirects)
// ============================================================================

bool OpenWinHttpSession(
    HttpTimeoutProfile profile,
    const FastFallbackPolicy& fastFallback,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool bypassProxyForLoopback,
#endif
    WinHttpHandle& outSession) {
    outSession.Reset();
    std::wstring userAgent = std::wstring(L"SteamSentinel-OnlineSetup/") + kAppVersionText;
    DWORD accessType = WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY;
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (bypassProxyForLoopback) {
        accessType = WINHTTP_ACCESS_TYPE_NO_PROXY;
    }
#endif
    WinHttpHandle session(WinHttpOpen(
        userAgent.c_str(),
        accessType,
        WINHTTP_NO_PROXY_NAME,
        WINHTTP_NO_PROXY_BYPASS,
        WINHTTP_FLAG_ASYNC));
    if (!session.Valid() && accessType == WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY &&
        GetLastError() == ERROR_INVALID_PARAMETER) {
        session.Reset(WinHttpOpen(
            userAgent.c_str(),
            WINHTTP_ACCESS_TYPE_DEFAULT_PROXY,
            WINHTTP_NO_PROXY_NAME,
            WINHTTP_NO_PROXY_BYPASS,
            WINHTTP_FLAG_ASYNC));
    }
    if (!session.Valid()) {
        return false;
    }

    DWORD secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2 | WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_3;
    if (!WinHttpSetOption(session.value, WINHTTP_OPTION_SECURE_PROTOCOLS, &secureProtocols, sizeof(secureProtocols))) {
        secureProtocols = WINHTTP_FLAG_SECURE_PROTOCOL_TLS1_2;
        if (!WinHttpSetOption(session.value, WINHTTP_OPTION_SECURE_PROTOCOLS, &secureProtocols, sizeof(secureProtocols))) {
            return false;
        }
    }

    DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if (!WinHttpSetOption(session.value, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy))) {
        return false;
    }

    int resolveTimeout = kManifestTimeoutMs;
    int connectTimeout = kManifestTimeoutMs;
    int sendTimeout = kManifestTimeoutMs;
    int recvTimeout = kManifestTimeoutMs;
    if (profile == HttpTimeoutProfile::InstallerWithFallback) {
        resolveTimeout = std::max(1, fastFallback.connectTimeoutMs);
        connectTimeout = std::max(1, fastFallback.connectTimeoutMs);
        sendTimeout = std::max(1, fastFallback.connectTimeoutMs);
        recvTimeout = std::max(1, fastFallback.readTimeoutMs);
    } else if (profile == HttpTimeoutProfile::InstallerFinal) {
        resolveTimeout = kManifestTimeoutMs;
        connectTimeout = kInstallerConnectTimeoutMs;
        sendTimeout = kInstallerIoTimeoutMs;
        recvTimeout = kInstallerIoTimeoutMs;
    }
    if (!WinHttpSetTimeouts(session.value, resolveTimeout, connectTimeout, sendTimeout, recvTimeout)) {
        return false;
    }

    outSession = std::move(session);
    return true;
}

bool QueryHeaderStringW(HINTERNET hRequest, DWORD infoLevel, std::wstring& outValue, DWORD& outLastError) {
    outValue.clear();
    outLastError = ERROR_SUCCESS;
    DWORD bytesNeeded = 0;
    if (WinHttpQueryHeaders(hRequest, infoLevel, WINHTTP_HEADER_NAME_BY_INDEX, WINHTTP_NO_OUTPUT_BUFFER, &bytesNeeded, WINHTTP_NO_HEADER_INDEX)) {
        outLastError = ERROR_INVALID_DATA;
        return false;
    }
    DWORD err = GetLastError();
    if (err != ERROR_INSUFFICIENT_BUFFER || bytesNeeded < sizeof(wchar_t) || bytesNeeded > 16384u) {
        outLastError = err;
        return false;
    }
    std::vector<wchar_t> buf(bytesNeeded / sizeof(wchar_t) + 2u, L'\0');
    DWORD bufBytes = static_cast<DWORD>(buf.size() * sizeof(wchar_t));
    if (!WinHttpQueryHeaders(hRequest, infoLevel, WINHTTP_HEADER_NAME_BY_INDEX, buf.data(), &bufBytes, WINHTTP_NO_HEADER_INDEX)) {
        outLastError = GetLastError();
        return false;
    }
    outValue.assign(buf.data(), bufBytes / sizeof(wchar_t));
    while (!outValue.empty() && outValue.back() == L'\0') {
        outValue.pop_back();
    }
    return true;
}

enum class ContentLengthParseStatus {
    Absent,
    Valid,
    Invalid
};

ContentLengthParseStatus QueryContentLength64(HINTERNET hRequest, uint64_t& outLength) {
    outLength = 0;
    std::wstring headerText;
    DWORD lastErr = ERROR_SUCCESS;
    if (!QueryHeaderStringW(hRequest, WINHTTP_QUERY_CONTENT_LENGTH, headerText, lastErr)) {
        if (lastErr == ERROR_WINHTTP_HEADER_NOT_FOUND) {
            return ContentLengthParseStatus::Absent;
        }
        return ContentLengthParseStatus::Invalid;
    }

    size_t start = 0;
    while (start < headerText.size() && (headerText[start] == L' ' || headerText[start] == L'\t')) {
        ++start;
    }
    size_t end = headerText.size();
    while (end > start && (headerText[end - 1u] == L' ' || headerText[end - 1u] == L'\t')) {
        --end;
    }
    if (start >= end) {
        return ContentLengthParseStatus::Invalid;
    }

    uint64_t acc = 0;
    for (size_t i = start; i < end; ++i) {
        wchar_t ch = headerText[i];
        if (ch < L'0' || ch > L'9') {
            return ContentLengthParseStatus::Invalid;
        }
        uint64_t digit = static_cast<uint64_t>(ch - L'0');
        if (acc > (std::numeric_limits<uint64_t>::max() - digit) / 10ULL) {
            return ContentLengthParseStatus::Invalid;
        }
        acc = acc * 10ULL + digit;
    }
    outLength = acc;
    return ContentLengthParseStatus::Valid;
}

bool IsRedirectStatusCode(DWORD code) noexcept {
    return code == 301u || code == 302u || code == 303u || code == 307u || code == 308u;
}

struct AsyncRequestState {
    Handle opDoneEvent;
    Handle closingEvent;
    std::vector<uint8_t> readBuffer;
    std::atomic<bool> opSucceeded{ false };
    std::atomic<bool> opFailed{ false };
    std::atomic<DWORD> asyncError{ ERROR_SUCCESS };
    std::atomic<DWORD> bytesRead{ 0 };
    std::atomic<bool> handleClosed{ false };

    bool Initialize() noexcept {
        opDoneEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        closingEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        return opDoneEvent.Valid() && closingEvent.Valid();
    }

    void ResetOp() noexcept {
        opSucceeded.store(false, std::memory_order_relaxed);
        opFailed.store(false, std::memory_order_relaxed);
        asyncError.store(ERROR_SUCCESS, std::memory_order_relaxed);
        bytesRead.store(0u, std::memory_order_relaxed);
        if (opDoneEvent.Valid()) {
            ResetEvent(opDoneEvent.value);
        }
    }
};

void CALLBACK AsyncWinHttpStatusCallback(
    HINTERNET,
    DWORD_PTR dwContext,
    DWORD dwStatus,
    LPVOID lpvStatusInfo,
    DWORD dwStatusInfoLen) noexcept {
    if (dwContext == 0) {
        return;
    }
    auto* state = reinterpret_cast<AsyncRequestState*>(dwContext);
    switch (dwStatus) {
    case WINHTTP_CALLBACK_STATUS_SENDREQUEST_COMPLETE:
    case WINHTTP_CALLBACK_STATUS_HEADERS_AVAILABLE: {
        const HANDLE doneEv = state->opDoneEvent.value;
        state->opSucceeded.store(true, std::memory_order_release);
        if (doneEv != INVALID_HANDLE_VALUE && doneEv != nullptr) {
            SetEvent(doneEv);
        }
        break;
    }
    case WINHTTP_CALLBACK_STATUS_READ_COMPLETE: {
        const HANDLE doneEv = state->opDoneEvent.value;
        state->bytesRead.store(dwStatusInfoLen, std::memory_order_release);
        state->opSucceeded.store(true, std::memory_order_release);
        if (doneEv != INVALID_HANDLE_VALUE && doneEv != nullptr) {
            SetEvent(doneEv);
        }
        break;
    }
    case WINHTTP_CALLBACK_STATUS_REQUEST_ERROR: {
        DWORD err = ERROR_WINHTTP_OPERATION_CANCELLED;
        if (lpvStatusInfo != nullptr && dwStatusInfoLen >= sizeof(WINHTTP_ASYNC_RESULT)) {
            err = reinterpret_cast<const WINHTTP_ASYNC_RESULT*>(lpvStatusInfo)->dwError;
        }
        const HANDLE doneEv = state->opDoneEvent.value;
        state->asyncError.store(err, std::memory_order_release);
        state->opFailed.store(true, std::memory_order_release);
        if (doneEv != INVALID_HANDLE_VALUE && doneEv != nullptr) {
            SetEvent(doneEv);
        }
        break;
    }
    case WINHTTP_CALLBACK_STATUS_HANDLE_CLOSING: {
        // Capture closingEvent into a local variable BEFORE signaling handleClosed so that
        // once SetEvent runs, this callback never touches `state` again.
        const HANDLE closingEv = state->closingEvent.value;
        state->handleClosed.store(true, std::memory_order_release);
        if (closingEv != INVALID_HANDLE_VALUE && closingEv != nullptr) {
            SetEvent(closingEv);
        }
        break;
    }
    default:
        break;
    }
}

bool ApplyRemainingRequestTimeouts(
    HINTERNET hRequest,
    ULONGLONG deadlineTick,
    int maxConnectTimeoutMs = 0) noexcept {
    if (hRequest == nullptr) {
        return false;
    }
    const ULONGLONG now = GetTickCount64();
    if (now >= deadlineTick) {
        return false;
    }
    const ULONGLONG remMs = std::min<ULONGLONG>(
        deadlineTick - now,
        static_cast<ULONGLONG>(std::numeric_limits<int>::max()));
    const int ioMs = std::max(1, static_cast<int>(remMs));
    const int connectMs = (maxConnectTimeoutMs > 0) ? std::min(ioMs, maxConnectTimeoutMs) : ioMs;
    return WinHttpSetTimeouts(hRequest, connectMs, connectMs, ioMs, ioMs) != FALSE;
}

std::vector<std::wstring> OrderDownloadMirrorsPreferGitHub(
    const std::vector<std::wstring>& urls
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    , bool allowHttpLoopback
#endif
) {
    std::vector<std::wstring> preferred;
    std::vector<std::wstring> others;
    preferred.reserve(urls.size());
    others.reserve(urls.size());
    for (const std::wstring& url : urls) {
        ParsedUrl parsed{};
        if (ValidateAndParseUrl(
                url,
                /*isRedirect=*/false,
                /*disallowHttpDowngrade=*/false,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
                allowHttpLoopback,
#endif
                parsed) &&
            parsed.isHttps &&
            EqualsAsciiIgnoreCaseW(parsed.host, L"github.com")) {
            preferred.push_back(url);
        } else {
            others.push_back(url);
        }
    }
    preferred.insert(preferred.end(), others.begin(), others.end());
    return preferred;
}

// Single-owner async WinHTTP request wrapper. Only the worker thread calls API methods
// and CloseAndWait(); UI cancellation signals CancelToken's kernel event and never closes HINTERNET.
struct AsyncHttpRequest {
    // Member order ensures destructor calls CloseAndWait() before releasing state or connect.
    WinHttpHandle connect;
    std::unique_ptr<AsyncRequestState> state;
    HINTERNET request = nullptr;
    bool callbackBound = false;

    AsyncHttpRequest() = default;
    ~AsyncHttpRequest() {
        CloseAndWait();
    }

    AsyncHttpRequest(const AsyncHttpRequest&) = delete;
    AsyncHttpRequest& operator=(const AsyncHttpRequest&) = delete;

    AsyncHttpRequest(AsyncHttpRequest&& other) noexcept
        : connect(std::move(other.connect)),
          state(std::move(other.state)),
          request(other.request),
          callbackBound(other.callbackBound) {
        other.request = nullptr;
        other.callbackBound = false;
    }

    AsyncHttpRequest& operator=(AsyncHttpRequest&& other) noexcept {
        if (this != &other) {
            CloseAndWait();
            connect = std::move(other.connect);
            state = std::move(other.state);
            request = other.request;
            callbackBound = other.callbackBound;
            other.request = nullptr;
            other.callbackBound = false;
        }
        return *this;
    }

    bool Open(HINTERNET hSession, const ParsedUrl& parsed, DWORD& outErr, bool& outInternalErr) {
        outErr = ERROR_SUCCESS;
        outInternalErr = false;
        if (!CloseAndWait(&outErr)) {
            outInternalErr = true;
            return false;
        }

        WinHttpHandle conn(WinHttpConnect(hSession, parsed.host.c_str(), parsed.port, 0));
        if (!conn.Valid()) {
            outErr = GetLastError();
            return false;
        }

        DWORD reqFlags = parsed.isHttps ? WINHTTP_FLAG_SECURE : 0u;
        HINTERNET rawReq = WinHttpOpenRequest(
            conn.value,
            L"GET",
            parsed.pathAndQuery.c_str(),
            nullptr,
            WINHTTP_NO_REFERER,
            WINHTTP_DEFAULT_ACCEPT_TYPES,
            reqFlags);
        if (rawReq == nullptr) {
            outErr = GetLastError();
            return false;
        }

        auto reqState = std::make_unique<AsyncRequestState>();
        if (!reqState->Initialize()) {
            outErr = GetLastError();
            outInternalErr = true;
            if (!WinHttpCloseHandle(rawReq)) {
                (void)conn.Release();
            }
            return false;
        }

        DWORD_PTR ctxVal = reinterpret_cast<DWORD_PTR>(reqState.get());
        if (!WinHttpSetOption(rawReq, WINHTTP_OPTION_CONTEXT_VALUE, &ctxVal, sizeof(ctxVal))) {
            outErr = GetLastError();
            outInternalErr = true;
            if (!WinHttpCloseHandle(rawReq)) {
                (void)conn.Release();
            }
            return false;
        }

        const DWORD callbackMask =
            WINHTTP_CALLBACK_FLAG_SENDREQUEST_COMPLETE |
            WINHTTP_CALLBACK_FLAG_HEADERS_AVAILABLE |
            WINHTTP_CALLBACK_FLAG_READ_COMPLETE |
            WINHTTP_CALLBACK_FLAG_REQUEST_ERROR |
            WINHTTP_CALLBACK_FLAG_HANDLES;
        if (WinHttpSetStatusCallback(rawReq, &AsyncWinHttpStatusCallback, callbackMask, 0) ==
            WINHTTP_INVALID_STATUS_CALLBACK) {
            outErr = GetLastError();
            outInternalErr = true;
            if (!WinHttpCloseHandle(rawReq)) {
                (void)conn.Release();
            }
            return false;
        }

        connect = std::move(conn);
        state = std::move(reqState);
        request = rawReq;
        callbackBound = true;
        return true;
    }

    // Returns true only when closure and (if callbackBound) HANDLE_CLOSING are confirmed.
    // On close/wait failure, safely retains ownership of `state` (events + in-flight readBuffer)
    // and parent `connect` so late WinHTTP writes/callbacks cannot UAF, and returns false so
    // callers stop further work and report an internal fault.
    bool CloseAndWait(DWORD* outErr = nullptr) noexcept {
        if (outErr != nullptr) {
            *outErr = ERROR_SUCCESS;
        }
        if (request == nullptr) {
            if (!callbackBound) {
                state.reset();
                connect.Reset();
            }
            return true;
        }

        const BOOL closeOk = WinHttpCloseHandle(request);
        if (!closeOk) {
            const DWORD err = GetLastError();
            if (outErr != nullptr) {
                *outErr = err;
            }
            if (callbackBound && state) {
                // Unconditionally retain ownership on close failure when a callback is bound;
                // never skip based on handleClosed and never block on INFINITE wait here.
                (void)state.release();
                (void)connect.Release();
                request = nullptr;
                callbackBound = false;
                return false;
            }
            request = nullptr;
            callbackBound = false;
            state.reset();
            connect.Reset();
            return false;
        }

        if (callbackBound && state) {
            // Always wait on the manual-reset closingEvent before freeing `state` so the
            // callback can never be preempted between handleClosed=true and SetEvent(closingEv)
            // and later resume onto freed memory.
            if (!state->closingEvent.Valid()) {
                if (outErr != nullptr) {
                    *outErr = ERROR_INVALID_HANDLE;
                }
                (void)state.release();
                (void)connect.Release();
                request = nullptr;
                callbackBound = false;
                return false;
            }
            const DWORD ws = WaitForSingleObject(state->closingEvent.value, INFINITE);
            if (ws != WAIT_OBJECT_0 || !state->handleClosed.load(std::memory_order_acquire)) {
                const DWORD err = (ws == WAIT_FAILED) ? GetLastError() : ERROR_INVALID_STATE;
                if (outErr != nullptr) {
                    *outErr = err;
                }
                (void)state.release();
                (void)connect.Release();
                request = nullptr;
                callbackBound = false;
                return false;
            }
        }

        request = nullptr;
        callbackBound = false;
        state.reset();
        connect.Reset();
        return true;
    }

    void CloseOrMarkFatal(
        bool& outFatalCloseErr,
        DWORD& outErr,
        bool& outCancelled,
        bool& outTimedOut) noexcept {
        DWORD closeErr = ERROR_SUCCESS;
        if (!CloseAndWait(&closeErr)) {
            outFatalCloseErr = true;
            outCancelled = false;
            outTimedOut = false;
            outErr = (closeErr != ERROR_SUCCESS) ? closeErr : ERROR_INTERNAL_ERROR;
        }
    }

    bool WaitForAsyncOp(
        const CancelToken& cancel,
        ULONGLONG deadlineTick,
        DWORD& outWinHttpErr,
        bool& outCancelled,
        bool& outTimedOut,
        bool& outFatalCloseErr) {
        outWinHttpErr = ERROR_SUCCESS;
        outCancelled = false;
        outTimedOut = false;
        outFatalCloseErr = false;

        if (!state || !state->opDoneEvent.Valid()) {
            outWinHttpErr = ERROR_INVALID_HANDLE;
            CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
            return false;
        }

        HANDLE waitHandles[2] = { state->opDoneEvent.value, cancel.CancelEventHandle() };
        const DWORD handleCount = (waitHandles[1] != nullptr) ? 2u : 1u;

        for (;;) {
            DWORD waitMs = (handleCount == 2u) ? INFINITE : 50u;
            if (deadlineTick != 0) {
                const ULONGLONG now = GetTickCount64();
                if (now >= deadlineTick) {
                    outTimedOut = true;
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                const ULONGLONG rem = deadlineTick - now;
                DWORD cappedRem = (rem > static_cast<ULONGLONG>(0x7FFFFFFFu))
                    ? static_cast<DWORD>(0x7FFFFFFFu)
                    : static_cast<DWORD>(rem);
                waitMs = (handleCount == 2u) ? cappedRem : std::min<DWORD>(waitMs, cappedRem);
            }

            DWORD ws = WaitForMultipleObjects(handleCount, waitHandles, FALSE, waitMs);
            if (ws == WAIT_OBJECT_0) {
                if (state->opFailed.load(std::memory_order_acquire)) {
                    outWinHttpErr = state->asyncError.load(std::memory_order_acquire);
                    if (cancel.IsCancelled()) {
                        outCancelled = true;
                    }
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                if (cancel.IsCancelled()) {
                    outCancelled = true;
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                if (deadlineTick != 0 && GetTickCount64() >= deadlineTick) {
                    outTimedOut = true;
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                if (!state->opSucceeded.load(std::memory_order_acquire)) {
                    outWinHttpErr = ERROR_INVALID_STATE;
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                return true;
            }
            if (handleCount == 2u && ws == WAIT_OBJECT_0 + 1u) {
                outCancelled = true;
                CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                return false;
            }
            if (ws == WAIT_TIMEOUT) {
                if (cancel.IsCancelled()) {
                    outCancelled = true;
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                if (deadlineTick != 0 && GetTickCount64() >= deadlineTick) {
                    outTimedOut = true;
                    CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
                    return false;
                }
                continue;
            }
            outWinHttpErr = GetLastError();
            CloseOrMarkFatal(outFatalCloseErr, outWinHttpErr, outCancelled, outTimedOut);
            return false;
        }
    }

    bool SendRequest(
        const CancelToken& cancel,
        ULONGLONG deadlineTick,
        DWORD& outErr,
        bool& outCancelled,
        bool& outTimedOut,
        bool& outFatalCloseErr) {
        outErr = ERROR_SUCCESS;
        outCancelled = false;
        outTimedOut = false;
        outFatalCloseErr = false;
        if (cancel.IsCancelled()) {
            outCancelled = true;
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        if (request == nullptr || !state) {
            outErr = ERROR_INVALID_HANDLE;
            return false;
        }
        state->ResetOp();
        if (!WinHttpSendRequest(
                request,
                WINHTTP_NO_ADDITIONAL_HEADERS,
                0,
                WINHTTP_NO_REQUEST_DATA,
                0,
                0,
                reinterpret_cast<DWORD_PTR>(state.get()))) {
            outErr = GetLastError();
            if (cancel.IsCancelled()) {
                outCancelled = true;
            }
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        return WaitForAsyncOp(cancel, deadlineTick, outErr, outCancelled, outTimedOut, outFatalCloseErr);
    }

    bool ReceiveResponse(
        const CancelToken& cancel,
        ULONGLONG deadlineTick,
        DWORD& outErr,
        bool& outCancelled,
        bool& outTimedOut,
        bool& outFatalCloseErr) {
        outErr = ERROR_SUCCESS;
        outCancelled = false;
        outTimedOut = false;
        outFatalCloseErr = false;
        if (cancel.IsCancelled()) {
            outCancelled = true;
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        if (request == nullptr || !state) {
            outErr = ERROR_INVALID_HANDLE;
            return false;
        }
        state->ResetOp();
        if (!WinHttpReceiveResponse(request, nullptr)) {
            outErr = GetLastError();
            if (cancel.IsCancelled()) {
                outCancelled = true;
            }
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        return WaitForAsyncOp(cancel, deadlineTick, outErr, outCancelled, outTimedOut, outFatalCloseErr);
    }

    bool ReadData(
        DWORD maxBytes,
        const uint8_t*& outData,
        DWORD& outBytesRead,
        const CancelToken& cancel,
        ULONGLONG deadlineTick,
        DWORD& outErr,
        bool& outCancelled,
        bool& outTimedOut,
        bool& outFatalCloseErr) {
        outData = nullptr;
        outBytesRead = 0;
        outErr = ERROR_SUCCESS;
        outCancelled = false;
        outTimedOut = false;
        outFatalCloseErr = false;
        if (cancel.IsCancelled()) {
            outCancelled = true;
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        if (request == nullptr || !state || maxBytes == 0u) {
            outErr = ERROR_INVALID_PARAMETER;
            return false;
        }
        // Keep the in-flight read buffer heap-owned inside AsyncRequestState rather than on the
        // caller stack so even an abnormal CloseAndWait failure can never leave WinHTTP writing
        // into a destroyed stack frame.
        if (state->readBuffer.size() < static_cast<size_t>(maxBytes)) {
            state->readBuffer.resize(static_cast<size_t>(maxBytes));
        }
        state->ResetOp();
        // In WINHTTP_FLAG_ASYNC mode, lpdwNumberOfBytesRead MUST be nullptr; count arrives via READ_COMPLETE.
        if (!WinHttpReadData(request, state->readBuffer.data(), maxBytes, nullptr)) {
            outErr = GetLastError();
            if (cancel.IsCancelled()) {
                outCancelled = true;
            }
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        if (!WaitForAsyncOp(cancel, deadlineTick, outErr, outCancelled, outTimedOut, outFatalCloseErr)) {
            return false;
        }
        const DWORD readCount = state->bytesRead.load(std::memory_order_acquire);
        if (readCount > maxBytes) {
            outErr = ERROR_INVALID_DATA;
            CloseOrMarkFatal(outFatalCloseErr, outErr, outCancelled, outTimedOut);
            return false;
        }
        outData = state->readBuffer.data();
        outBytesRead = readCount;
        return true;
    }
};

struct OpenedHttpResponse {
    AsyncHttpRequest http;
    std::wstring finalUrl;
    ParsedUrl finalParsed;
    DWORD statusCode = 0;
    ContentLengthParseStatus contentLengthStatus = ContentLengthParseStatus::Absent;
    uint64_t contentLength = 0;
};

bool SendGetWithManualRedirects(
    HINTERNET hSession,
    const std::wstring& initialUrl,
    const CancelToken& cancel,
    ULONGLONG deadlineTick,
    bool isManifest,
    int maxConnectTimeoutMs,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool allowHttpLoopback,
#endif
    OpenedHttpResponse& outResp,
    bool& outFatalSessionLeak,
    SetupErrorCode& outError,
    std::wstring& outZh,
    std::wstring& outEn) {
    outResp = OpenedHttpResponse{};
    outFatalSessionLeak = false;

    auto setHeaderTimeoutError = [&]() {
        outError = SetupErrorCode::NetworkError;
        if (isManifest) {
            outZh = L"拉取更新清单超时（超过 15 秒总时限）。";
            outEn = L"Fetching update manifest exceeded the 15-second overall timeout.";
        } else {
            outZh = L"连接下载镜像超时，准备尝试备用镜像。";
            outEn = L"Timed out connecting to download mirror; trying backup mirror.";
        }
    };

    auto setFatalCloseError = [&](DWORD closeErr) {
        outFatalSessionLeak = true;
        outError = SetupErrorCode::InternalError;
        outZh = L"异步网络请求清理失败，已中止后续流程（WinHTTP=" + std::to_wstring(closeErr) + L"）。";
        outEn = L"Failed to safely close async WinHTTP request; aborting setup (WinHTTP=" + std::to_wstring(closeErr) + L").";
    };

    auto closeOrFail = [&](AsyncHttpRequest& req) -> bool {
        DWORD closeErr = ERROR_SUCCESS;
        if (!req.CloseAndWait(&closeErr)) {
            setFatalCloseError(closeErr);
            return false;
        }
        return true;
    };

    ParsedUrl currentParsed{};
    if (!ValidateAndParseUrl(
            initialUrl,
            /*isRedirect=*/false,
            /*disallowHttpDowngrade=*/false,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            allowHttpLoopback,
#endif
            currentParsed)) {
        outError = SetupErrorCode::UnsafeUrlOrRedirect;
        outZh = L"目标下载地址不符合 HTTPS 安全白名单要求。";
        outEn = L"The target URL violates the HTTPS host/path whitelist.";
        return false;
    }

    std::wstring currentUrl = initialUrl;
    bool everUsedHttps = currentParsed.isHttps;

    for (uint32_t hop = 0; hop <= kMaxRedirects; ++hop) {
        if (cancel.IsCancelled()) {
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        if (deadlineTick != 0 && GetTickCount64() >= deadlineTick) {
            setHeaderTimeoutError();
            return false;
        }

        AsyncHttpRequest http;
        DWORD openErr = ERROR_SUCCESS;
        bool openInternal = false;
        if (!http.Open(hSession, currentParsed, openErr, openInternal)) {
            if (openInternal) {
                outFatalSessionLeak = true;
                outError = SetupErrorCode::InternalError;
                outZh = L"无法初始化异步网络请求（" + currentParsed.displayHost + L"，WinHTTP=" + std::to_wstring(openErr) + L"）。";
                outEn = L"Failed to initialize async WinHTTP request (" + currentParsed.displayHost + L", WinHTTP=" + std::to_wstring(openErr) + L").";
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"无法连接到服务器（" + currentParsed.displayHost + L"，WinHTTP=" + std::to_wstring(openErr) + L"）。";
            outEn = L"Failed to connect to server (" + currentParsed.displayHost + L", WinHTTP=" + std::to_wstring(openErr) + L").";
            return false;
        }

        DWORD disableFeatures = WINHTTP_DISABLE_COOKIES | WINHTTP_DISABLE_REDIRECTS;
        if (!WinHttpSetOption(http.request, WINHTTP_OPTION_DISABLE_FEATURE, &disableFeatures, sizeof(disableFeatures))) {
            if (!closeOrFail(http)) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            outError = SetupErrorCode::InternalError;
            outZh = L"无法配置无 Cookie 与手动重定向策略。";
            outEn = L"Failed to configure no-cookie and manual-redirect WinHTTP options.";
            return false;
        }

        DWORD redirectPolicy = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
        if (!WinHttpSetOption(http.request, WINHTTP_OPTION_REDIRECT_POLICY, &redirectPolicy, sizeof(redirectPolicy))) {
            if (!closeOrFail(http)) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            outError = SetupErrorCode::InternalError;
            outZh = L"无法禁用自动重定向策略。";
            outEn = L"Failed to disable automatic HTTP redirection.";
            return false;
        }

        if (deadlineTick != 0 && !ApplyRemainingRequestTimeouts(http.request, deadlineTick, maxConnectTimeoutMs)) {
            if (!closeOrFail(http)) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            setHeaderTimeoutError();
            return false;
        }

        DWORD opErr = ERROR_SUCCESS;
        bool wasCancelled = false;
        bool wasTimedOut = false;
        bool fatalCloseErr = false;
        if (!http.SendRequest(cancel, deadlineTick, opErr, wasCancelled, wasTimedOut, fatalCloseErr)) {
            if (fatalCloseErr) {
                setFatalCloseError(opErr);
                return false;
            }
            if (!closeOrFail(http)) {
                return false;
            }
            if (wasCancelled || cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            if (wasTimedOut) {
                setHeaderTimeoutError();
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"发送网络请求失败（" + currentParsed.displayHost + L"，WinHTTP=" + std::to_wstring(opErr) + L"）。";
            outEn = L"Failed to send HTTP request (" + currentParsed.displayHost + L", WinHTTP=" + std::to_wstring(opErr) + L").";
            return false;
        }

        if (deadlineTick != 0 && !ApplyRemainingRequestTimeouts(http.request, deadlineTick, maxConnectTimeoutMs)) {
            if (!closeOrFail(http)) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            setHeaderTimeoutError();
            return false;
        }

        if (!http.ReceiveResponse(cancel, deadlineTick, opErr, wasCancelled, wasTimedOut, fatalCloseErr)) {
            if (fatalCloseErr) {
                setFatalCloseError(opErr);
                return false;
            }
            if (!closeOrFail(http)) {
                return false;
            }
            if (wasCancelled || cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            if (wasTimedOut) {
                setHeaderTimeoutError();
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"接收服务器响应失败（" + currentParsed.displayHost + L"，WinHTTP=" + std::to_wstring(opErr) + L"）。";
            outEn = L"Failed to receive HTTP response (" + currentParsed.displayHost + L", WinHTTP=" + std::to_wstring(opErr) + L").";
            return false;
        }

        DWORD statusCode = 0;
        DWORD statusSize = sizeof(statusCode);
        if (!WinHttpQueryHeaders(
                http.request,
                WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                WINHTTP_HEADER_NAME_BY_INDEX,
                &statusCode,
                &statusSize,
                WINHTTP_NO_HEADER_INDEX)) {
            DWORD err = GetLastError();
            if (!closeOrFail(http)) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"无法读取 HTTP 状态码（WinHTTP=" + std::to_wstring(err) + L"）。";
            outEn = L"Failed to read HTTP status code (WinHTTP=" + std::to_wstring(err) + L").";
            return false;
        }

        if (IsRedirectStatusCode(statusCode)) {
            if (hop >= kMaxRedirects) {
                if (!closeOrFail(http)) {
                    return false;
                }
                if (cancel.IsCancelled()) {
                    outError = SetupErrorCode::Cancelled;
                    outZh = L"操作已由用户取消。";
                    outEn = L"The setup operation was cancelled by the user.";
                    return false;
                }
                outError = SetupErrorCode::UnsafeUrlOrRedirect;
                outZh = L"服务器重定向次数超过安全上限（最多 5 次）。";
                outEn = L"HTTP redirect limit exceeded (maximum 5 hops).";
                return false;
            }
            std::wstring location;
            DWORD locErr = ERROR_SUCCESS;
            const bool locOk = QueryHeaderStringW(http.request, WINHTTP_QUERY_LOCATION, location, locErr);
            if (!closeOrFail(http)) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            if (!locOk || location.empty()) {
                outError = SetupErrorCode::UnsafeUrlOrRedirect;
                outZh = L"服务器返回重定向但缺少有效的 Location 地址。";
                outEn = L"HTTP redirect response is missing a valid Location header.";
                return false;
            }
            std::wstring resolvedUrl;
            if (!ResolveRedirectUrl(currentParsed, location, resolvedUrl)) {
                outError = SetupErrorCode::UnsafeUrlOrRedirect;
                outZh = L"重定向目标地址格式无效或不安全，已拒绝跟随。";
                outEn = L"HTTP redirect target URL is malformed or unsafe and was blocked.";
                return false;
            }
            ParsedUrl nextParsed{};
            if (!ValidateAndParseUrl(
                    resolvedUrl,
                    /*isRedirect=*/true,
                    /*disallowHttpDowngrade=*/everUsedHttps,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
                    allowHttpLoopback,
#endif
                    nextParsed)) {
                outError = SetupErrorCode::UnsafeUrlOrRedirect;
                outZh = L"服务器尝试重定向至不在安全白名单内的域名或非 HTTPS 地址，已拒绝跟随。";
                outEn = L"Blocked HTTP redirect to a non-whitelisted host or insecure scheme.";
                return false;
            }
            currentUrl = std::move(resolvedUrl);
            currentParsed = std::move(nextParsed);
            everUsedHttps = everUsedHttps || currentParsed.isHttps;
            continue;
        }

        uint64_t contentLen = 0;
        ContentLengthParseStatus lenStatus = QueryContentLength64(http.request, contentLen);
        if (cancel.IsCancelled()) {
            if (!closeOrFail(http)) {
                return false;
            }
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }

        outResp.http = std::move(http);
        outResp.finalUrl = std::move(currentUrl);
        outResp.finalParsed = std::move(currentParsed);
        outResp.statusCode = statusCode;
        outResp.contentLengthStatus = lenStatus;
        outResp.contentLength = contentLen;
        return true;
    }

    outError = SetupErrorCode::UnsafeUrlOrRedirect;
    outZh = L"服务器重定向次数超过安全上限。";
    outEn = L"HTTP redirect limit exceeded.";
    return false;
}

bool FetchManifestBytes(
    const std::wstring& manifestUrl,
    const CancelToken& cancel,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool allowHttpLoopback,
#endif
    std::vector<uint8_t>& outBytes,
    SetupErrorCode& outError,
    std::wstring& outZh,
    std::wstring& outEn) {
    outBytes.clear();

    const ULONGLONG deadlineTick = GetTickCount64() + kManifestOverallTimeoutMs;

    WinHttpHandle session;
    FastFallbackPolicy unusedPolicy{};
    if (!OpenWinHttpSession(
            HttpTimeoutProfile::Manifest,
            unusedPolicy,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            allowHttpLoopback,
#endif
            session)) {
        outError = SetupErrorCode::NetworkError;
        outZh = L"无法初始化 WinHTTP 网络会话。";
        outEn = L"Failed to initialize WinHTTP session.";
        return false;
    }

    OpenedHttpResponse resp;
    bool fatalSessionLeak = false;
    if (!SendGetWithManualRedirects(
            session.value,
            manifestUrl,
            cancel,
            deadlineTick,
            /*isManifest=*/true,
            /*maxConnectTimeoutMs=*/0,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            allowHttpLoopback,
#endif
            resp,
            fatalSessionLeak,
            outError,
            outZh,
            outEn)) {
        if (fatalSessionLeak) {
            (void)session.Release();
        }
        return false;
    }

    auto setFatalCloseError = [&](DWORD closeErr) {
        (void)session.Release();
        outError = SetupErrorCode::InternalError;
        outZh = L"异步网络请求清理失败，已中止后续流程（WinHTTP=" + std::to_wstring(closeErr) + L"）。";
        outEn = L"Failed to safely close async WinHTTP request; aborting setup (WinHTTP=" + std::to_wstring(closeErr) + L").";
    };

    auto closeRespOrFail = [&]() -> bool {
        DWORD closeErr = ERROR_SUCCESS;
        if (!resp.http.CloseAndWait(&closeErr)) {
            setFatalCloseError(closeErr);
            return false;
        }
        return true;
    };

    if (cancel.IsCancelled()) {
        if (!closeRespOrFail()) {
            return false;
        }
        outError = SetupErrorCode::Cancelled;
        outZh = L"操作已由用户取消。";
        outEn = L"The setup operation was cancelled by the user.";
        return false;
    }

    if (resp.statusCode != 200u) {
        if (!closeRespOrFail()) {
            return false;
        }
        outError = SetupErrorCode::HttpError;
        outZh = L"拉取更新清单失败，服务器返回 HTTP " + std::to_wstring(resp.statusCode) + L"。";
        outEn = L"Failed to fetch update manifest (HTTP " + std::to_wstring(resp.statusCode) + L").";
        return false;
    }

    if (resp.contentLengthStatus == ContentLengthParseStatus::Invalid ||
        (resp.contentLengthStatus == ContentLengthParseStatus::Valid &&
         (resp.contentLength == 0 || resp.contentLength > kMaxManifestBytes))) {
        if (!closeRespOrFail()) {
            return false;
        }
        if (cancel.IsCancelled()) {
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"更新清单响应大小无效或超过 4 MiB 安全限制。";
        outEn = L"Update manifest Content-Length is invalid or exceeds 4 MiB.";
        return false;
    }

    if (resp.contentLengthStatus == ContentLengthParseStatus::Valid) {
        outBytes.reserve(static_cast<size_t>(resp.contentLength));
    }

    constexpr DWORD kManifestReadChunkBytes = 16384u;
    for (;;) {
        if (cancel.IsCancelled()) {
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        if (!ApplyRemainingRequestTimeouts(resp.http.request, deadlineTick)) {
            if (!closeRespOrFail()) {
                return false;
            }
            if (cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"读取更新清单超时（超过 15 秒总时限）。";
            outEn = L"Reading update manifest exceeded the 15-second overall timeout.";
            return false;
        }
        const uint8_t* chunkData = nullptr;
        DWORD bytesRead = 0;
        DWORD opErr = ERROR_SUCCESS;
        bool wasCancelled = false;
        bool wasTimedOut = false;
        bool fatalCloseErr = false;
        if (!resp.http.ReadData(
                kManifestReadChunkBytes,
                chunkData,
                bytesRead,
                cancel,
                deadlineTick,
                opErr,
                wasCancelled,
                wasTimedOut,
                fatalCloseErr)) {
            if (fatalCloseErr) {
                setFatalCloseError(opErr);
                return false;
            }
            if (!closeRespOrFail()) {
                return false;
            }
            if (wasCancelled || cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            if (wasTimedOut) {
                outError = SetupErrorCode::NetworkError;
                outZh = L"读取更新清单超时（超过 15 秒总时限）。";
                outEn = L"Reading update manifest exceeded the 15-second overall timeout.";
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"读取更新清单数据中断（WinHTTP=" + std::to_wstring(opErr) + L"）。";
            outEn = L"Interrupted while reading update manifest (WinHTTP=" + std::to_wstring(opErr) + L").";
            return false;
        }
        // Re-check overall deadline right after async read completes, including on EOF (bytesRead == 0).
        if (GetTickCount64() >= deadlineTick) {
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"读取更新清单超时（超过 15 秒总时限）。";
            outEn = L"Reading update manifest exceeded the 15-second overall timeout.";
            return false;
        }
        if (bytesRead == 0) {
            break;
        }
        if (outBytes.size() + static_cast<size_t>(bytesRead) > kMaxManifestBytes) {
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单体积超过 4 MiB 安全限制。";
            outEn = L"Update manifest exceeds the 4 MiB size limit.";
            return false;
        }
        if (resp.contentLengthStatus == ContentLengthParseStatus::Valid &&
            outBytes.size() + static_cast<size_t>(bytesRead) > resp.contentLength) {
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::ManifestInvalidOrTooLarge;
            outZh = L"更新清单响应体超出声明长度。";
            outEn = L"Update manifest response body exceeded declared Content-Length.";
            return false;
        }
        outBytes.insert(outBytes.end(), chunkData, chunkData + bytesRead);
    }

    if (!closeRespOrFail()) {
        return false;
    }

    if (outBytes.empty()) {
        outError = SetupErrorCode::ManifestInvalidOrTooLarge;
        outZh = L"服务器返回了空的更新清单。";
        outEn = L"Server returned an empty update manifest.";
        return false;
    }
    if (resp.contentLengthStatus == ContentLengthParseStatus::Valid &&
        outBytes.size() != resp.contentLength) {
        outError = SetupErrorCode::NetworkError;
        outZh = L"更新清单传输不完整，已中止解析。";
        outEn = L"Update manifest download was truncated before reaching Content-Length.";
        return false;
    }

    return true;
}

// ============================================================================
// Secure Local Directory, Anti-Reparse-Point & Cleanup
// ============================================================================

std::wstring JoinPath(const std::wstring& root, const std::wstring& child) {
    if (root.empty()) return child;
    if (root.back() == L'\\' || root.back() == L'/') return root + child;
    return root + L"\\" + child;
}

std::wstring FileSystemPath(const std::wstring& path) {
    if (path.rfind(L"\\\\?\\", 0) == 0) {
        return path;
    }
    if (path.size() >= 3u &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' &&
        path[2] == L'\\') {
        return L"\\\\?\\" + path;
    }
    return path;
}

bool IsLocalDrivePath(const std::wstring& path) noexcept {
    if (path.size() < 3u) return false;
    bool isDrive = (path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z');
    return isDrive && path[1] == L':' && path[2] == L'\\';
}

bool IsFixedLocalDriveRoot(const std::wstring& path) noexcept {
    if (!IsLocalDrivePath(path)) return false;
    wchar_t root[4] = { path[0], L':', L'\\', L'\0' };
    return GetDriveTypeW(root) == DRIVE_FIXED;
}

bool IsRedirectingReparseTag(DWORD tag) noexcept {
    // Surrogate bit (symlinks, mount points / junctions) + AppExecLink; allows WOF/CompactOS
    return (tag & 0x20000000u) != 0u || tag == 0x8000001Bu;
}

bool VerifyOpenHandleNotRedirected(HANDLE h, bool expectDirectory) noexcept {
    FILE_ATTRIBUTE_TAG_INFO tagInfo{};
    if (!GetFileInformationByHandleEx(h, FileAttributeTagInfo, &tagInfo, sizeof(tagInfo))) {
        return false;
    }
    const bool isDir = (tagInfo.FileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0u;
    if (isDir != expectDirectory) {
        return false;
    }
    if ((tagInfo.FileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0u &&
        IsRedirectingReparseTag(tagInfo.ReparseTag)) {
        return false;
    }
    return true;
}

struct FileIdentity {
    ULONGLONG volumeSerial = 0;
    std::array<uint8_t, 16> fileId{};
    bool valid = false;

    bool Matches(const FileIdentity& other) const noexcept {
        return valid && other.valid &&
               volumeSerial == other.volumeSerial &&
               fileId == other.fileId;
    }
};

bool QueryFileIdentity(HANDLE h, FileIdentity& outId) noexcept {
    outId = FileIdentity{};
    FILE_ID_INFO info{};
    if (!GetFileInformationByHandleEx(h, FileIdInfo, &info, sizeof(info))) {
        return false;
    }
    if (info.VolumeSerialNumber == 0) {
        return false;
    }
    bool allZero = true;
    for (uint8_t b : info.FileId.Identifier) {
        if (b != 0u) {
            allZero = false;
            break;
        }
    }
    if (allZero) {
        return false;
    }
    outId.volumeSerial = info.VolumeSerialNumber;
    std::memcpy(outId.fileId.data(), info.FileId.Identifier, outId.fileId.size());
    outId.valid = true;
    return true;
}

bool QueryFinalDosPaths(HANDLE h, std::wstring& outExtendedPath, std::wstring& outNormalPath) {
    outExtendedPath.clear();
    outNormalPath.clear();
    DWORD needed = GetFinalPathNameByHandleW(h, nullptr, 0, FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (needed == 0 || needed > 32767u) {
        return false;
    }
    std::wstring buf(static_cast<size_t>(needed) + 2u, L'\0');
    DWORD written = GetFinalPathNameByHandleW(
        h, buf.data(), static_cast<DWORD>(buf.size()), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
    if (written == 0 || written >= buf.size()) {
        return false;
    }
    buf.resize(written);
    if (buf.rfind(L"\\\\?\\", 0) != 0 || buf.size() < 7u) {
        return false;
    }
    if (StartsWithAsciiIgnoreCaseW(buf, L"\\\\?\\UNC\\")) {
        return false;
    }
    std::wstring normal = buf.substr(4);
    if (!IsFixedLocalDriveRoot(normal)) {
        return false;
    }
    outExtendedPath = std::move(buf);
    outNormalPath = std::move(normal);
    return true;
}

// Minimal NT definitions for handle-relative creation/opening via ntdll!NtCreateFile.
using NtStatusT = LONG;
struct NtUnicodeString {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
};
struct NtObjectAttributes {
    ULONG Length;
    HANDLE RootDirectory;
    NtUnicodeString* ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
};
struct NtIoStatusBlock {
    union {
        NtStatusT Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
};
using FnNtCreateFile = NtStatusT (NTAPI*)(
    PHANDLE FileHandle,
    ACCESS_MASK DesiredAccess,
    NtObjectAttributes* ObjectAttributes,
    NtIoStatusBlock* IoStatusBlock,
    PLARGE_INTEGER AllocationSize,
    ULONG FileAttributes,
    ULONG ShareAccess,
    ULONG CreateDisposition,
    ULONG CreateOptions,
    PVOID EaBuffer,
    ULONG EaLength);

constexpr ULONG kNtObjCaseInsensitive = 0x00000040UL;
constexpr ULONG kNtFileDirectoryFile = 0x00000001UL;
constexpr ULONG kNtFileSequentialOnly = 0x00000004UL;
constexpr ULONG kNtFileSynchronousIoNonAlert = 0x00000020UL;
constexpr ULONG kNtFileNonDirectoryFile = 0x00000040UL;
constexpr ULONG kNtFileOpenReparsePoint = 0x00200000UL;
constexpr ULONG kNtFileOpen = 1UL;
constexpr ULONG kNtFileCreate = 2UL;
constexpr NtStatusT kNtStatusObjectNameCollision = static_cast<NtStatusT>(0xC0000035L);
constexpr NtStatusT kNtStatusObjectNameNotFound = static_cast<NtStatusT>(0xC0000034L);

bool IsSafeSingleSegmentName(const std::wstring& name) noexcept {
    if (name.empty() || name.size() > 255u) {
        return false;
    }
    if (name == L"." || name == L"..") {
        return false;
    }
    for (wchar_t ch : name) {
        if (ch == L'\\' || ch == L'/' || ch == L':' || ch < 0x20) {
            return false;
        }
    }
    return true;
}

NtStatusT OpenOrCreateRelative(
    HANDLE parentDir,
    const std::wstring& childName,
    ACCESS_MASK desiredAccess,
    ULONG fileAttributes,
    ULONG shareAccess,
    ULONG createDisposition,
    ULONG createOptions,
    Handle& outHandle) {
    outHandle.Reset();
    if (parentDir == nullptr || parentDir == INVALID_HANDLE_VALUE || !IsSafeSingleSegmentName(childName)) {
        return static_cast<NtStatusT>(0xC000000DL); // STATUS_INVALID_PARAMETER
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return static_cast<NtStatusT>(0xC0000001L);
    }
    FARPROC proc = GetProcAddress(ntdll, "NtCreateFile");
    if (proc == nullptr) {
        return static_cast<NtStatusT>(0xC0000001L);
    }
    FnNtCreateFile fnNtCreateFile = nullptr;
    static_assert(sizeof(fnNtCreateFile) == sizeof(proc), "Function pointer size mismatch");
    std::memcpy(&fnNtCreateFile, &proc, sizeof(fnNtCreateFile));

    const size_t byteLen = childName.size() * sizeof(wchar_t);
    if (byteLen > 0xFFFCu) {
        return static_cast<NtStatusT>(0xC000000DL);
    }
    std::wstring mutableName = childName;
    NtUnicodeString uni{};
    uni.Length = static_cast<USHORT>(byteLen);
    uni.MaximumLength = static_cast<USHORT>(byteLen + sizeof(wchar_t));
    uni.Buffer = mutableName.data();

    NtObjectAttributes oa{};
    oa.Length = sizeof(oa);
    oa.RootDirectory = parentDir;
    oa.ObjectName = &uni;
    oa.Attributes = kNtObjCaseInsensitive;

    NtIoStatusBlock iosb{};
    HANDLE raw = INVALID_HANDLE_VALUE;
    NtStatusT status = fnNtCreateFile(
        &raw,
        desiredAccess,
        &oa,
        &iosb,
        nullptr,
        fileAttributes,
        shareAccess,
        createDisposition,
        createOptions,
        nullptr,
        0);
    if (status >= 0 && raw != INVALID_HANDLE_VALUE && raw != nullptr) {
        outHandle.Reset(raw);
    }
    return status;
}

bool OpenOrCreateDirectoryRelative(
    HANDLE parentDir,
    const std::wstring& childName,
    bool mustCreateNew,
    ACCESS_MASK desiredAccess,
    Handle& outHandle) {
    outHandle.Reset();
    const ULONG shareFlags = FILE_SHARE_READ | FILE_SHARE_WRITE; // Block rename/delete of staging chain
    const ULONG createOpts = kNtFileDirectoryFile | kNtFileOpenReparsePoint | kNtFileSynchronousIoNonAlert;

    NtStatusT status = OpenOrCreateRelative(
        parentDir,
        childName,
        desiredAccess,
        FILE_ATTRIBUTE_NORMAL,
        shareFlags,
        kNtFileCreate,
        createOpts,
        outHandle);
    if (status < 0 && !mustCreateNew && status == kNtStatusObjectNameCollision) {
        status = OpenOrCreateRelative(
            parentDir,
            childName,
            desiredAccess,
            FILE_ATTRIBUTE_NORMAL,
            shareFlags,
            kNtFileOpen,
            createOpts,
            outHandle);
    }
    if (status < 0 || !outHandle.Valid()) {
        return false;
    }
    if (!VerifyOpenHandleNotRedirected(outHandle.value, /*expectDirectory=*/true)) {
        outHandle.Reset();
        return false;
    }
    return true;
}

bool ClearReadOnlyOnHandle(HANDLE h) noexcept {
    FILE_BASIC_INFO basic{};
    if (!GetFileInformationByHandleEx(h, FileBasicInfo, &basic, sizeof(basic))) {
        return false;
    }
    if ((basic.FileAttributes & FILE_ATTRIBUTE_READONLY) == 0u) {
        return true;
    }
    FILE_BASIC_INFO updated{};
    updated.FileAttributes = basic.FileAttributes & ~FILE_ATTRIBUTE_READONLY;
    if (updated.FileAttributes == 0u) {
        updated.FileAttributes = FILE_ATTRIBUTE_NORMAL;
    }
    return SetFileInformationByHandle(h, FileBasicInfo, &updated, sizeof(updated)) != FALSE;
}

bool MarkHandleForDelete(HANDLE h) noexcept {
    FILE_DISPOSITION_INFO disp{};
    disp.DeleteFile = TRUE;
    return SetFileInformationByHandle(h, FileDispositionInfo, &disp, sizeof(disp)) != FALSE;
}

bool DeleteKnownFileByIdentity(HANDLE runDirHandle, const std::wstring& fileName, const FileIdentity& expectedId) {
    Handle fh;
    NtStatusT status = OpenOrCreateRelative(
        runDirHandle,
        fileName,
        FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | DELETE | SYNCHRONIZE,
        0,
        FILE_SHARE_READ,
        kNtFileOpen,
        kNtFileNonDirectoryFile | kNtFileOpenReparsePoint | kNtFileSynchronousIoNonAlert,
        fh);
    if (status == kNtStatusObjectNameNotFound) {
        return true;
    }
    if (status < 0 || !fh.Valid()) {
        return false;
    }
    if (!VerifyOpenHandleNotRedirected(fh.value, /*expectDirectory=*/false)) {
        return false;
    }
    FileIdentity actualId{};
    if (!QueryFileIdentity(fh.value, actualId) || !actualId.Matches(expectedId)) {
        return false;
    }
    if (!ClearReadOnlyOnHandle(fh.value)) {
        return false;
    }
    return MarkHandleForDelete(fh.value);
}

bool GenerateRandomHex128W(std::wstring& outHex) {
    std::array<uint8_t, 16> bytes{};
    if (!BCRYPT_SUCCESS(BCryptGenRandom(
            nullptr,
            bytes.data(),
            static_cast<ULONG>(bytes.size()),
            BCRYPT_USE_SYSTEM_PREFERRED_RNG))) {
        return false;
    }
    outHex = ToLowerHexW(bytes.data(), bytes.size());
    return true;
}

std::wstring NormalizeBaseDir(std::wstring dir) {
    std::replace(dir.begin(), dir.end(), L'/', L'\\');
    while (dir.size() > 3u && dir.back() == L'\\') {
        dir.pop_back();
    }
    return dir;
}

struct KnownStagingFile {
    std::wstring name;
    FileIdentity identity;
};

struct TempDirGuard {
    std::vector<Handle> heldAncestors;
    Handle baseDir;
    Handle steamSentinelDir;
    Handle onlineSetupDir;
    Handle dirHandle;
    FileIdentity dirIdentity;
    std::wstring runDirName;
    std::wstring path;              // Normal DOS path (without \\?\) for ShellExecuteExW
    std::wstring finalExtendedPath; // Normalized \\?\X:\...\Run-<rand>
    std::vector<KnownStagingFile> knownFiles;
    bool* cleanedUpFlag = nullptr;

    ~TempDirGuard() {
        CleanupNow();
    }

    bool VerifyRunDirIntact() const noexcept {
        if (!dirHandle.Valid() || !dirIdentity.valid) {
            return false;
        }
        if (!VerifyOpenHandleNotRedirected(dirHandle.value, /*expectDirectory=*/true)) {
            return false;
        }
        FileIdentity cur{};
        return QueryFileIdentity(dirHandle.value, cur) && cur.Matches(dirIdentity);
    }

    bool CreateTempFile(const std::wstring& fileName, Handle& outHandle, FileIdentity& outIdentity) {
        outHandle.Reset();
        outIdentity = FileIdentity{};
        if (!VerifyRunDirIntact()) {
            return false;
        }
        Handle fh;
        NtStatusT status = OpenOrCreateRelative(
            dirHandle.value,
            fileName,
            GENERIC_WRITE | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE,
            FILE_ATTRIBUTE_NORMAL,
            0, // Exclusive while writing
            kNtFileCreate,
            kNtFileNonDirectoryFile | kNtFileOpenReparsePoint | kNtFileSynchronousIoNonAlert,
            fh);
        if (status < 0 || !fh.Valid()) {
            return false;
        }
        if (!VerifyOpenHandleNotRedirected(fh.value, /*expectDirectory=*/false) ||
            !QueryFileIdentity(fh.value, outIdentity)) {
            MarkHandleForDelete(fh.value);
            fh.Reset();
            return false;
        }
        knownFiles.push_back(KnownStagingFile{ fileName, outIdentity });
        outHandle = std::move(fh);
        return true;
    }

    bool OpenTempFileForVerify(const std::wstring& fileName, const FileIdentity& expectedId, Handle& outHandle) const {
        outHandle.Reset();
        if (!VerifyRunDirIntact() || !expectedId.valid) {
            return false;
        }
        Handle fh;
        NtStatusT status = OpenOrCreateRelative(
            dirHandle.value,
            fileName,
            GENERIC_READ | DELETE | SYNCHRONIZE,
            0,
            FILE_SHARE_READ,
            kNtFileOpen,
            kNtFileNonDirectoryFile | kNtFileOpenReparsePoint | kNtFileSequentialOnly | kNtFileSynchronousIoNonAlert,
            fh);
        if (status < 0 || !fh.Valid()) {
            return false;
        }
        if (!VerifyOpenHandleNotRedirected(fh.value, /*expectDirectory=*/false)) {
            return false;
        }
        FileIdentity actualId{};
        if (!QueryFileIdentity(fh.value, actualId) || !actualId.Matches(expectedId)) {
            return false;
        }
        outHandle = std::move(fh);
        return true;
    }

    bool LookupKnownFile(const std::wstring& fileName, FileIdentity& outId) const noexcept {
        for (const KnownStagingFile& item : knownFiles) {
            if (EqualsAsciiIgnoreCaseW(item.name, fileName)) {
                outId = item.identity;
                return item.identity.valid;
            }
        }
        return false;
    }

    void RecordKnownFileRename(const std::wstring& oldName, const std::wstring& newName, const FileIdentity& id) {
        for (KnownStagingFile& item : knownFiles) {
            if (EqualsAsciiIgnoreCaseW(item.name, oldName)) {
                item.name = newName;
                item.identity = id;
                return;
            }
        }
        knownFiles.push_back(KnownStagingFile{ newName, id });
    }

    bool DeleteKnownFile(const std::wstring& fileName) {
        auto it = std::find_if(knownFiles.begin(), knownFiles.end(), [&](const KnownStagingFile& f) {
            return EqualsAsciiIgnoreCaseW(f.name, fileName);
        });
        if (it == knownFiles.end()) {
            return false;
        }
        if (!VerifyRunDirIntact()) {
            return false;
        }
        bool deleted = DeleteKnownFileByIdentity(dirHandle.value, it->name, it->identity);
        if (deleted) {
            knownFiles.erase(it);
        }
        return deleted;
    }

    bool TryCleanupOnce(bool& outDirDispositionSet) {
        outDirDispositionSet = false;
        if (!VerifyRunDirIntact()) {
            return false;
        }
        bool hasUnknown = false;
        bool allKnownDeleted = true;
        std::vector<std::wstring> matchedKnownNames;

        alignas(FILE_ID_BOTH_DIR_INFO) uint8_t buffer[16384]{};
        bool firstCall = true;
        for (;;) {
            FILE_INFO_BY_HANDLE_CLASS infoClass =
                firstCall ? FileIdBothDirectoryRestartInfo : FileIdBothDirectoryInfo;
            firstCall = false;
            if (!GetFileInformationByHandleEx(dirHandle.value, infoClass, buffer, sizeof(buffer))) {
                DWORD err = GetLastError();
                if (err == ERROR_NO_MORE_FILES) {
                    break;
                }
                return false;
            }
            size_t offset = 0;
            for (;;) {
                if (offset + offsetof(FILE_ID_BOTH_DIR_INFO, FileName) > sizeof(buffer)) {
                    return false;
                }
                const auto* entry = reinterpret_cast<const FILE_ID_BOTH_DIR_INFO*>(buffer + offset);
                if (entry->FileNameLength % sizeof(WCHAR) != 0 ||
                    offset + offsetof(FILE_ID_BOTH_DIR_INFO, FileName) + entry->FileNameLength > sizeof(buffer)) {
                    return false;
                }
                std::wstring entryName(entry->FileName, entry->FileNameLength / sizeof(WCHAR));
                if (entryName != L"." && entryName != L"..") {
                    FileIdentity expectedId{};
                    if (!LookupKnownFile(entryName, expectedId)) {
                        hasUnknown = true;
                    } else if (!DeleteKnownFileByIdentity(dirHandle.value, entryName, expectedId)) {
                        allKnownDeleted = false;
                    } else {
                        matchedKnownNames.push_back(entryName);
                    }
                }
                if (entry->NextEntryOffset == 0u) {
                    break;
                }
                if (entry->NextEntryOffset > sizeof(buffer) - offset) {
                    return false;
                }
                offset += entry->NextEntryOffset;
            }
        }

        // Remove entries we verified deleted from knownFiles so retries stay minimal.
        for (const std::wstring& removed : matchedKnownNames) {
            knownFiles.erase(
                std::remove_if(knownFiles.begin(), knownFiles.end(), [&](const KnownStagingFile& f) {
                    return EqualsAsciiIgnoreCaseW(f.name, removed);
                }),
                knownFiles.end());
        }

        if (hasUnknown || !allKnownDeleted) {
            return false;
        }
        // Only remove the run directory itself if empty and no unknown items were observed.
        if (!MarkHandleForDelete(dirHandle.value)) {
            return false;
        }
        outDirDispositionSet = true;
        return true;
    }

    void CleanupNow() {
        if (!dirHandle.Valid()) {
            heldAncestors.clear();
            baseDir.Reset();
            steamSentinelDir.Reset();
            onlineSetupDir.Reset();
            path.clear();
            finalExtendedPath.clear();
            runDirName.clear();
            return;
        }

        bool cleaned = false;
        bool dirDisposed = false;
        for (int attempt = 0; attempt < 6; ++attempt) {
            if (TryCleanupOnce(dirDisposed)) {
                break;
            }
            Sleep(150);
        }

        dirHandle.Reset();
        if (dirDisposed && onlineSetupDir.Valid() && !runDirName.empty()) {
            Handle verifyGone;
            NtStatusT status = OpenOrCreateRelative(
                onlineSetupDir.value,
                runDirName,
                FILE_READ_ATTRIBUTES | SYNCHRONIZE,
                0,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                kNtFileOpen,
                kNtFileDirectoryFile | kNtFileOpenReparsePoint | kNtFileSynchronousIoNonAlert,
                verifyGone);
            cleaned = (status == kNtStatusObjectNameNotFound);
        }

        if (cleanedUpFlag != nullptr) {
            *cleanedUpFlag = cleaned;
        }

        onlineSetupDir.Reset();
        steamSentinelDir.Reset();
        baseDir.Reset();
        heldAncestors.clear();
        knownFiles.clear();
        path.clear();
        finalExtendedPath.clear();
        runDirName.clear();
    }
};

bool TryCreateRunDirUnder(const std::wstring& baseRootRaw, TempDirGuard& outGuard) {
    outGuard.CleanupNow();
    std::wstring baseRoot = NormalizeBaseDir(baseRootRaw);
    if (!IsFixedLocalDriveRoot(baseRoot)) {
        return false;
    }

    // Split path components strictly below the fixed drive root (e.g. C:\).
    std::vector<std::wstring> segments;
    size_t pos = 3u;
    while (pos < baseRoot.size()) {
        size_t nextSlash = baseRoot.find(L'\\', pos);
        size_t end = (nextSlash == std::wstring::npos) ? baseRoot.size() : nextSlash;
        if (end > pos) {
            std::wstring seg = baseRoot.substr(pos, end - pos);
            if (!IsSafeSingleSegmentName(seg)) {
                return false;
            }
            segments.push_back(std::move(seg));
        }
        if (nextSlash == std::wstring::npos) {
            break;
        }
        pos = nextSlash + 1u;
    }

    // FILE_LIST_DIRECTORY enforces share reservations; omitting FILE_SHARE_DELETE prevents
    // renaming/deleting any held directory component. Only request FILE_ADD_SUBDIRECTORY on baseRoot.
    constexpr ACCESS_MASK kAncestorDirAccess =
        FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    constexpr ACCESS_MASK kParentDirAccess =
        FILE_LIST_DIRECTORY | FILE_ADD_SUBDIRECTORY | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE;
    constexpr ULONG kLockShareFlags = FILE_SHARE_READ | FILE_SHARE_WRITE;

    std::wstring driveRoot = baseRoot.substr(0, 3);
    Handle currentHandle(CreateFileW(
        FileSystemPath(driveRoot).c_str(),
        segments.empty() ? kParentDirAccess : kAncestorDirAccess,
        kLockShareFlags,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
        nullptr));
    if (!currentHandle.Valid() || !VerifyOpenHandleNotRedirected(currentHandle.value, /*expectDirectory=*/true)) {
        return false;
    }

    std::vector<Handle> ancestors;
    for (size_t i = 0; i < segments.size(); ++i) {
        const bool isLast = (i + 1u == segments.size());
        Handle nextHandle;
        NtStatusT status = OpenOrCreateRelative(
            currentHandle.value,
            segments[i],
            isLast ? kParentDirAccess : kAncestorDirAccess,
            0,
            kLockShareFlags,
            kNtFileOpen,
            kNtFileDirectoryFile | kNtFileOpenReparsePoint | kNtFileSynchronousIoNonAlert,
            nextHandle);
        if (status < 0 || !nextHandle.Valid() ||
            !VerifyOpenHandleNotRedirected(nextHandle.value, /*expectDirectory=*/true)) {
            return false;
        }
        ancestors.push_back(std::move(currentHandle));
        currentHandle = std::move(nextHandle);
    }

    // Reuse the handle already walked from the drive root (no second CreateFileW on baseRoot).
    Handle baseDir = std::move(currentHandle);
    std::wstring baseExtended;
    std::wstring baseNormal;
    if (!QueryFinalDosPaths(baseDir.value, baseExtended, baseNormal) ||
        !EqualsAsciiIgnoreCaseW(baseNormal, baseRoot)) {
        return false;
    }

    Handle steamSentinelDir;
    if (!OpenOrCreateDirectoryRelative(baseDir.value, L"SteamSentinel", /*mustCreateNew=*/false, kParentDirAccess, steamSentinelDir)) {
        return false;
    }
    Handle onlineSetupDir;
    if (!OpenOrCreateDirectoryRelative(steamSentinelDir.value, L"OnlineSetup", /*mustCreateNew=*/false, kParentDirAccess, onlineSetupDir)) {
        return false;
    }

    std::wstring randHex;
    if (!GenerateRandomHex128W(randHex)) {
        return false;
    }
    std::wstring runDirName = L"Run-" + randHex;
    constexpr ACCESS_MASK kRunDirAccess =
        FILE_LIST_DIRECTORY | FILE_ADD_FILE | FILE_TRAVERSE | FILE_READ_ATTRIBUTES | DELETE | SYNCHRONIZE;
    Handle runDir;
    if (!OpenOrCreateDirectoryRelative(onlineSetupDir.value, runDirName, /*mustCreateNew=*/true, kRunDirAccess, runDir)) {
        return false;
    }

    FileIdentity runId{};
    std::wstring extendedPath;
    std::wstring normalPath;
    const std::wstring expectedRunExt = JoinPath(JoinPath(JoinPath(baseExtended, L"SteamSentinel"), L"OnlineSetup"), runDirName);
    if (!QueryFileIdentity(runDir.value, runId) ||
        !QueryFinalDosPaths(runDir.value, extendedPath, normalPath) ||
        !EqualsAsciiIgnoreCaseW(extendedPath, expectedRunExt)) {
        MarkHandleForDelete(runDir.value);
        runDir.Reset();
        return false;
    }

    outGuard.heldAncestors = std::move(ancestors);
    outGuard.baseDir = std::move(baseDir);
    outGuard.steamSentinelDir = std::move(steamSentinelDir);
    outGuard.onlineSetupDir = std::move(onlineSetupDir);
    outGuard.dirHandle = std::move(runDir);
    outGuard.dirIdentity = runId;
    outGuard.runDirName = std::move(runDirName);
    outGuard.finalExtendedPath = std::move(extendedPath);
    outGuard.path = std::move(normalPath);
    return true;
}

bool CreateSecureRunDirectory(TempDirGuard& outGuard) {
    static constexpr GUID kFolderIdLocalAppData = {
        0xF1B32785u, 0x6FBAu, 0x4FCFu,
        { 0x9Du, 0x55u, 0x7Bu, 0x8Eu, 0x7Fu, 0x15u, 0x70u, 0x91u }
    };

    PWSTR knownFolder = nullptr;
    if (SUCCEEDED(SHGetKnownFolderPath(kFolderIdLocalAppData, KF_FLAG_DEFAULT, nullptr, &knownFolder)) &&
        knownFolder != nullptr) {
        std::wstring localAppData(knownFolder);
        CoTaskMemFree(knownFolder);
        if (TryCreateRunDirUnder(localAppData, outGuard)) {
            return true;
        }
    } else if (knownFolder != nullptr) {
        CoTaskMemFree(knownFolder);
    }

    std::vector<wchar_t> tempBuf(32768u, L'\0');
    DWORD len = GetTempPathW(static_cast<DWORD>(tempBuf.size()), tempBuf.data());
    if (len > 0 && len < tempBuf.size()) {
        std::wstring tempRoot(tempBuf.data(), len);
        std::vector<wchar_t> longBuf(32768u, L'\0');
        DWORD longLen = GetLongPathNameW(tempRoot.c_str(), longBuf.data(), static_cast<DWORD>(longBuf.size()));
        if (longLen > 0 && longLen < longBuf.size()) {
            tempRoot.assign(longBuf.data(), longLen);
        }
        if (TryCreateRunDirUnder(tempRoot, outGuard)) {
            return true;
        }
    }
    return false;
}

// ============================================================================
// Installer Streaming Download
// ============================================================================

bool DownloadInstallerSingleMirror(
    const std::wstring& url,
    TempDirGuard& runDirGuard,
    const std::wstring& tempFileName,
    const std::wstring& versionW,
    uint32_t attemptIndex,
    uint32_t totalAttempts,
    const CancelToken& cancel,
    const ProgressCallback& onProgress,
    bool hasFallbackMirror,
    const FastFallbackPolicy& fastFallback,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool allowHttpLoopback,
#endif
    FileIdentity& outStagedIdentity,
    uint64_t& outBytesWritten,
    std::wstring& outFinalUrl,
    std::wstring& outMirrorHost,
    SetupErrorCode& outError,
    std::wstring& outZh,
    std::wstring& outEn) {
    outStagedIdentity = FileIdentity{};
    outBytesWritten = 0;
    outFinalUrl.clear();
    outMirrorHost.clear();

    WinHttpHandle session;
    if (!OpenWinHttpSession(
            hasFallbackMirror ? HttpTimeoutProfile::InstallerWithFallback : HttpTimeoutProfile::InstallerFinal,
            fastFallback,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            allowHttpLoopback,
#endif
            session)) {
        outError = SetupErrorCode::NetworkError;
        outZh = L"无法初始化安装包下载网络会话。";
        outEn = L"Failed to initialize WinHTTP session for installer download.";
        return false;
    }

    const ULONGLONG headerDeadlineTick = hasFallbackMirror
        ? (GetTickCount64() + fastFallback.headerDeadlineMs)
        : 0ULL;
    const int headerConnectCapMs = hasFallbackMirror ? std::max(1, fastFallback.connectTimeoutMs) : 0;

    OpenedHttpResponse resp;
    bool fatalSessionLeak = false;
    if (!SendGetWithManualRedirects(
            session.value,
            url,
            cancel,
            headerDeadlineTick,
            /*isManifest=*/false,
            headerConnectCapMs,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            allowHttpLoopback,
#endif
            resp,
            fatalSessionLeak,
            outError,
            outZh,
            outEn)) {
        if (fatalSessionLeak) {
            (void)session.Release();
        }
        return false;
    }

    outFinalUrl = resp.finalUrl;
    outMirrorHost = resp.finalParsed.displayHost;

    auto setFatalCloseError = [&](DWORD closeErr) {
        (void)session.Release();
        outError = SetupErrorCode::InternalError;
        outZh = L"异步网络请求清理失败，已中止后续流程（WinHTTP=" + std::to_wstring(closeErr) + L"）。";
        outEn = L"Failed to safely close async WinHTTP request; aborting setup (WinHTTP=" + std::to_wstring(closeErr) + L").";
    };

    auto closeRespOrFail = [&]() -> bool {
        DWORD closeErr = ERROR_SUCCESS;
        if (!resp.http.CloseAndWait(&closeErr)) {
            setFatalCloseError(closeErr);
            return false;
        }
        return true;
    };

    if (cancel.IsCancelled()) {
        if (!closeRespOrFail()) {
            return false;
        }
        outError = SetupErrorCode::Cancelled;
        outZh = L"操作已由用户取消。";
        outEn = L"The setup operation was cancelled by the user.";
        return false;
    }

    if (resp.statusCode != 200u) {
        if (!closeRespOrFail()) {
            return false;
        }
        outError = SetupErrorCode::HttpError;
        outZh = L"镜像返回 HTTP " + std::to_wstring(resp.statusCode) + L"（" + outMirrorHost + L"）。";
        outEn = L"Mirror returned HTTP " + std::to_wstring(resp.statusCode) + L" (" + outMirrorHost + L").";
        return false;
    }

    if (resp.contentLengthStatus == ContentLengthParseStatus::Invalid ||
        (resp.contentLengthStatus == ContentLengthParseStatus::Valid &&
         (resp.contentLength == 0 || resp.contentLength > kMaxInstallerBytes))) {
        if (!closeRespOrFail()) {
            return false;
        }
        if (cancel.IsCancelled()) {
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        outError = SetupErrorCode::InstallerTooLargeOrEmpty;
        outZh = L"安装包大小为空或超过 256 MiB 安全限制。";
        outEn = L"Installer size is empty or exceeds the 256 MiB safety limit.";
        return false;
    }

    const uint64_t expectedTotal =
        (resp.contentLengthStatus == ContentLengthParseStatus::Valid) ? resp.contentLength : 0ULL;

    Handle file;
    FileIdentity fileId{};
    if (!runDirGuard.CreateTempFile(tempFileName, file, fileId)) {
        if (!closeRespOrFail()) {
            return false;
        }
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"无法在安全临时目录中创建安装包缓存文件（可能被安全软件拦截或目录异常），请重试或前往官方发布页手动下载离线包。";
        outEn = L"Failed to create staging file (may be blocked by security software or directory permissions). Please retry or download the offline installer from the official releases page.";
        return false;
    }

    auto abortTempFile = [&]() {
        file.Reset();
        runDirGuard.DeleteKnownFile(tempFileName);
    };

    auto emitProgress = [&](uint64_t bytesDone, double speed) {
        if (!onProgress) return;
        ProgressUpdate upd{};
        upd.stage = SetupStage::Downloading;
        upd.mirrorHost = outMirrorHost;
        upd.version = versionW;
        upd.bytesDownloaded = bytesDone;
        upd.totalBytes = expectedTotal;
        upd.bytesPerSecond = speed;
        upd.attemptIndex = attemptIndex;
        upd.totalAttempts = totalAttempts;
        onProgress(upd);
    };

    const ULONGLONG startTick = GetTickCount64();
    ULONGLONG lastReportTick = startTick;
    uint64_t lastReportBytes = 0;
    emitProgress(0, 0.0);

    constexpr DWORD kInstallerReadChunkBytes = 65536u;
    uint64_t totalWritten = 0;

    for (;;) {
        if (cancel.IsCancelled()) {
            abortTempFile();
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        const ULONGLONG nowTick = GetTickCount64();
        if (nowTick - startTick > kInstallerOverallTimeoutMs) {
            abortTempFile();
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"下载安装包超时（超过 10 分钟）。";
            outEn = L"Installer download timed out after 10 minutes.";
            return false;
        }

        const ULONGLONG overallDeadlineTick = startTick + kInstallerOverallTimeoutMs;
        const ULONGLONG readDeadlineTick = hasFallbackMirror
            ? std::min(overallDeadlineTick, nowTick + static_cast<ULONGLONG>(std::max(1, fastFallback.readTimeoutMs)))
            : overallDeadlineTick;

        const uint8_t* chunkData = nullptr;
        DWORD bytesRead = 0;
        DWORD opErr = ERROR_SUCCESS;
        bool wasCancelled = false;
        bool wasTimedOut = false;
        bool fatalCloseErr = false;
        if (!resp.http.ReadData(
                kInstallerReadChunkBytes,
                chunkData,
                bytesRead,
                cancel,
                readDeadlineTick,
                opErr,
                wasCancelled,
                wasTimedOut,
                fatalCloseErr)) {
            abortTempFile();
            if (fatalCloseErr) {
                setFatalCloseError(opErr);
                return false;
            }
            if (!closeRespOrFail()) {
                return false;
            }
            if (wasCancelled || cancel.IsCancelled()) {
                outError = SetupErrorCode::Cancelled;
                outZh = L"操作已由用户取消。";
                outEn = L"The setup operation was cancelled by the user.";
                return false;
            }
            if (wasTimedOut) {
                outError = SetupErrorCode::NetworkError;
                if (hasFallbackMirror && GetTickCount64() < overallDeadlineTick) {
                    outZh = L"下载镜像响应超时，准备切换备用镜像。";
                    outEn = L"Mirror read timed out; switching to backup mirror.";
                } else {
                    outZh = L"下载安装包超时（超过 10 分钟）。";
                    outEn = L"Installer download timed out after 10 minutes.";
                }
                return false;
            }
            outError = SetupErrorCode::NetworkError;
            outZh = L"下载安装包时连接中断（WinHTTP=" + std::to_wstring(opErr) + L"）。";
            outEn = L"Connection interrupted during installer download (WinHTTP=" + std::to_wstring(opErr) + L").";
            return false;
        }
        if (bytesRead == 0) {
            break;
        }

        if (totalWritten + static_cast<uint64_t>(bytesRead) > kMaxInstallerBytes) {
            abortTempFile();
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::InstallerTooLargeOrEmpty;
            outZh = L"下载的安装包超过 256 MiB 安全限制。";
            outEn = L"Downloaded installer exceeded the 256 MiB safety limit.";
            return false;
        }
        if (resp.contentLengthStatus == ContentLengthParseStatus::Valid &&
            totalWritten + static_cast<uint64_t>(bytesRead) > resp.contentLength) {
            abortTempFile();
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::InstallerTooLargeOrEmpty;
            outZh = L"下载的数据超出服务器声明的 Content-Length。";
            outEn = L"Downloaded data exceeded declared Content-Length.";
            return false;
        }

        DWORD bytesWrittenChunk = 0;
        if (!WriteFile(file.value, chunkData, bytesRead, &bytesWrittenChunk, nullptr) ||
            bytesWrittenChunk != bytesRead) {
            DWORD err = GetLastError();
            abortTempFile();
            if (!closeRespOrFail()) {
                return false;
            }
            outError = SetupErrorCode::UnsafeLocalPath;
            outZh = L"写入本地安装包临时文件失败（Win32=" + std::to_wstring(err) + L"）。";
            outEn = L"Failed to write downloaded installer bytes to disk (Win32=" + std::to_wstring(err) + L").";
            return false;
        }

        totalWritten += static_cast<uint64_t>(bytesWrittenChunk);
        const ULONGLONG postTick = GetTickCount64();
        const ULONGLONG elapsedMs = postTick - startTick;
        if (hasFallbackMirror &&
            elapsedMs >= fastFallback.minSpeedGraceMs &&
            (expectedTotal == 0ULL || totalWritten < expectedTotal)) {
            const double avgBytesPerSec =
                (static_cast<double>(totalWritten) * 1000.0) / static_cast<double>(elapsedMs);
            if (avgBytesPerSec < static_cast<double>(fastFallback.minBytesPerSec)) {
                abortTempFile();
                if (!closeRespOrFail()) {
                    return false;
                }
                outError = SetupErrorCode::NetworkError;
                outZh = L"当前镜像下载速度过慢，正在切换备用镜像。";
                outEn = L"Current download mirror is too slow; switching to backup mirror.";
                return false;
            }
        }
        if (postTick - lastReportTick >= 80ULL || totalWritten - lastReportBytes >= 65536ULL) {
            double elapsedSec = static_cast<double>(postTick - startTick) / 1000.0;
            double speed = (elapsedSec > 0.05) ? (static_cast<double>(totalWritten) / elapsedSec) : 0.0;
            lastReportTick = postTick;
            lastReportBytes = totalWritten;
            emitProgress(totalWritten, speed);
        }
    }

    if (!closeRespOrFail()) {
        abortTempFile();
        return false;
    }

    if (totalWritten == 0) {
        abortTempFile();
        outError = SetupErrorCode::InstallerTooLargeOrEmpty;
        outZh = L"服务器返回了 0 字节的空安装包。";
        outEn = L"Mirror returned an empty (0-byte) installer file.";
        return false;
    }
    if (resp.contentLengthStatus == ContentLengthParseStatus::Valid && totalWritten != resp.contentLength) {
        abortTempFile();
        outError = SetupErrorCode::NetworkError;
        outZh = L"安装包下载被截断，已收字节数与声明大小不符。";
        outEn = L"Installer download was truncated before reaching Content-Length.";
        return false;
    }

    FlushFileBuffers(file.value);
    file.Reset();

    const ULONGLONG endTick = GetTickCount64();
    double totalSec = static_cast<double>(endTick - startTick) / 1000.0;
    double finalSpeed = (totalSec > 0.05) ? (static_cast<double>(totalWritten) / totalSec) : 0.0;
    emitProgress(totalWritten, finalSpeed);

    outStagedIdentity = fileId;
    outBytesWritten = totalWritten;
    return true;
}

// ============================================================================
// Single-Handle Anti-TOCTOU Verification (SHA-256 + Offline WinVerifyTrust + Rename)
// ============================================================================

bool ComputeSha256OnHandle(
    HANDLE file,
    const CancelToken& cancel,
    std::array<uint8_t, 32>& outDigest,
    uint64_t& outBytesRead,
    bool& outCancelled,
    bool& outSizeInvalid) {
    outDigest.fill(0);
    outBytesRead = 0;
    outCancelled = false;
    outSizeInvalid = false;

    LARGE_INTEGER zero{};
    if (!SetFilePointerEx(file, zero, nullptr, FILE_BEGIN)) {
        return false;
    }

    BCryptAlgHandle alg;
    if (!BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&alg.value, BCRYPT_SHA256_ALGORITHM, nullptr, 0))) {
        return false;
    }
    BCryptHashHandle hash;
    if (!BCRYPT_SUCCESS(BCryptCreateHash(alg.value, &hash.value, nullptr, 0, nullptr, 0, 0))) {
        return false;
    }

    std::array<uint8_t, 65536> buffer{};
    uint64_t total = 0;
    for (;;) {
        if (cancel.IsCancelled()) {
            outCancelled = true;
            return false;
        }
        DWORD read = 0;
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) {
            return false;
        }
        if (read == 0) {
            break;
        }
        total += static_cast<uint64_t>(read);
        if (total > kMaxInstallerBytes) {
            outSizeInvalid = true;
            return false;
        }
        if (!BCRYPT_SUCCESS(BCryptHashData(hash.value, buffer.data(), read, 0))) {
            return false;
        }
    }

    if (total == 0) {
        outSizeInvalid = true;
        return false;
    }
    if (!BCRYPT_SUCCESS(BCryptFinishHash(hash.value, outDigest.data(), static_cast<ULONG>(outDigest.size()), 0))) {
        return false;
    }
    outBytesRead = total;
    return true;
}

bool VerifyOfflineAuthenticodePinned(
    const std::wstring& normalFilePath,
    HANDLE lockedFileHandle,
    const std::array<uint8_t, 20>& expectedLeafCertSha1,
    LONG& outRawStatus) {
    outRawStatus = 0;

    // ReOpenFile binds a pure synchronous read handle to the exact locked kernel file object
    // without reopening any filesystem path (eliminating TOCTOU between SHA-256 and WinVerifyTrust).
    // Match the caller's sharing boundary: verifyFile holds DELETE (blocked from external processes via
    // verifyFile's own FILE_SHARE_READ); execLock holds pure GENERIC_READ + FILE_SHARE_READ.
    Handle sigHandle(ReOpenFile(
        lockedFileHandle,
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN));
    if (!sigHandle.Valid()) {
        outRawStatus = static_cast<LONG>(GetLastError());
        return false;
    }
    LARGE_INTEGER zeroOffset{};
    SetFilePointerEx(sigHandle.value, zeroOffset, nullptr, FILE_BEGIN);

    GUID actionId = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(WINTRUST_FILE_INFO);
    fileInfo.pcwszFilePath = normalFilePath.c_str();
    fileInfo.hFile = sigHandle.value;
    fileInfo.pgKnownSubject = nullptr;

    WINTRUST_DATA trustData{};
    trustData.cbStruct = sizeof(WINTRUST_DATA);
    trustData.pPolicyCallbackData = nullptr;
    trustData.pSIPClientData = nullptr;
    trustData.dwUIChoice = WTD_UI_NONE;
    trustData.fdwRevocationChecks = WTD_REVOKE_NONE;
    trustData.dwUnionChoice = WTD_CHOICE_FILE;
    trustData.pFile = &fileInfo;
    trustData.dwStateAction = WTD_STATEACTION_VERIFY;
    trustData.hWVTStateData = nullptr;
    trustData.pwszURLReference = nullptr;
    trustData.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE;
    trustData.dwUIContext = WTD_UICONTEXT_EXECUTE;

    WinTrustStateGuard guard{ &actionId, &trustData, true };
    LONG status = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &actionId, &trustData);
    outRawStatus = status;

    if (status != ERROR_SUCCESS && status != static_cast<LONG>(CERT_E_UNTRUSTEDROOT)) {
        return false;
    }
    if (trustData.hWVTStateData == nullptr) {
        return false;
    }

    HMODULE wintrustModule = GetModuleHandleW(L"wintrust.dll");
    if (wintrustModule == nullptr) {
        return false;
    }
    using FnProvDataFromStateData = CRYPT_PROVIDER_DATA* (WINAPI*)(HANDLE);
    using FnGetProvSignerFromChain = CRYPT_PROVIDER_SGNR* (WINAPI*)(CRYPT_PROVIDER_DATA*, DWORD, BOOL, DWORD);
    using FnGetProvCertFromChain = CRYPT_PROVIDER_CERT* (WINAPI*)(CRYPT_PROVIDER_SGNR*, DWORD);

    FARPROC procProvData = GetProcAddress(wintrustModule, "WTHelperProvDataFromStateData");
    FARPROC procGetSigner = GetProcAddress(wintrustModule, "WTHelperGetProvSignerFromChain");
    FARPROC procGetCert = GetProcAddress(wintrustModule, "WTHelperGetProvCertFromChain");
    if (procProvData == nullptr || procGetSigner == nullptr || procGetCert == nullptr) {
        return false;
    }

    FnProvDataFromStateData fnProvData = nullptr;
    FnGetProvSignerFromChain fnGetSigner = nullptr;
    FnGetProvCertFromChain fnGetCert = nullptr;
    static_assert(sizeof(fnProvData) == sizeof(procProvData), "Function pointer size mismatch");
    std::memcpy(&fnProvData, &procProvData, sizeof(fnProvData));
    std::memcpy(&fnGetSigner, &procGetSigner, sizeof(fnGetSigner));
    std::memcpy(&fnGetCert, &procGetCert, sizeof(fnGetCert));

    CRYPT_PROVIDER_DATA* provData = fnProvData(trustData.hWVTStateData);
    if (provData == nullptr) {
        return false;
    }
    CRYPT_PROVIDER_SGNR* provSigner = fnGetSigner(provData, 0, FALSE, 0);
    if (provSigner == nullptr || provSigner->csCertChain == 0) {
        return false;
    }
    CRYPT_PROVIDER_CERT* provCert = fnGetCert(provSigner, 0);
    if (provCert == nullptr || provCert->pCert == nullptr) {
        return false;
    }
    const PCCERT_CONTEXT leafCert = provCert->pCert;
    if (leafCert->pbCertEncoded == nullptr ||
        leafCert->cbCertEncoded == 0 ||
        leafCert->cbCertEncoded > kMaxLeafCertBytes) {
        return false;
    }

    std::array<uint8_t, 20> leafSha1{};
    if (!ComputeSha1(leafCert->pbCertEncoded, leafCert->cbCertEncoded, leafSha1)) {
        return false;
    }
    return ConstantTimeEquals(leafSha1.data(), expectedLeafCertSha1.data(), expectedLeafCertSha1.size());
}

NtStatusT RenameHandleInDirectory(HANDLE fileHandle, HANDLE runDirHandle, const std::wstring& targetName) {
    if (runDirHandle == nullptr || runDirHandle == INVALID_HANDLE_VALUE || !IsSafeSingleSegmentName(targetName)) {
        return static_cast<NtStatusT>(0xC000000DL); // STATUS_INVALID_PARAMETER
    }
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    if (ntdll == nullptr) {
        return static_cast<NtStatusT>(0xC0000001L);
    }
    FARPROC proc = GetProcAddress(ntdll, "NtSetInformationFile");
    if (proc == nullptr) {
        return static_cast<NtStatusT>(0xC0000001L);
    }
    using FnNtSetInformationFile = NtStatusT (NTAPI*)(
        HANDLE FileHandle,
        NtIoStatusBlock* IoStatusBlock,
        PVOID FileInformation,
        ULONG Length,
        ULONG FileInformationClass);
    FnNtSetInformationFile fnNtSetInformationFile = nullptr;
    static_assert(sizeof(fnNtSetInformationFile) == sizeof(proc), "Function pointer size mismatch");
    std::memcpy(&fnNtSetInformationFile, &proc, sizeof(fnNtSetInformationFile));

    struct NtFileRenameInformation {
        BOOLEAN ReplaceIfExists;
        HANDLE RootDirectory;
        ULONG FileNameLength;
        WCHAR FileName[1];
    };
    static_assert(offsetof(NtFileRenameInformation, RootDirectory) == 8, "Unexpected RootDirectory offset");
    static_assert(offsetof(NtFileRenameInformation, FileNameLength) == 16, "Unexpected FileNameLength offset");
    static_assert(offsetof(NtFileRenameInformation, FileName) == 20, "Unexpected FileName offset");

    constexpr ULONG kNtFileRenameInformation = 10UL;
    const size_t nameBytes = targetName.size() * sizeof(wchar_t);
    const size_t totalBytes = offsetof(NtFileRenameInformation, FileName) + nameBytes;
    std::vector<uint8_t> storage(totalBytes, 0);
    auto* info = reinterpret_cast<NtFileRenameInformation*>(storage.data());
    info->ReplaceIfExists = FALSE;
    info->RootDirectory = runDirHandle;
    info->FileNameLength = static_cast<ULONG>(nameBytes);
    std::memcpy(info->FileName, targetName.data(), nameBytes);

    NtIoStatusBlock iosb{};
    return fnNtSetInformationFile(
        fileHandle,
        &iosb,
        info,
        static_cast<ULONG>(totalBytes),
        kNtFileRenameInformation);
}

bool VerifyAndRenameInstallerSingleHandle(
    TempDirGuard& runDirGuard,
    const std::wstring& tempFileName,
    const FileIdentity& stagedIdentity,
    const std::wstring& finalFileName,
    const std::array<uint8_t, 32>& expectedSha256,
    const TrustedSigningKey& signingKey,
    const CancelToken& cancel,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool skipAuthenticode,
#endif
    Handle& outExecLockHandle,
    uint64_t& outVerifiedBytes,
    std::string& outActualSha256Hex,
    std::wstring& outFinalPath,
    SetupErrorCode& outError,
    std::wstring& outZh,
    std::wstring& outEn) {
    outExecLockHandle.Reset();
    outVerifiedBytes = 0;
    outActualSha256Hex.clear();
    outFinalPath.clear();

    if (!runDirGuard.VerifyRunDirIntact() || !IsSafeSingleSegmentName(finalFileName)) {
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"安全临时目录校验失败（检测到异常或重解析点）。";
        outEn = L"Secure temporary directory verification failed (missing or reparse point detected).";
        return false;
    }

    // Open relative to the locked Run-<rand> directory handle with GENERIC_READ | DELETE
    // and FILE_SHARE_READ only (no write/delete allowed by any other process).
    Handle verifyFile;
    if (!runDirGuard.OpenTempFileForVerify(tempFileName, stagedIdentity, verifyFile)) {
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"无法重新打开已下载的安装包进行安全校验（可能被安全软件隔离或占用），请重试或前往官方发布页手动下载离线包。";
        outEn = L"Failed to reopen the staged installer for verification (may be quarantined or locked by security software). Please retry or download the offline installer from the official releases page.";
        return false;
    }

    std::array<uint8_t, 32> actualDigest{};
    uint64_t bytesRead = 0;
    bool wasCancelled = false;
    bool sizeInvalid = false;
    if (!ComputeSha256OnHandle(verifyFile.value, cancel, actualDigest, bytesRead, wasCancelled, sizeInvalid)) {
        if (wasCancelled) {
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        if (sizeInvalid) {
            outError = SetupErrorCode::InstallerTooLargeOrEmpty;
            outZh = L"安装包大小为空或超过 256 MiB 安全限制。";
            outEn = L"Staged installer is empty or exceeds 256 MiB.";
            return false;
        }
        outError = SetupErrorCode::InternalError;
        outZh = L"计算安装包 SHA-256 哈希时发生错误。";
        outEn = L"Failed while computing SHA-256 digest of the staged installer.";
        return false;
    }

    outVerifiedBytes = bytesRead;
    outActualSha256Hex = ToUpperHex(actualDigest.data(), actualDigest.size());
    if (!ConstantTimeEquals(actualDigest.data(), expectedSha256.data(), expectedSha256.size())) {
        outError = SetupErrorCode::Sha256Mismatch;
        outZh = L"安装包 SHA-256 校验值与签名清单不匹配，文件可能已损坏或被篡改。";
        outEn = L"Installer SHA-256 hash does not match the signed manifest.";
        return false;
    }

    std::wstring tempNormalPath = JoinPath(runDirGuard.path, tempFileName);
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (!skipAuthenticode)
#endif
    {
        LONG rawTrustStatus = 0;
        if (!VerifyOfflineAuthenticodePinned(
                tempNormalPath,
                verifyFile.value,
                signingKey.expectedCertSha1,
                rawTrustStatus)) {
            outError = SetupErrorCode::AuthenticodeInvalid;
            outZh = L"安装包离线 Authenticode 数字签名或发布者证书指纹校验失败（" +
                    FormatHexDwordW(static_cast<DWORD>(rawTrustStatus)) + L"）。";
            outEn = L"Offline Authenticode verification or pinned publisher certificate match failed (" +
                    FormatHexDwordW(static_cast<DWORD>(rawTrustStatus)) + L").";
            return false;
        }
    }

    // Strict handle-relative rename via NtSetInformationFile(FileRenameInformation)
    // with explicit RootDirectory and bare filename (no MoveFileExW fallback).
    NtStatusT renameStatus = RenameHandleInDirectory(verifyFile.value, runDirGuard.dirHandle.value, finalFileName);
    if (renameStatus < 0) {
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"无法相对安全目录句柄重命名已通过校验的安装包（NTSTATUS=" +
                FormatHexDwordW(static_cast<DWORD>(renameStatus)) + L"）。";
        outEn = L"Failed to atomically rename verified installer within the locked directory (NTSTATUS=" +
                FormatHexDwordW(static_cast<DWORD>(renameStatus)) + L").";
        return false;
    }

    // Record the new filename immediately upon successful rename so every subsequent failure
    // cleans up by (finalFileName, stagedIdentity) rather than leaving an untracked file.
    runDirGuard.RecordKnownFileRename(tempFileName, finalFileName, stagedIdentity);

    auto cleanupRenamedOnFailure = [&]() -> bool {
        verifyFile.Reset();
        return runDirGuard.DeleteKnownFile(finalFileName);
    };

    FileIdentity renamedId{};
    std::wstring renamedExtPath;
    std::wstring renamedNormalPath;
    std::wstring expectedExtPath = JoinPath(runDirGuard.finalExtendedPath, finalFileName);
    if (!QueryFileIdentity(verifyFile.value, renamedId) ||
        !renamedId.Matches(stagedIdentity) ||
        !QueryFinalDosPaths(verifyFile.value, renamedExtPath, renamedNormalPath) ||
        !EqualsAsciiIgnoreCaseW(renamedExtPath, expectedExtPath)) {
        cleanupRenamedOnFailure();
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"重命名后的安装包身份或最终路径校验失败。";
        outEn = L"Post-rename installer file identity or final path verification failed.";
        return false;
    }

    // Close the DELETE-bearing handle so we can acquire a pure read/no-write/no-delete lock
    // (DELETE conflicts with a subsequent FILE_SHARE_READ-only open).
    verifyFile.Reset();

    Handle execLock;
    NtStatusT lockStatus = OpenOrCreateRelative(
        runDirGuard.dirHandle.value,
        finalFileName,
        GENERIC_READ | SYNCHRONIZE,
        0,
        FILE_SHARE_READ,
        kNtFileOpen,
        kNtFileNonDirectoryFile | kNtFileOpenReparsePoint | kNtFileSequentialOnly | kNtFileSynchronousIoNonAlert,
        execLock);
    if (lockStatus < 0 || !execLock.Valid()) {
        runDirGuard.DeleteKnownFile(finalFileName);
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"无法在启动前重新以只读锁打开最终安装包（NTSTATUS=" +
                FormatHexDwordW(static_cast<DWORD>(lockStatus)) + L"）。";
        outEn = L"Failed to reopen verified installer with a pure read lock (NTSTATUS=" +
                FormatHexDwordW(static_cast<DWORD>(lockStatus)) + L").";
        return false;
    }

    auto cleanupExecLockOnFailure = [&]() -> bool {
        execLock.Reset();
        return runDirGuard.DeleteKnownFile(finalFileName);
    };

    FileIdentity lockId{};
    std::wstring lockExtPath;
    std::wstring lockNormalPath;
    if (!VerifyOpenHandleNotRedirected(execLock.value, /*expectDirectory=*/false) ||
        !QueryFileIdentity(execLock.value, lockId) ||
        !lockId.Matches(stagedIdentity) ||
        !QueryFinalDosPaths(execLock.value, lockExtPath, lockNormalPath) ||
        !EqualsAsciiIgnoreCaseW(lockExtPath, expectedExtPath)) {
        cleanupExecLockOnFailure();
        outError = SetupErrorCode::UnsafeLocalPath;
        outZh = L"只读锁定后的安装包身份或最终路径校验失败。";
        outEn = L"Locked installer identity or final path verification failed.";
        return false;
    }

    // Re-verify full SHA-256 and offline Authenticode directly under the final pure read lock,
    // which stays held until ShellExecuteExW creates the installer process.
    std::array<uint8_t, 32> finalDigest{};
    uint64_t finalBytesRead = 0;
    wasCancelled = false;
    sizeInvalid = false;
    if (!ComputeSha256OnHandle(execLock.value, cancel, finalDigest, finalBytesRead, wasCancelled, sizeInvalid)) {
        bool deletedOk = cleanupExecLockOnFailure();
        if (wasCancelled) {
            outError = SetupErrorCode::Cancelled;
            outZh = L"操作已由用户取消。";
            outEn = L"The setup operation was cancelled by the user.";
            return false;
        }
        if (!deletedOk) {
            outError = SetupErrorCode::UnsafeLocalPath;
            outZh = L"最终安装包复核失败且未能清理缓存文件，已中止操作。";
            outEn = L"Final installer re-verification failed and staging cleanup did not complete; aborting.";
            return false;
        }
        if (sizeInvalid) {
            outError = SetupErrorCode::InstallerTooLargeOrEmpty;
            outZh = L"最终安装包大小异常。";
            outEn = L"Final locked installer size is invalid.";
            return false;
        }
        outError = SetupErrorCode::InternalError;
        outZh = L"复核最终安装包 SHA-256 时发生错误。";
        outEn = L"Failed while re-computing SHA-256 on the locked final installer.";
        return false;
    }
    if (finalBytesRead != bytesRead ||
        !ConstantTimeEquals(finalDigest.data(), expectedSha256.data(), expectedSha256.size())) {
        bool deletedOk = cleanupExecLockOnFailure();
        if (!deletedOk) {
            outError = SetupErrorCode::UnsafeLocalPath;
            outZh = L"最终安装包复核 SHA-256 不匹配且未能清理缓存文件，已中止操作。";
            outEn = L"Final installer SHA-256 mismatch and staging cleanup failed; aborting.";
            return false;
        }
        outError = SetupErrorCode::Sha256Mismatch;
        outZh = L"最终安装包复核 SHA-256 不匹配，已中止启动。";
        outEn = L"Final locked installer SHA-256 re-verification failed.";
        return false;
    }

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (!skipAuthenticode)
#endif
    {
        LONG finalTrustStatus = 0;
        if (!VerifyOfflineAuthenticodePinned(
                lockNormalPath,
                execLock.value,
                signingKey.expectedCertSha1,
                finalTrustStatus)) {
            cleanupExecLockOnFailure();
            outError = SetupErrorCode::AuthenticodeInvalid;
            outZh = L"最终安装包离线 Authenticode 复核失败（" +
                    FormatHexDwordW(static_cast<DWORD>(finalTrustStatus)) + L"）。";
            outEn = L"Final locked installer offline Authenticode re-verification failed (" +
                    FormatHexDwordW(static_cast<DWORD>(finalTrustStatus)) + L").";
            return false;
        }
    }

    outExecLockHandle = std::move(execLock);
    outFinalPath = std::move(lockNormalPath);
    return true;
}

// ============================================================================
// Core Flow Implementation (Shared by Production & Selftest)
// ============================================================================

struct FlowConfig {
    std::wstring manifestUrl;
    TrustedSigningKey signingKey;
    FastFallbackPolicy fastFallback{};
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    bool dryRun = false;
    bool skipAuthenticode = false;
    bool allowHttpLoopback = false;
    bool* outTempCleanedUp = nullptr;
#endif
};

SetupResult ExecuteOnlineSetupCore(
    const FlowConfig& config,
    CancelToken& cancel,
    const ProgressCallback& onProgress,
    const std::function<void(const std::wstring& version)>& onLaunched,
    const ConfirmDownloadCallback& onConfirmDownload) {
    auto reportStage = [&](SetupStage stage, const std::wstring& host, const std::wstring& ver,
                           uint64_t done, uint64_t total, double speed, uint32_t attempt, uint32_t attempts) {
        if (!onProgress) return;
        ProgressUpdate upd{};
        upd.stage = stage;
        upd.mirrorHost = host;
        upd.version = ver;
        upd.bytesDownloaded = done;
        upd.totalBytes = total;
        upd.bytesPerSecond = speed;
        upd.attemptIndex = attempt;
        upd.totalAttempts = attempts;
        onProgress(upd);
    };

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (config.outTempCleanedUp != nullptr) {
        *config.outTempCleanedUp = true;
    }
#endif

    if (cancel.IsCancelled()) {
        reportStage(SetupStage::Cancelled, L"", L"", 0, 0, 0.0, 0, 0);
        return MakeCancelled();
    }

    ParsedUrl manifestParsed{};
    std::wstring manifestHost;
    if (ValidateAndParseUrl(
            config.manifestUrl,
            /*isRedirect=*/false,
            /*disallowHttpDowngrade=*/false,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            config.allowHttpLoopback,
#endif
            manifestParsed)) {
        manifestHost = manifestParsed.displayHost;
    }
    reportStage(SetupStage::Checking, manifestHost, L"", 0, 0, 0.0, 1, 1);

    std::vector<uint8_t> manifestBytes;
    SetupErrorCode errCode = SetupErrorCode::None;
    std::wstring errZh;
    std::wstring errEn;
    if (!FetchManifestBytes(
            config.manifestUrl,
            cancel,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            config.allowHttpLoopback,
#endif
            manifestBytes,
            errCode,
            errZh,
            errEn)) {
        reportStage(errCode == SetupErrorCode::Cancelled ? SetupStage::Cancelled : SetupStage::Failed,
                    manifestHost, L"", 0, 0, 0.0, 1, 1);
        return MakeFailure(errCode, std::move(errZh), std::move(errEn));
    }

    if (cancel.IsCancelled()) {
        reportStage(SetupStage::Cancelled, manifestHost, L"", 0, 0, 0.0, 1, 1);
        return MakeCancelled();
    }

    VerifiedManifest manifest{};
    std::array<uint8_t, 32> expectedSha256{};
    int64_t manifestExpiresUtcTicks = 0;
    if (!VerifySignedManifest(
            manifestBytes,
            config.signingKey,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            config.allowHttpLoopback,
#endif
            manifest,
            expectedSha256,
            manifestExpiresUtcTicks,
            errCode,
            errZh,
            errEn)) {
        reportStage(SetupStage::Failed, manifestHost, L"", 0, 0, 0.0, 1, 1);
        return MakeFailure(errCode, std::move(errZh), std::move(errEn));
    }

    std::wstring versionW;
    if (!Utf8ToWide(manifest.latestAppVersion, versionW)) {
        reportStage(SetupStage::Failed, manifestHost, L"", 0, 0, 0.0, 1, 1);
        return MakeFailure(
            SetupErrorCode::ManifestInvalidOrTooLarge,
            L"更新清单版本号包含无效字符。",
            L"Update manifest version contains invalid characters.");
    }

    const std::vector<std::wstring> orderedUrls = OrderDownloadMirrorsPreferGitHub(
        manifest.appDownloadUrls
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
        , config.allowHttpLoopback
#endif
    );

    if (onConfirmDownload) {
        DownloadConfirmationInfo confirmInfo{};
        confirmInfo.version = versionW;
        confirmInfo.manifestHost = manifestHost;
        confirmInfo.mirrorCount = static_cast<uint32_t>(orderedUrls.size());
        ParsedUrl primaryParsed{};
        if (!orderedUrls.empty() &&
            ValidateAndParseUrl(
                orderedUrls[0],
                /*isRedirect=*/false,
                /*disallowHttpDowngrade=*/false,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
                config.allowHttpLoopback,
#endif
                primaryParsed)) {
            confirmInfo.primaryMirrorHost = primaryParsed.displayHost;
        } else {
            confirmInfo.primaryMirrorHost = manifestHost;
        }
        if (!manifest.releaseNotesZh.empty()) {
            std::wstring notesZhW;
            if (Utf8ToWide(manifest.releaseNotesZh, notesZhW)) {
                confirmInfo.releaseNotesZh = std::move(notesZhW);
            }
        }
        if (!manifest.releaseNotesEn.empty()) {
            std::wstring notesEnW;
            if (Utf8ToWide(manifest.releaseNotesEn, notesEnW)) {
                confirmInfo.releaseNotesEn = std::move(notesEnW);
            }
        }

        reportStage(
            SetupStage::AwaitingConfirmation,
            confirmInfo.primaryMirrorHost,
            versionW,
            0,
            0,
            0.0,
            1,
            confirmInfo.mirrorCount);

        const bool approved = onConfirmDownload(confirmInfo);
        if (!approved || cancel.IsCancelled()) {
            reportStage(
                SetupStage::Cancelled,
                confirmInfo.primaryMirrorHost,
                versionW,
                0,
                0,
                0.0,
                1,
                confirmInfo.mirrorCount);
            SetupResult declined = MakeCancelled();
            declined.version = versionW;
            if (!orderedUrls.empty()) {
                declined.sourceUrl = orderedUrls[0];
            }
            return declined;
        }
        if (manifestExpiresUtcTicks > 0 && GetCurrentUtcTicks100ns() >= manifestExpiresUtcTicks) {
            reportStage(
                SetupStage::Failed,
                confirmInfo.primaryMirrorHost,
                versionW,
                0,
                0,
                0.0,
                1,
                confirmInfo.mirrorCount);
            return MakeFailure(
                SetupErrorCode::ManifestExpired,
                L"等待确认期间更新清单已过期，请点击重试获取最新版本。",
                L"The signed update manifest expired while awaiting confirmation. Please retry to fetch the latest version.");
        }
    }

    TempDirGuard runDirGuard;
    // Declared AFTER runDirGuard so C++ destruction always releases the file read lock before CleanupNow().
    Handle execLockHandle;
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    runDirGuard.cleanedUpFlag = config.outTempCleanedUp;
#endif
    if (!CreateSecureRunDirectory(runDirGuard)) {
        reportStage(SetupStage::Failed, L"", versionW, 0, 0, 0.0, 0, 0);
        return MakeFailure(
            SetupErrorCode::UnsafeLocalPath,
            L"无法创建安全隔离临时目录（请检查 %LOCALAPPDATA% 与 %TEMP% 权限、远程卷或目录符号链接）。",
            L"Failed to create a secure isolated staging directory on a fixed local drive under %LOCALAPPDATA% or %TEMP%.");
    }

    const uint32_t totalAttempts = static_cast<uint32_t>(orderedUrls.size());
    const std::wstring finalFileName = L"SteamSentinel-" + versionW + L"-setup.exe";

    bool verified = false;
    std::wstring verifiedFinalPath;
    std::wstring succeededSourceUrl;
    std::wstring succeededMirrorHost;
    uint64_t verifiedBytes = 0;
    std::string actualSha256Hex;

    SetupErrorCode lastMirrorError = SetupErrorCode::DownloadFailedAllMirrors;
    std::wstring lastMirrorZh;
    std::wstring lastMirrorEn;
    bool allMirrorsTooLargeOrEmpty = true;

    for (uint32_t idx = 0; idx < totalAttempts; ++idx) {
        if (cancel.IsCancelled()) {
            reportStage(SetupStage::Cancelled, L"", versionW, 0, 0, 0.0, idx + 1u, totalAttempts);
            return MakeCancelled();
        }

        const std::wstring& candidateUrl = orderedUrls[idx];
        const bool hasFallbackMirror = (idx + 1u) < totalAttempts;
        ParsedUrl candidateParsed{};
        std::wstring candidateHost;
        if (ValidateAndParseUrl(
                candidateUrl,
                /*isRedirect=*/false,
                /*disallowHttpDowngrade=*/false,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
                config.allowHttpLoopback,
#endif
                candidateParsed)) {
            candidateHost = candidateParsed.displayHost;
        }

        if (idx > 0u) {
            reportStage(SetupStage::FallbackMirror, candidateHost, versionW, 0, 0, 0.0, idx + 1u, totalAttempts);
        }

        const std::wstring tempFileName = L".installer-" + std::to_wstring(idx + 1u) + L".tmp";

        FileIdentity stagedIdentity{};
        uint64_t downloadedBytes = 0;
        std::wstring finalUrl;
        std::wstring actualHost;
        SetupErrorCode mirrorErr = SetupErrorCode::None;
        std::wstring mirrorZh;
        std::wstring mirrorEn;

        bool dlOk = DownloadInstallerSingleMirror(
            candidateUrl,
            runDirGuard,
            tempFileName,
            versionW,
            idx + 1u,
            totalAttempts,
            cancel,
            onProgress,
            hasFallbackMirror,
            config.fastFallback,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            config.allowHttpLoopback,
#endif
            stagedIdentity,
            downloadedBytes,
            finalUrl,
            actualHost,
            mirrorErr,
            mirrorZh,
            mirrorEn);

        if (!dlOk) {
            runDirGuard.DeleteKnownFile(tempFileName);
            if (mirrorErr == SetupErrorCode::Cancelled) {
                reportStage(SetupStage::Cancelled, actualHost, versionW, 0, 0, 0.0, idx + 1u, totalAttempts);
                return MakeCancelled();
            }
            if (mirrorErr == SetupErrorCode::UnsafeUrlOrRedirect ||
                mirrorErr == SetupErrorCode::UnsafeLocalPath ||
                mirrorErr == SetupErrorCode::InternalError) {
                reportStage(SetupStage::Failed, actualHost, versionW, 0, 0, 0.0, idx + 1u, totalAttempts);
                SetupResult fail = MakeFailure(mirrorErr, std::move(mirrorZh), std::move(mirrorEn));
                fail.version = versionW;
                fail.sourceUrl = candidateUrl;
                return fail;
            }
            if (mirrorErr != SetupErrorCode::InstallerTooLargeOrEmpty) {
                allMirrorsTooLargeOrEmpty = false;
            }
            lastMirrorError = mirrorErr;
            lastMirrorZh = std::move(mirrorZh);
            lastMirrorEn = std::move(mirrorEn);
            continue;
        }

        reportStage(
            SetupStage::Verifying,
            actualHost,
            versionW,
            downloadedBytes,
            downloadedBytes,
            0.0,
            idx + 1u,
            totalAttempts);

        SetupErrorCode verifyErr = SetupErrorCode::None;
        std::wstring verifyZh;
        std::wstring verifyEn;
        uint64_t checkedBytes = 0;
        std::string checkedShaHex;
        std::wstring renamedPath;
        Handle candidateExecLock;

        bool verifyOk = VerifyAndRenameInstallerSingleHandle(
            runDirGuard,
            tempFileName,
            stagedIdentity,
            finalFileName,
            expectedSha256,
            config.signingKey,
            cancel,
#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
            config.skipAuthenticode,
#endif
            candidateExecLock,
            checkedBytes,
            checkedShaHex,
            renamedPath,
            verifyErr,
            verifyZh,
            verifyEn);

        if (!verifyOk) {
            candidateExecLock.Reset();
            FileIdentity leftoverId{};
            if (runDirGuard.LookupKnownFile(tempFileName, leftoverId)) {
                runDirGuard.DeleteKnownFile(tempFileName);
            }
            if (runDirGuard.LookupKnownFile(finalFileName, leftoverId)) {
                runDirGuard.DeleteKnownFile(finalFileName);
            }
            if (verifyErr == SetupErrorCode::Cancelled) {
                reportStage(SetupStage::Cancelled, actualHost, versionW, 0, 0, 0.0, idx + 1u, totalAttempts);
                return MakeCancelled();
            }
            // Abort immediately if the final target filename could not be cleared or on hard security/path errors.
            if (runDirGuard.LookupKnownFile(finalFileName, leftoverId) ||
                verifyErr == SetupErrorCode::AuthenticodeInvalid ||
                verifyErr == SetupErrorCode::UnsafeLocalPath) {
                SetupErrorCode failCode = runDirGuard.LookupKnownFile(finalFileName, leftoverId)
                    ? SetupErrorCode::UnsafeLocalPath
                    : verifyErr;
                reportStage(SetupStage::Failed, actualHost, versionW, checkedBytes, checkedBytes, 0.0, idx + 1u, totalAttempts);
                SetupResult fail = MakeFailure(failCode, std::move(verifyZh), std::move(verifyEn));
                fail.version = versionW;
                fail.sourceUrl = candidateUrl;
                fail.fileBytes = checkedBytes;
                fail.sha256Hex = std::move(checkedShaHex);
                return fail;
            }
            allMirrorsTooLargeOrEmpty = false;
            lastMirrorError = verifyErr;
            lastMirrorZh = std::move(verifyZh);
            lastMirrorEn = std::move(verifyEn);
            continue;
        }

        verified = true;
        execLockHandle = std::move(candidateExecLock);
        verifiedFinalPath = std::move(renamedPath);
        succeededSourceUrl = candidateUrl;
        succeededMirrorHost = std::move(actualHost);
        verifiedBytes = checkedBytes;
        actualSha256Hex = std::move(checkedShaHex);
        break;
    }

    if (!verified) {
        reportStage(SetupStage::Failed, L"", versionW, 0, 0, 0.0, totalAttempts, totalAttempts);
        SetupErrorCode finalErr = SetupErrorCode::DownloadFailedAllMirrors;
        if (lastMirrorError == SetupErrorCode::Sha256Mismatch) {
            finalErr = SetupErrorCode::Sha256Mismatch;
        } else if (allMirrorsTooLargeOrEmpty && lastMirrorError == SetupErrorCode::InstallerTooLargeOrEmpty) {
            finalErr = SetupErrorCode::InstallerTooLargeOrEmpty;
        } else if (totalAttempts == 1u) {
            finalErr = lastMirrorError;
        }
        std::wstring detailZh = (totalAttempts > 1u && finalErr == SetupErrorCode::DownloadFailedAllMirrors)
            ? (L"所有下载镜像均失败（共尝试 " + std::to_wstring(totalAttempts) + L" 个）：" + lastMirrorZh)
            : lastMirrorZh;
        std::wstring detailEn = (totalAttempts > 1u && finalErr == SetupErrorCode::DownloadFailedAllMirrors)
            ? (L"All download mirrors failed (" + std::to_wstring(totalAttempts) + L" attempted): " + lastMirrorEn)
            : lastMirrorEn;
        SetupResult fail = MakeFailure(finalErr, std::move(detailZh), std::move(detailEn));
        fail.version = versionW;
        return fail;
    }

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST
    if (config.dryRun) {
        execLockHandle.Reset();
        runDirGuard.CleanupNow();
        reportStage(SetupStage::Completed, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        SetupResult ok{};
        ok.success = true;
        ok.cancelled = false;
        ok.errorCode = SetupErrorCode::None;
        ok.version = versionW;
        ok.sourceUrl = succeededSourceUrl;
        ok.fileBytes = verifiedBytes;
        ok.sha256Hex = actualSha256Hex;
        ok.errorDetailZh = L"自测校验通过（dry-run）。";
        ok.errorDetailEn = L"Self-test verification succeeded (dry-run).";
        return ok;
    }
#endif

    // Atomic state transition: once Launching starts, Cancel() becomes a no-op.
    if (!cancel.TryBeginLaunching()) {
        execLockHandle.Reset();
        reportStage(SetupStage::Cancelled, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        return MakeCancelled();
    }

    reportStage(SetupStage::Launching, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
    if (cancel.IsCancelled()) {
        execLockHandle.Reset();
        reportStage(SetupStage::Cancelled, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        return MakeCancelled();
    }

    ComInitGuard comGuard;
    SHELLEXECUTEINFOW sei{};
    sei.cbSize = sizeof(sei);
    sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    sei.hwnd = nullptr;
    sei.lpVerb = L"open";
    sei.lpFile = verifiedFinalPath.c_str();
    sei.lpParameters = nullptr;
    sei.lpDirectory = runDirGuard.path.c_str();
    sei.nShow = SW_SHOWNORMAL;

    if (!ShellExecuteExW(&sei)) {
        DWORD launchErr = GetLastError();
        execLockHandle.Reset();
        reportStage(SetupStage::Failed, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        std::wstring zh;
        std::wstring en;
        if (launchErr == ERROR_CANCELLED) {
            zh = L"管理员权限确认（UAC）已取消，未能启动安装向导。";
            en = L"Administrator elevation prompt (UAC) was cancelled; the installer was not started.";
        } else if (launchErr == 4551u) {
            zh = L"安装包被 Windows 智能应用控制或应用程序控制策略拦截（错误 4551），请检查系统安全设置或前往官方发布页手动下载离线安装包。";
            en = L"Windows Smart App Control or application control policy blocked the installer (error 4551). Check system security settings or download the offline installer from the official releases page.";
        } else if (launchErr == 225u || launchErr == 226u || launchErr == 5u || launchErr == 1260u) {
            zh = L"启动安装包被安全软件、Windows Defender 或系统策略拦截（Win32=" + std::to_wstring(launchErr) +
                 L"），请检查安全拦截记录后重试，或前往官方发布页手动下载离线安装包。";
            en = L"Launching the installer was blocked by antivirus, Windows Defender, or system policy (Win32=" +
                 std::to_wstring(launchErr) +
                 L"). Review security alerts and retry, or download the offline installer from the official releases page.";
        } else {
            zh = L"无法启动安装向导（Win32=" + std::to_wstring(launchErr) + L"）。";
            en = L"Failed to launch the verified installer (Win32=" + std::to_wstring(launchErr) + L").";
        }
        SetupResult fail = MakeFailure(SetupErrorCode::LaunchFailed, std::move(zh), std::move(en));
        fail.version = versionW;
        fail.sourceUrl = succeededSourceUrl;
        fail.fileBytes = verifiedBytes;
        fail.sha256Hex = actualSha256Hex;
        return fail;
    }

    // Release our pure read lock now that ShellExecuteExW has created or failed to create the process.
    execLockHandle.Reset();

    if (sei.hProcess == nullptr || sei.hProcess == INVALID_HANDLE_VALUE) {
        reportStage(SetupStage::Failed, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        SetupResult fail = MakeFailure(
            SetupErrorCode::LaunchFailed,
            L"启动安装向导未返回有效的进程句柄。",
            L"ShellExecuteExW did not return a valid installer process handle.");
        fail.version = versionW;
        fail.sourceUrl = succeededSourceUrl;
        fail.fileBytes = verifiedBytes;
        fail.sha256Hex = actualSha256Hex;
        return fail;
    }

    Handle installerProcess(sei.hProcess);

    // Notify GUI immediately after launching so it can hide the bootstrapper window before waiting
    if (onLaunched) {
        onLaunched(versionW);
    }

    HANDLE waitHandles[1] = { installerProcess.value };
    bool exitedCleanly = false;
    DWORD lastWaitErr = ERROR_SUCCESS;
    for (;;) {
        DWORD waitStatus = MsgWaitForMultipleObjects(1u, waitHandles, FALSE, INFINITE, QS_ALLINPUT);
        if (waitStatus == WAIT_OBJECT_0) {
            exitedCleanly = true;
            break;
        }
        if (waitStatus == WAIT_OBJECT_0 + 1u) {
            MSG msg{};
            while (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            continue;
        }
        lastWaitErr = (waitStatus == WAIT_FAILED) ? GetLastError() : waitStatus;
        break;
    }

    if (!exitedCleanly) {
        installerProcess.Reset();
        runDirGuard.CleanupNow();
        reportStage(SetupStage::Failed, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        SetupResult fail = MakeFailure(
            SetupErrorCode::LaunchFailed,
            L"等待安装向导退出时发生异常（Win32=" + std::to_wstring(lastWaitErr) + L"）。",
            L"Failed while waiting for installer process exit (Win32=" + std::to_wstring(lastWaitErr) + L").");
        fail.version = versionW;
        fail.sourceUrl = succeededSourceUrl;
        fail.fileBytes = verifiedBytes;
        fail.sha256Hex = actualSha256Hex;
        return fail;
    }

    DWORD exitCode = 0;
    if (!GetExitCodeProcess(installerProcess.value, &exitCode)) {
        DWORD err = GetLastError();
        installerProcess.Reset();
        runDirGuard.CleanupNow();
        reportStage(SetupStage::Failed, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
        SetupResult fail = MakeFailure(
            SetupErrorCode::LaunchFailed,
            L"无法读取安装向导退出码（Win32=" + std::to_wstring(err) + L"）。",
            L"Failed to query installer process exit code (Win32=" + std::to_wstring(err) + L").");
        fail.version = versionW;
        fail.sourceUrl = succeededSourceUrl;
        fail.fileBytes = verifiedBytes;
        fail.sha256Hex = actualSha256Hex;
        return fail;
    }
    installerProcess.Reset();

    SetupResult result{};
    result.success = true;
    result.cancelled = false;
    result.errorCode = SetupErrorCode::None;
    result.version = versionW;
    result.sourceUrl = succeededSourceUrl;
    result.launchedFilePath = verifiedFinalPath;
    result.fileBytes = verifiedBytes;
    result.sha256Hex = actualSha256Hex;
    result.installerExitCode = exitCode;
    result.hasInstallerExitCode = true;

    runDirGuard.CleanupNow();
    reportStage(SetupStage::Completed, succeededMirrorHost, versionW, verifiedBytes, verifiedBytes, 0.0, 1, totalAttempts);
    return result;
}

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST

// ============================================================================
// Selftest-Only Helpers (Physically Excluded From Production Binaries)
// ============================================================================

const char* SetupErrorCodeName(SetupErrorCode code) noexcept {
    switch (code) {
    case SetupErrorCode::None: return "None";
    case SetupErrorCode::Cancelled: return "Cancelled";
    case SetupErrorCode::PinnedCertInvalid: return "PinnedCertInvalid";
    case SetupErrorCode::NetworkError: return "NetworkError";
    case SetupErrorCode::HttpError: return "HttpError";
    case SetupErrorCode::UnsafeUrlOrRedirect: return "UnsafeUrlOrRedirect";
    case SetupErrorCode::ManifestInvalidOrTooLarge: return "ManifestInvalidOrTooLarge";
    case SetupErrorCode::ManifestSignatureInvalid: return "ManifestSignatureInvalid";
    case SetupErrorCode::ManifestExpired: return "ManifestExpired";
    case SetupErrorCode::InstallerTooLargeOrEmpty: return "InstallerTooLargeOrEmpty";
    case SetupErrorCode::DownloadFailedAllMirrors: return "DownloadFailedAllMirrors";
    case SetupErrorCode::Sha256Mismatch: return "Sha256Mismatch";
    case SetupErrorCode::AuthenticodeInvalid: return "AuthenticodeInvalid";
    case SetupErrorCode::UnsafeLocalPath: return "UnsafeLocalPath";
    case SetupErrorCode::LaunchFailed: return "LaunchFailed";
    case SetupErrorCode::InternalError: return "InternalError";
    default: return "InternalError";
    }
}

std::string EscapeJsonString(const std::string& input) {
    static constexpr char kHex[] = "0123456789abcdef";
    std::string out;
    out.reserve(input.size() + 8u);
    for (char rawCh : input) {
        unsigned char c = static_cast<unsigned char>(rawCh);
        switch (c) {
        case '"': out += "\\\""; break;
        case '\\': out += "\\\\"; break;
        case '\b': out += "\\b"; break;
        case '\f': out += "\\f"; break;
        case '\n': out += "\\n"; break;
        case '\r': out += "\\r"; break;
        case '\t': out += "\\t"; break;
        default:
            if (c < 0x20u) {
                out += "\\u00";
                out.push_back(kHex[(c >> 4u) & 0x0Fu]);
                out.push_back(kHex[c & 0x0Fu]);
            } else {
                out.push_back(static_cast<char>(c));
            }
            break;
        }
    }
    return out;
}

bool LoadCustomCertDerFile(const std::wstring& certPath, TrustedSigningKey& outKey) {
    Handle file(CreateFileW(
        FileSystemPath(certPath).c_str(),
        GENERIC_READ,
        FILE_SHARE_READ,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN,
        nullptr));
    if (!file.Valid() || !VerifyOpenHandleNotRedirected(file.value, /*expectDirectory=*/false)) {
        return false;
    }
    LARGE_INTEGER fileSize{};
    if (!GetFileSizeEx(file.value, &fileSize) ||
        fileSize.QuadPart <= 0 ||
        static_cast<uint64_t>(fileSize.QuadPart) > kMaxCertDerBytes) {
        return false;
    }
    std::vector<uint8_t> der(static_cast<size_t>(fileSize.QuadPart));
    DWORD read = 0;
    if (!ReadFile(file.value, der.data(), static_cast<DWORD>(der.size()), &read, nullptr) ||
        read != static_cast<DWORD>(der.size())) {
        return false;
    }
    std::array<uint8_t, 20> sha1{};
    if (!ComputeSha1(der.data(), der.size(), sha1)) {
        return false;
    }
    if (!ImportRsaPublicKeyFromCertDer(der.data(), der.size(), outKey)) {
        return false;
    }
    outKey.expectedCertSha1 = sha1;
    outKey.expectedKeyId = ToUpperHex(sha1.data(), sha1.size());
    return true;
}

void WriteStdoutUtf8(const std::string& text) {
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    if (out == nullptr || out == INVALID_HANDLE_VALUE) {
        return;
    }
    size_t offset = 0;
    while (offset < text.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(text.size() - offset, 65536u));
        DWORD written = 0;
        if (!WriteFile(out, text.data() + offset, chunk, &written, nullptr) || written == 0) {
            break;
        }
        offset += static_cast<size_t>(written);
    }
}

void WriteOutputJsonFile(const std::wstring& path, const std::string& text) {
    if (path.empty()) {
        return;
    }
    Handle file(CreateFileW(
        FileSystemPath(path).c_str(),
        GENERIC_WRITE,
        FILE_SHARE_READ,
        nullptr,
        CREATE_ALWAYS,
        FILE_ATTRIBUTE_NORMAL,
        nullptr));
    if (!file.Valid()) {
        return;
    }
    size_t offset = 0;
    while (offset < text.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(text.size() - offset, 65536u));
        DWORD written = 0;
        if (!WriteFile(file.value, text.data() + offset, chunk, &written, nullptr) || written == 0) {
            break;
        }
        offset += static_cast<size_t>(written);
    }
}

std::string SerializeSelfTestResultJson(const SetupResult& result, bool tempCleanedUp) {
    std::string versionUtf8;
    std::string sourceUrlUtf8;
    std::string msgEnUtf8;
    std::string msgZhUtf8;
    WideToUtf8(result.version, versionUtf8);
    WideToUtf8(result.sourceUrl, sourceUrlUtf8);
    WideToUtf8(result.errorDetailEn.empty() && result.success ? std::wstring(L"OK") : result.errorDetailEn, msgEnUtf8);
    WideToUtf8(result.errorDetailZh.empty() && result.success ? std::wstring(L"成功") : result.errorDetailZh, msgZhUtf8);

    std::ostringstream oss;
    oss << "{\"ok\":" << (result.success ? "true" : "false")
        << ",\"errorCode\":" << static_cast<int>(result.errorCode)
        << ",\"errorCodeName\":\"" << SetupErrorCodeName(result.errorCode) << "\""
        << ",\"version\":\"" << EscapeJsonString(versionUtf8) << "\""
        << ",\"sourceUrl\":\"" << EscapeJsonString(sourceUrlUtf8) << "\""
        << ",\"fileBytes\":" << result.fileBytes
        << ",\"sha256Hex\":\"" << EscapeJsonString(result.sha256Hex) << "\""
        << ",\"tempCleanedUp\":" << (tempCleanedUp ? "true" : "false")
        << ",\"messageEn\":\"" << EscapeJsonString(msgEnUtf8) << "\""
        << ",\"messageZh\":\"" << EscapeJsonString(msgZhUtf8) << "\"}\n";
    return oss.str();
}

#endif // STEAMSENTINEL_ONLINESETUP_SELFTEST

} // namespace

// ============================================================================
// Public API Entry Points
// ============================================================================

SetupResult RunOnlineSetupFlow(
    CancelToken& cancel,
    const ProgressCallback& onProgress,
    const std::function<void(const std::wstring& version)>& onLaunched,
    const ConfirmDownloadCallback& onConfirmDownload) {
    try {
        FlowConfig config{};
        config.manifestUrl = kDefaultManifestUrl;
        if (!LoadEmbeddedPinnedSigningKey(config.signingKey)) {
            if (onProgress) {
                ProgressUpdate failUpd{};
                failUpd.stage = SetupStage::Failed;
                onProgress(failUpd);
            }
            return MakeFailure(
                SetupErrorCode::PinnedCertInvalid,
                L"内置发布者证书自检失败，程序完整性可能已受损。",
                L"Embedded publisher certificate integrity check failed.");
        }
        return ExecuteOnlineSetupCore(config, cancel, onProgress, onLaunched, onConfirmDownload);
    } catch (const std::exception&) {
        if (onProgress) {
            ProgressUpdate failUpd{};
            failUpd.stage = SetupStage::Failed;
            onProgress(failUpd);
        }
        return MakeFailure(
            SetupErrorCode::InternalError,
            L"在线安装引导发生未预期内部错误。",
            L"An unexpected internal error occurred in the online setup flow.");
    } catch (...) {
        if (onProgress) {
            ProgressUpdate failUpd{};
            failUpd.stage = SetupStage::Failed;
            onProgress(failUpd);
        }
        return MakeFailure(
            SetupErrorCode::InternalError,
            L"在线安装引导发生未知内部错误。",
            L"An unknown internal error occurred in the online setup flow.");
    }
}

#ifdef STEAMSENTINEL_ONLINESETUP_SELFTEST

int RunSelfTestCli(int argc, wchar_t** argv) {
    std::wstring outputJsonPath;
    bool tempCleanedUp = true;
    auto emitAndReturn = [&](const SetupResult& res) -> int {
        std::string jsonLine = SerializeSelfTestResultJson(res, tempCleanedUp);
        WriteStdoutUtf8(jsonLine);
        if (!outputJsonPath.empty()) {
            WriteOutputJsonFile(outputJsonPath, jsonLine);
        }
        if (res.success) {
            return 0;
        }
        int code = static_cast<int>(res.errorCode);
        return code > 0 ? code : 1;
    };

    try {
        std::wstring manifestUrl = kDefaultManifestUrl;
        std::wstring certDerPath;
        bool dryRun = false;
        bool skipAuthenticode = false;
        bool allowHttpLoopback = false;
        bool declineConfirm = false;
        DWORD cancelAfterMs = 0;
        DWORD fastFallbackMs = 0;

        for (int i = 1; i < argc; ++i) {
            std::wstring arg = (argv[i] != nullptr) ? std::wstring(argv[i]) : std::wstring();
            if (arg == L"--selftest") {
                continue;
            }
            if (arg == L"--dry-run") {
                dryRun = true;
                continue;
            }
            if (arg == L"--skip-authenticode") {
                skipAuthenticode = true;
                continue;
            }
            if (arg == L"--allow-http-loopback") {
                allowHttpLoopback = true;
                continue;
            }
            if (arg == L"--decline-confirm") {
                declineConfirm = true;
                continue;
            }
            if (arg == L"--fast-fallback-ms") {
                if (i + 1 >= argc || argv[i + 1] == nullptr) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --fast-fallback-ms 缺少毫秒值。",
                        L"Missing value for --fast-fallback-ms."));
                }
                const std::wstring val = argv[++i];
                uint64_t parsedMs = 0;
                if (val.empty() || val.size() > 8u) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --fast-fallback-ms 数值无效。",
                        L"Invalid value for --fast-fallback-ms."));
                }
                for (wchar_t ch : val) {
                    if (ch < L'0' || ch > L'9') {
                        return emitAndReturn(MakeFailure(
                            SetupErrorCode::InternalError,
                            L"参数 --fast-fallback-ms 数值无效。",
                            L"Invalid value for --fast-fallback-ms."));
                    }
                    parsedMs = parsedMs * 10ULL + static_cast<uint64_t>(ch - L'0');
                }
                if (parsedMs < 100ULL || parsedMs > 30000ULL) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --fast-fallback-ms 超出范围（100..30000）。",
                        L"--fast-fallback-ms must be within 100..30000."));
                }
                fastFallbackMs = static_cast<DWORD>(parsedMs);
                continue;
            }
            if (arg == L"--cancel-after-ms") {
                if (i + 1 >= argc || argv[i + 1] == nullptr) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --cancel-after-ms 缺少毫秒值。",
                        L"Missing value for --cancel-after-ms."));
                }
                const std::wstring val = argv[++i];
                uint64_t parsedMs = 0;
                if (val.empty() || val.size() > 8u) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --cancel-after-ms 数值无效。",
                        L"Invalid value for --cancel-after-ms."));
                }
                for (wchar_t ch : val) {
                    if (ch < L'0' || ch > L'9') {
                        return emitAndReturn(MakeFailure(
                            SetupErrorCode::InternalError,
                            L"参数 --cancel-after-ms 数值无效。",
                            L"Invalid value for --cancel-after-ms."));
                    }
                    parsedMs = parsedMs * 10ULL + static_cast<uint64_t>(ch - L'0');
                }
                if (parsedMs < 1ULL || parsedMs > 60000ULL) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --cancel-after-ms 超出范围（1..60000）。",
                        L"--cancel-after-ms must be within 1..60000."));
                }
                cancelAfterMs = static_cast<DWORD>(parsedMs);
                continue;
            }
            if (arg == L"--manifest-url") {
                if (i + 1 >= argc || argv[i + 1] == nullptr) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --manifest-url 缺少值。",
                        L"Missing value for --manifest-url."));
                }
                manifestUrl = argv[++i];
                continue;
            }
            if (arg == L"--cert-der") {
                if (i + 1 >= argc || argv[i + 1] == nullptr) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --cert-der 缺少路径。",
                        L"Missing path for --cert-der."));
                }
                certDerPath = argv[++i];
                continue;
            }
            if (arg == L"--output-json") {
                if (i + 1 >= argc || argv[i + 1] == nullptr) {
                    return emitAndReturn(MakeFailure(
                        SetupErrorCode::InternalError,
                        L"参数 --output-json 缺少路径。",
                        L"Missing path for --output-json."));
                }
                outputJsonPath = argv[++i];
                continue;
            }
            return emitAndReturn(MakeFailure(
                SetupErrorCode::InternalError,
                L"未知自测命令行参数：" + arg,
                L"Unknown self-test CLI argument: " + arg));
        }

        if (skipAuthenticode && !dryRun) {
            return emitAndReturn(MakeFailure(
                SetupErrorCode::InternalError,
                L"--skip-authenticode 仅允许在 --dry-run 模式下使用。",
                L"--skip-authenticode is only permitted together with --dry-run."));
        }

        FlowConfig config{};
        config.manifestUrl = std::move(manifestUrl);
        if (fastFallbackMs > 0u) {
            config.fastFallback.connectTimeoutMs = static_cast<int>(fastFallbackMs);
            config.fastFallback.headerDeadlineMs = static_cast<ULONGLONG>(fastFallbackMs);
            config.fastFallback.readTimeoutMs = static_cast<int>(fastFallbackMs);
            config.fastFallback.minSpeedGraceMs = static_cast<ULONGLONG>(fastFallbackMs);
        }
        config.dryRun = dryRun;
        config.skipAuthenticode = skipAuthenticode;
        config.allowHttpLoopback = allowHttpLoopback;
        config.outTempCleanedUp = &tempCleanedUp;

        bool keyOk = certDerPath.empty()
            ? LoadEmbeddedPinnedSigningKey(config.signingKey)
            : LoadCustomCertDerFile(certDerPath, config.signingKey);
        if (!keyOk) {
            return emitAndReturn(MakeFailure(
                SetupErrorCode::PinnedCertInvalid,
                L"无法加载或校验签名公钥证书。",
                L"Failed to load or validate the signing public key certificate."));
        }

        CancelToken cancel;
        struct CancelTimerContext {
            CancelToken* token = nullptr;
            HANDLE stopEvent = nullptr;
            DWORD delayMs = 0;
            static DWORD WINAPI Run(LPVOID param) {
                auto* ctx = static_cast<CancelTimerContext*>(param);
                if (ctx != nullptr && ctx->stopEvent != nullptr && ctx->token != nullptr) {
                    if (WaitForSingleObject(ctx->stopEvent, ctx->delayMs) == WAIT_TIMEOUT) {
                        ctx->token->Cancel();
                    }
                }
                return 0;
            }
        };

        // Declared after `cancel` so stack unwinding (normal return or exception) always signals
        // stopEvent and joins the timer thread BEFORE `ctx`, `stopEvent`, or `cancel` are destroyed.
        struct CancelTimerGuard {
            Handle stopEvent;
            Handle thread;
            CancelTimerContext ctx{};

            CancelTimerGuard() = default;
            CancelTimerGuard(const CancelTimerGuard&) = delete;
            CancelTimerGuard& operator=(const CancelTimerGuard&) = delete;

            ~CancelTimerGuard() {
                StopAndJoin();
            }

            void StopAndJoin() noexcept {
                if (stopEvent.Valid()) {
                    SetEvent(stopEvent.value);
                }
                if (thread.Valid()) {
                    WaitForSingleObject(thread.value, INFINITE);
                    thread.Reset();
                }
                stopEvent.Reset();
            }
        };

        CancelTimerGuard cancelTimer;
        if (cancelAfterMs > 0u) {
            cancelTimer.stopEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
            if (!cancelTimer.stopEvent.Valid()) {
                return emitAndReturn(MakeFailure(
                    SetupErrorCode::InternalError,
                    L"无法创建自测取消定时器事件。",
                    L"Failed to create cancel timer stop event."));
            }
            cancelTimer.ctx.token = &cancel;
            cancelTimer.ctx.stopEvent = cancelTimer.stopEvent.value;
            cancelTimer.ctx.delayMs = cancelAfterMs;
            cancelTimer.thread.Reset(CreateThread(nullptr, 0, &CancelTimerContext::Run, &cancelTimer.ctx, 0, nullptr));
            if (!cancelTimer.thread.Valid()) {
                return emitAndReturn(MakeFailure(
                    SetupErrorCode::InternalError,
                    L"无法创建自测取消定时器线程。",
                    L"Failed to create cancel timer thread."));
            }
        }

        bool confirmCallbackInvoked = false;
        bool confirmMetadataValid = false;
        ConfirmDownloadCallback confirmCb;
        if (declineConfirm) {
            confirmCb = [&](const DownloadConfirmationInfo& info) -> bool {
                confirmCallbackInvoked = true;
                confirmMetadataValid =
                    !info.version.empty() &&
                    !info.primaryMirrorHost.empty() &&
                    info.mirrorCount >= 1u;
                return false;
            };
        }

        SetupResult result = ExecuteOnlineSetupCore(config, cancel, nullptr, nullptr, confirmCb);
        cancelTimer.StopAndJoin();
        if (declineConfirm && result.errorCode == SetupErrorCode::Cancelled &&
            (!confirmCallbackInvoked || !confirmMetadataValid)) {
            return emitAndReturn(MakeFailure(
                SetupErrorCode::InternalError,
                L"确认回调未被触发或版本来源信息缺失。",
                L"Confirmation callback was not invoked or lacked required metadata."));
        }
        return emitAndReturn(result);
    } catch (...) {
        return emitAndReturn(MakeFailure(
            SetupErrorCode::InternalError,
            L"自测执行期间发生未预期内部错误。",
            L"Unexpected internal error during self-test execution."));
    }
}

#endif // STEAMSENTINEL_ONLINESETUP_SELFTEST

} // namespace SteamSentinel::OnlineSetup
