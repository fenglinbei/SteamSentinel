using System.Buffers;
using System.Globalization;
using System.Net;
using System.Net.Http;
using System.Runtime.ExceptionServices;
using System.Security;
using System.Security.Cryptography;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Services;

/// <summary>联网检查更新的最终状态。</summary>
public enum UpdateCheckStatus
{
    /// <summary>因处于离线模式且非手动触发而跳过。</summary>
    SkippedOfflineMode = 0,

    /// <summary>当前规则库与客户端均已是最新版本。</summary>
    UpToDate = 1,

    /// <summary>已自动验签并热更新签名规则库。</summary>
    RulesUpdated = 2,

    /// <summary>检测到新版本客户端安装包可供下载。</summary>
    AppUpdateAvailable = 3,

    /// <summary>已热更新签名规则库，同时检测到新版本客户端。</summary>
    RulesUpdatedAndAppAvailable = 4
}

/// <summary>单次联网更新检查的结果摘要。</summary>
public sealed record UpdateCheckResult(
    UpdateCheckStatus Status,
    bool Skipped,
    string CurrentRuleVersion,
    string? RemoteRuleVersion,
    bool RulesUpdated,
    string CurrentAppVersion,
    string? LatestAppVersion,
    bool AppUpdateAvailable,
    bool BelowMinimumSupportedAppVersion,
    IReadOnlyList<string> AppDownloadUrls,
    string? AppInstallerSha256,
    string? ReleaseNotesZh,
    string? ReleaseNotesEn,
    RemoteUpdateManifest? Manifest,
    DateTimeOffset CheckedAtUtc,
    string SummaryMessage);

/// <summary>已通过 SHA-256 与离线 Authenticode 双重校验的安全安装包落地结果。</summary>
public sealed record VerifiedInstallerDownload(
    string FilePath,
    string SourceUrl,
    long FileSizeBytes,
    string Sha256,
    SignatureResult Signature);

/// <summary>
/// 客户端在线规则热更新与客户端更新验签下载服务。
/// 生产环境采用无 Cookie、不带任何机器指纹的单向 SocketsHttpHandler 请求。
/// </summary>
internal sealed class OnlineUpdateService : IDisposable
{
    /// <summary>远程更新清单与规则包允许的最大字节上限（4 MiB）。</summary>
    internal const int MaximumManifestBytes = 4 * 1024 * 1024;

    /// <summary>远程签名规则包允许的最大字节上限（4 MiB）。</summary>
    internal const int MaximumRulePackageBytes = RulePackageManager.MaximumPackageBytes;

    /// <summary>客户端安装包允许的最大字节上限（256 MiB）。</summary>
    internal const long MaximumInstallerBytes = 256L * 1024 * 1024;

    /// <summary>清单与规则包拉取超时时间（15 秒）。</summary>
    internal static readonly TimeSpan MetadataRequestTimeout = TimeSpan.FromSeconds(15);

    /// <summary>安装包流式下载最大超时时间（10 分钟）。</summary>
    internal static readonly TimeSpan InstallerDownloadTimeout = TimeSpan.FromMinutes(10);

    private readonly SocketsHttpHandler? _ownedHandler;
    private readonly HttpClient _httpClient;
    private readonly string? _userRulesDirectory;
    private readonly string? _machineRulesDirectory;
    private readonly IRuleWatermarkStore? _watermarkStore;
    private readonly RSA? _ruleSigningPublicKey;
    private readonly Func<DateTimeOffset> _clock;
    private readonly Func<string, SafeFileHandle?, SignatureResult> _installerSignatureVerifier;
    private readonly string? _currentAppVersionOverride;
    private readonly string? _tempDirectoryOverride;
    private readonly string _pinnedInstallerThumbprint;
    private Uri? _lastServiceBaseUri;
    private bool _lastServiceAllowLoopbackHttp;
    private bool _disposed;

    /// <summary>构造在线更新服务（支持注入测试消息处理器、隔离规则目录、水位线、测试签名公钥与固定安装器证书指纹）。</summary>
    internal OnlineUpdateService(
        HttpMessageHandler? httpMessageHandler = null,
        string? rulesDirectory = null,
        IRuleWatermarkStore? watermarkStore = null,
        RSA? ruleSigningPublicKey = null,
        Func<DateTimeOffset>? clock = null,
        Func<string, SafeFileHandle?, SignatureResult>? installerSignatureVerifier = null,
        string? currentAppVersionOverride = null,
        string? machineRulesDirectory = null,
        string? tempDirectoryOverride = null,
        string? pinnedInstallerThumbprint = null)
    {
        if (httpMessageHandler is null)
        {
            _ownedHandler = new SocketsHttpHandler
            {
                UseCookies = false,
                AllowAutoRedirect = true,
                MaxAutomaticRedirections = 5,
                AutomaticDecompression = DecompressionMethods.GZip | DecompressionMethods.Deflate | DecompressionMethods.Brotli,
                PooledConnectionLifetime = TimeSpan.FromMinutes(2)
            };
            _httpClient = new HttpClient(_ownedHandler, disposeHandler: false);
        }
        else
        {
            _httpClient = new HttpClient(httpMessageHandler, disposeHandler: false);
        }

        _httpClient.Timeout = Timeout.InfiniteTimeSpan;
        _userRulesDirectory = rulesDirectory;
        _machineRulesDirectory = machineRulesDirectory;
        _watermarkStore = watermarkStore;
        _ruleSigningPublicKey = ruleSigningPublicKey;
        _clock = clock ?? (() => DateTimeOffset.UtcNow);
        _installerSignatureVerifier = installerSignatureVerifier ?? ((path, handle) => AuthenticodeVerifier.VerifyOffline(path, handle));
        _currentAppVersionOverride = currentAppVersionOverride;
        _tempDirectoryOverride = tempDirectoryOverride;
        _pinnedInstallerThumbprint = string.IsNullOrWhiteSpace(pinnedInstallerThumbprint)
            ? RulePackageManager.SigningKeyId
            : pinnedInstallerThumbprint.Trim();
    }

    /// <summary>按当前联网设置检查更新（离线模式下将直接返回跳过状态，不发起任何网络请求）。</summary>
    public Task<UpdateCheckResult> CheckForUpdatesAsync(
        NetworkSettings settings,
        CancellationToken cancellationToken = default) =>
        CheckForUpdatesAsync(settings, isManualCheck: false, cancellationToken);

    /// <summary>检查远程签名更新清单；支持显式手动检查在离线模式下按用户触发拉取清单。</summary>
    public async Task<UpdateCheckResult> CheckForUpdatesAsync(
        NetworkSettings settings,
        bool isManualCheck,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(settings);

        NetworkSettings normalized = NetworkSettingsStore.ValidateAndNormalize(settings);
        DateTimeOffset now = _clock();
        ActiveRuleSnapshot activeSnapshot = LoadCurrentRuleSnapshot(now);
        string currentRuleVersion = activeSnapshot.Metadata.Version;
        string currentAppVersion = string.IsNullOrWhiteSpace(_currentAppVersionOverride)
            ? ProductInfo.Version
            : _currentAppVersionOverride.Trim();

        if (normalized.UpdateMode == NetworkUpdateMode.OfflineManualOnly && !isManualCheck)
        {
            return new UpdateCheckResult(
                Status: UpdateCheckStatus.SkippedOfflineMode,
                Skipped: true,
                CurrentRuleVersion: currentRuleVersion,
                RemoteRuleVersion: null,
                RulesUpdated: false,
                CurrentAppVersion: currentAppVersion,
                LatestAppVersion: null,
                AppUpdateAvailable: false,
                BelowMinimumSupportedAppVersion: false,
                AppDownloadUrls: [],
                AppInstallerSha256: null,
                ReleaseNotesZh: null,
                ReleaseNotesEn: null,
                Manifest: null,
                CheckedAtUtc: now,
                SummaryMessage: DisplayText.Get("V050.Update.SkippedOffline"));
        }

        _ = NetworkSettingsStore.TryNormalizeServiceBaseUrl(normalized.ServiceBaseUrl, out string baseUrlText, out bool isLoopbackHttp);
        Uri baseUri = NetworkSettingsStore.BuildBaseServiceUri(baseUrlText);
        _lastServiceBaseUri = baseUri;
        _lastServiceAllowLoopbackHttp = isLoopbackHttp;

        Uri manifestUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
            baseUri,
            "v1/updates/manifest.sjson",
            allowLoopbackHttp: isLoopbackHttp);

        byte[] manifestBytes = await FetchBoundedBytesAsync(
            manifestUri,
            MaximumManifestBytes,
            MetadataRequestTimeout,
            "V050.Update.ManifestFetchFailed",
            "V050.Update.ManifestTooLarge",
            MaximumManifestBytes / (1024 * 1024),
            cancellationToken).ConfigureAwait(false);

        RemoteUpdateManifest manifest = _ruleSigningPublicKey is null
            ? RulePackageManager.VerifyRemoteUpdateManifest(manifestBytes, now)
            : RulePackageManager.VerifyRemoteUpdateManifest(manifestBytes, _ruleSigningPublicKey, now);

        // 安全解析规则包地址（支持相对路径按 BaseUrl 解析，并强制校验为 HTTPS 或测试回环 HTTP）。
        Uri rulePackageUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
            baseUri,
            manifest.RulePackageUrl,
            allowLoopbackHttp: isLoopbackHttp);

        bool rulesUpdated = false;
        string effectiveRuleVersion = currentRuleVersion;

        if (CompareRuleVersions(manifest.LatestRuleVersion, currentRuleVersion) > 0)
        {
            byte[] rulePackageBytes = await FetchBoundedBytesAsync(
                rulePackageUri,
                MaximumRulePackageBytes,
                MetadataRequestTimeout,
                "V050.Update.RulePackageFetchFailed",
                "V050.Update.RulePackageTooLarge",
                MaximumRulePackageBytes / (1024 * 1024),
                cancellationToken).ConfigureAwait(false);

            string actualRuleSha256 = Convert.ToHexString(SHA256.HashData(rulePackageBytes));
            if (!actualRuleSha256.Equals(manifest.RulePackageSha256, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException(
                    DisplayText.Format("V050.Update.RulePackageHashMismatch", manifest.LatestRuleVersion));
            }

            ActiveRuleSnapshot imported = await ImportVerifiedRulePackageAsync(
                rulePackageBytes,
                now,
                cancellationToken).ConfigureAwait(false);

            effectiveRuleVersion = imported.Metadata.Version;
            rulesUpdated = true;
        }

        bool appUpdateAvailable = CompareAppVersions(manifest.LatestAppVersion, currentAppVersion) > 0;
        bool belowMinimumApp = CompareAppVersions(currentAppVersion, manifest.MinimumSupportedAppVersion) < 0;

        UpdateCheckStatus status = (rulesUpdated, appUpdateAvailable) switch
        {
            (true, true) => UpdateCheckStatus.RulesUpdatedAndAppAvailable,
            (true, false) => UpdateCheckStatus.RulesUpdated,
            (false, true) => UpdateCheckStatus.AppUpdateAvailable,
            _ => UpdateCheckStatus.UpToDate
        };

        string summary = status switch
        {
            UpdateCheckStatus.RulesUpdatedAndAppAvailable => DisplayText.Format(
                "V050.Update.RulesUpdatedAndAppAvailable",
                effectiveRuleVersion,
                manifest.LatestAppVersion),
            UpdateCheckStatus.RulesUpdated => DisplayText.Format(
                "V050.Update.RulesUpdated",
                currentRuleVersion,
                effectiveRuleVersion),
            UpdateCheckStatus.AppUpdateAvailable => DisplayText.Format(
                "V050.Update.AppAvailable",
                manifest.LatestAppVersion,
                currentAppVersion),
            _ => DisplayText.Format(
                "V050.Update.UpToDate",
                effectiveRuleVersion,
                currentAppVersion)
        };

        return new UpdateCheckResult(
            Status: status,
            Skipped: false,
            CurrentRuleVersion: effectiveRuleVersion,
            RemoteRuleVersion: manifest.LatestRuleVersion,
            RulesUpdated: rulesUpdated,
            CurrentAppVersion: currentAppVersion,
            LatestAppVersion: manifest.LatestAppVersion,
            AppUpdateAvailable: appUpdateAvailable,
            BelowMinimumSupportedAppVersion: belowMinimumApp,
            AppDownloadUrls: manifest.AppDownloadUrls.ToArray(),
            AppInstallerSha256: manifest.AppInstallerSha256,
            ReleaseNotesZh: manifest.ReleaseNotesZh,
            ReleaseNotesEn: manifest.ReleaseNotesEn,
            Manifest: manifest,
            CheckedAtUtc: now,
            SummaryMessage: summary);
    }

    /// <summary>
    /// 依次尝试从清单中的镜像地址下载客户端安装器至安全临时文件，
    /// 强制校验 SHA-256 与离线 Authenticode 数字签名；任一失败立即物理删除临时文件并抛出异常。
    /// </summary>
    public Task<VerifiedInstallerDownload> DownloadVerifiedInstallerAsync(
        RemoteUpdateManifest manifest,
        string destinationDirectory,
        IProgress<double>? progress = null,
        CancellationToken cancellationToken = default) =>
        DownloadVerifiedInstallerAsync(
            manifest,
            destinationDirectory,
            progress,
            signatureVerifier: null,
            cancellationToken);

    /// <summary>
    /// 下载并强校验客户端安装器（支持注入测试签名校验委托以验证篡改或无效签名拦截逻辑）。
    /// </summary>
    public async Task<VerifiedInstallerDownload> DownloadVerifiedInstallerAsync(
        RemoteUpdateManifest manifest,
        string destinationDirectory,
        IProgress<double>? progress,
        Func<string, SafeFileHandle?, SignatureResult>? signatureVerifier,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(manifest);

        if (manifest.AppDownloadUrls is null || manifest.AppDownloadUrls.Count == 0)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Update.InstallerNoUrls"));
        }

        if (!Validation.IsHexSha256(manifest.AppInstallerSha256))
        {
            throw new InvalidDataException(DisplayText.Get("V050.Update.InstallerHashMismatch"));
        }

        string safeDestDir = NetworkSettingsStore.EnsureSafeLocalDirectory(destinationDirectory);
        string safeFileName = BuildSafeInstallerFileName(manifest.LatestAppVersion);
        string finalFilePath = Path.Combine(safeDestDir, safeFileName);
        string tempFilePath = Path.Combine(safeDestDir, $".installer-{Guid.NewGuid():N}.tmp");

        Func<string, SafeFileHandle?, SignatureResult> effectiveVerifier =
            signatureVerifier ?? _installerSignatureVerifier;

        bool committed = false;
        try
        {
            (string sourceUrl, long fileSizeBytes) = await DownloadInstallerWithFallbackAsync(
                manifest.AppDownloadUrls,
                tempFilePath,
                progress,
                cancellationToken).ConfigureAwait(false);

            string actualSha256;
            SignatureResult signatureResult;

            // 以只读独占共享锁重新打开已下载临时文件，确保 SHA-256 与 Authenticode 校验之间不存在 TOCTOU 窗口。
            await using (FileStream verifyStream = new(
                tempFilePath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read,
                bufferSize: 4096,
                FileOptions.SequentialScan))
            {
                FileScopeSafety.ValidateHandlePath(verifyStream.SafeFileHandle, tempFilePath, directory: false);

                actualSha256 = await Hashing.Sha256StreamAsync(
                    verifyStream,
                    cancellationToken,
                    maximumBytes: MaximumInstallerBytes).ConfigureAwait(false);

                if (!actualSha256.Equals(manifest.AppInstallerSha256, StringComparison.OrdinalIgnoreCase))
                {
                    throw new InvalidDataException(DisplayText.Get("V050.Update.InstallerHashMismatch"));
                }

                verifyStream.Position = 0;
                signatureResult = effectiveVerifier(tempFilePath, verifyStream.SafeFileHandle);
                if (!IsTrustedInstallerSignature(signatureResult))
                {
                    throw new SecurityException(
                        DisplayText.Format("V050.Update.InstallerSignatureInvalid", signatureResult.Status));
                }
            }

            if (Validation.IsRedirectingReparsePoint(finalFilePath))
            {
                throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", finalFilePath));
            }

            File.Move(tempFilePath, finalFilePath, overwrite: true);
            committed = true;
            progress?.Report(1.0);

            return new VerifiedInstallerDownload(
                finalFilePath,
                sourceUrl,
                fileSizeBytes,
                actualSha256,
                signatureResult);
        }
        finally
        {
            if (!committed)
            {
                TryDeleteFile(tempFilePath);
            }
        }
    }

    public void Dispose()
    {
        if (_disposed)
        {
            return;
        }

        _disposed = true;
        _httpClient.Dispose();
        _ownedHandler?.Dispose();
    }

    private ActiveRuleSnapshot LoadCurrentRuleSnapshot(DateTimeOffset now)
    {
        if (_userRulesDirectory is null &&
            _machineRulesDirectory is null &&
            _watermarkStore is null &&
            _ruleSigningPublicKey is null)
        {
            return RulePackageManager.LoadActive();
        }

        string? machineDir = _machineRulesDirectory;
        string? userDir = _userRulesDirectory;
        if (machineDir is null && userDir is null)
        {
            machineDir = RulePackageManager.MachineDirectory;
            userDir = RulePackageManager.DefaultDirectory;
        }

        return RulePackageManager.LoadActive(
            machineDirectory: machineDir,
            userDirectory: userDir,
            watermarkStore: _watermarkStore,
            publicKey: _ruleSigningPublicKey,
            now: now);
    }

    private async Task<ActiveRuleSnapshot> ImportVerifiedRulePackageAsync(
        byte[] rulePackageBytes,
        DateTimeOffset now,
        CancellationToken cancellationToken)
    {
        string tempRoot = NetworkSettingsStore.EnsureSafeLocalDirectory(
            _tempDirectoryOverride ?? Path.Combine(AppPaths.TemporaryRoot, "RuleStaging"));
        string stagedPath = Path.Combine(tempRoot, $"staged-{Guid.NewGuid():N}.srules");

        try
        {
            await using (FileStream fs = new(
                stagedPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 16 * 1024,
                useAsync: true))
            {
                await fs.WriteAsync(rulePackageBytes, cancellationToken).ConfigureAwait(false);
                await fs.FlushAsync(cancellationToken).ConfigureAwait(false);
                fs.Flush(flushToDisk: true);
            }

            return RulePackageManager.Import(
                stagedPath,
                _userRulesDirectory,
                _watermarkStore,
                _ruleSigningPublicKey,
                now);
        }
        finally
        {
            TryDeleteFile(stagedPath);
        }
    }

    private async Task<byte[]> FetchBoundedBytesAsync(
        Uri requestUri,
        int maxBytes,
        TimeSpan timeout,
        string fetchFailedKey,
        string tooLargeKey,
        int tooLargeLimitMiB,
        CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(timeout);

        using HttpRequestMessage request = new(HttpMethod.Get, requestUri);
        using HttpResponseMessage response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            timeoutCts.Token).ConfigureAwait(false);

        if (response.RequestMessage?.RequestUri is Uri finalUri)
        {
            _ = NetworkSettingsStore.ValidateAndResolveRemoteUri(
                _lastServiceBaseUri,
                finalUri.AbsoluteUri,
                allowLoopbackHttp: requestUri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase));
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                DisplayText.Format(fetchFailedKey, (int)response.StatusCode),
                null,
                response.StatusCode);
        }

        if (response.Content.Headers.ContentLength is long declaredLength &&
            (declaredLength <= 0 || declaredLength > maxBytes))
        {
            throw new InvalidDataException(DisplayText.Format(tooLargeKey, tooLargeLimitMiB));
        }

        await using Stream stream = await response.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false);
        using MemoryStream memory = new();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(16 * 1024);
        long total = 0;

        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), timeoutCts.Token).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > maxBytes)
                {
                    throw new InvalidDataException(DisplayText.Format(tooLargeKey, tooLargeLimitMiB));
                }

                memory.Write(buffer, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }

        if (total == 0)
        {
            throw new InvalidDataException(DisplayText.Format(tooLargeKey, tooLargeLimitMiB));
        }

        return memory.ToArray();
    }

    private async Task<(string SourceUrl, long BytesWritten)> DownloadInstallerWithFallbackAsync(
        IReadOnlyList<string> rawUrls,
        string tempFilePath,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        Exception? lastFailure = null;
        int attempts = 0;

        foreach (string rawUrl in rawUrls)
        {
            cancellationToken.ThrowIfCancellationRequested();
            attempts++;

            Uri candidateUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
                _lastServiceBaseUri,
                rawUrl,
                allowLoopbackHttp: _lastServiceAllowLoopbackHttp || IsLoopbackRawUrl(rawUrl));

            try
            {
                long written = await DownloadSingleInstallerAsync(
                    candidateUri,
                    tempFilePath,
                    progress,
                    cancellationToken).ConfigureAwait(false);
                return (candidateUri.AbsoluteUri, written);
            }
            catch (SecurityException)
            {
                TryDeleteFile(tempFilePath);
                throw;
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                TryDeleteFile(tempFilePath);
                throw;
            }
            catch (Exception ex) when (ex is HttpRequestException or IOException or InvalidDataException or OperationCanceledException)
            {
                // 单镜像 0 字节、截断或临时传输异常时清理临时文件并允许回退至清单后续镜像
                TryDeleteFile(tempFilePath);
                lastFailure = ex;
            }
        }

        if (lastFailure is InvalidDataException invalidData)
        {
            ExceptionDispatchInfo.Capture(invalidData).Throw();
        }

        throw new HttpRequestException(
            DisplayText.Format("V050.Update.InstallerDownloadFailed", attempts, lastFailure?.Message ?? string.Empty),
            lastFailure);
    }

    private async Task<long> DownloadSingleInstallerAsync(
        Uri downloadUri,
        string tempFilePath,
        IProgress<double>? progress,
        CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(InstallerDownloadTimeout);

        using HttpRequestMessage request = new(HttpMethod.Get, downloadUri);
        using HttpResponseMessage response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            timeoutCts.Token).ConfigureAwait(false);

        if (response.RequestMessage?.RequestUri is Uri finalUri)
        {
            _ = NetworkSettingsStore.ValidateAndResolveRemoteUri(
                _lastServiceBaseUri,
                finalUri.AbsoluteUri,
                allowLoopbackHttp: downloadUri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase));
        }

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                $"HTTP {(int)response.StatusCode} ({response.ReasonPhrase})",
                null,
                response.StatusCode);
        }

        long? contentLength = response.Content.Headers.ContentLength;
        if (contentLength is long declared && (declared <= 0 || declared > MaximumInstallerBytes))
        {
            throw new InvalidDataException(
                DisplayText.Format("V050.Update.InstallerTooLarge", MaximumInstallerBytes / (1024 * 1024)));
        }

        await using Stream networkStream = await response.Content.ReadAsStreamAsync(timeoutCts.Token).ConfigureAwait(false);
        await using FileStream fileStream = new(
            tempFilePath,
            FileMode.CreateNew,
            FileAccess.Write,
            FileShare.None,
            bufferSize: 81920,
            useAsync: true);

        byte[] buffer = ArrayPool<byte>.Shared.Rent(81920);
        long totalBytes = 0;
        long lastReportedBytes = -1;
        long lastReportTickMs = Environment.TickCount64;
        progress?.Report(0.0);

        try
        {
            while (true)
            {
                int read = await networkStream.ReadAsync(buffer.AsMemory(0, buffer.Length), timeoutCts.Token)
                    .ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                totalBytes += read;
                if (totalBytes > MaximumInstallerBytes)
                {
                    throw new InvalidDataException(
                        DisplayText.Format("V050.Update.InstallerTooLarge", MaximumInstallerBytes / (1024 * 1024)));
                }

                await fileStream.WriteAsync(buffer.AsMemory(0, read), timeoutCts.Token).ConfigureAwait(false);

                long nowTick = Environment.TickCount64;
                if (contentLength is > 0 && (totalBytes - lastReportedBytes >= 65_536 || nowTick - lastReportTickMs >= 80))
                {
                    lastReportedBytes = totalBytes;
                    lastReportTickMs = nowTick;
                    progress?.Report(Math.Clamp((double)totalBytes / contentLength.Value, 0.0, 0.99));
                }
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }

        if (totalBytes == 0)
        {
            throw new InvalidDataException(
                DisplayText.Format("V050.Update.InstallerTooLarge", MaximumInstallerBytes / (1024 * 1024)));
        }

        await fileStream.FlushAsync(timeoutCts.Token).ConfigureAwait(false);
        fileStream.Flush(flushToDisk: true);
        return totalBytes;
    }

    private static bool IsLoopbackRawUrl(string? rawUrl) =>
        Uri.TryCreate(rawUrl?.Trim(), UriKind.Absolute, out Uri? uri) &&
        uri.Scheme.Equals(Uri.UriSchemeHttp, StringComparison.OrdinalIgnoreCase) &&
        NetworkSettingsStore.IsLoopbackHost(uri.Host);

    private static int CompareRuleVersions(string left, string right) =>
        ParseRuleVersion(left).CompareTo(ParseRuleVersion(right));

    private static Version ParseRuleVersion(string text)
    {
        if (string.IsNullOrWhiteSpace(text))
        {
            return new Version(0, 0, 0, 0);
        }

        string[] parts = text.Trim().Split('.');
        if (parts.Length != 4)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
        }

        int[] nums = new int[4];
        for (int i = 0; i < 4; i++)
        {
            if (parts[i].Length == 0 ||
                !parts[i].All(char.IsAsciiDigit) ||
                !int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out nums[i]))
            {
                throw new InvalidDataException(DisplayText.Get("V050.Network.InvalidSettingsFormat"));
            }
        }

        return new Version(nums[0], nums[1], nums[2], nums[3]);
    }

    private static int CompareAppVersions(string remoteVersionText, string currentVersionText)
    {
        if (!NetworkSettingsStore.TryParseAppVersion(remoteVersionText, out Version remote))
        {
            return 0;
        }

        if (!NetworkSettingsStore.TryParseAppVersion(currentVersionText, out Version current))
        {
            return 1;
        }

        int cmp = remote.CompareTo(current);
        if (cmp != 0)
        {
            return cmp;
        }

        // 若纯数字部分相同而本地带有预发行标签（如 0.5.0-preview），远端正式版视为更新版本。
        bool remoteIsPrerelease = remoteVersionText.Split('+')[0].Contains('-', StringComparison.Ordinal);
        bool currentIsPrerelease = currentVersionText.Split('+')[0].Contains('-', StringComparison.Ordinal);
        return (remoteIsPrerelease, currentIsPrerelease) switch
        {
            (false, true) => 1,
            (true, false) => -1,
            _ => 0
        };
    }

    private static string BuildSafeInstallerFileName(string latestAppVersion)
    {
        string sanitized = new(latestAppVersion
            .Where(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '-' or '_')
            .ToArray());
        if (string.IsNullOrWhiteSpace(sanitized))
        {
            sanitized = "update";
        }

        return $"SteamSentinel-Setup-{sanitized}.exe";
    }

    private bool IsTrustedInstallerSignature(SignatureResult signatureResult)
    {
        if (signatureResult.Status == SignatureStatus.Valid)
        {
            return true;
        }

        // 在全文件 SHA-256 与签名清单匹配的前提下，仅放行“仅因本地未安装根证书(0x800B0109)”且叶证书指纹精确匹配内置发布者指纹的安装包。
        return signatureResult.Status == SignatureStatus.Untrusted &&
               signatureResult.IsUntrustedRootOnly &&
               !string.IsNullOrWhiteSpace(signatureResult.SignerThumbprint) &&
               string.Equals(
                   signatureResult.SignerThumbprint.Trim(),
                   _pinnedInstallerThumbprint,
                   StringComparison.OrdinalIgnoreCase);
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            if (File.Exists(path))
            {
                File.Delete(path);
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            // 尽最大努力清理未通过校验的临时文件。
        }
    }
}
