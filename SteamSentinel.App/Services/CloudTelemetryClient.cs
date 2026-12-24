using System.Buffers;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Telemetry;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.App.Services;

/// <summary>L2 匿名脉冲事件类型。</summary>
public enum PulseEventKind
{
    /// <summary>无路径的扫描/运行故障原因码脉冲。</summary>
    Failure = 0,

    /// <summary>公开创意工坊高分未知启发式文件脉冲。</summary>
    WorkshopHeuristic = 1
}

/// <summary>L1 诊断工单本地脱敏预览结果，供用户在上传前完整核验即将外发的脱敏内容。</summary>
public sealed record DiagnosticTicketPreview(
    TelemetrySanitizedPackage Package,
    string PreviewJson,
    int RawJsonBytes,
    int CompressedBytes,
    bool Slimmed,
    int SlimmingTier,
    int FindingCount,
    int FoldedLowFindingCount,
    int DroppedFindingCount,
    int RedactedErrorLogCount,
    bool HasRemediationSection,
    string SummaryText);

/// <summary>L1 诊断工单成功上传后的回执与本地 SentTickets 留档信息。</summary>
public sealed record TicketSubmissionReceipt(
    string TicketCode,
    int ExpiresInDays,
    string LocalArchivePath,
    int CompressedBytes);

/// <summary>L2 加密疑似样本成功上传后的回执与本地脱敏元数据留档信息。</summary>
public sealed record SampleUploadReceipt(
    string TicketCode,
    string SampleCode,
    int StoredBytes,
    int ExpiresInDays,
    string LocalMetaArchivePath,
    int SampleCount,
    int TotalRawBytes,
    IReadOnlyList<SkippedSampleItem> SkippedItems);

/// <summary>L2 Opt-in 匿名脉冲载荷契约。</summary>
public sealed record PulseSubmissionPayload(
    PulseEventKind EventKind,
    string AppVersion,
    string OsBuild,
    string? ReasonCode = null,
    string? HResult = null,
    string? WorkshopAppId = null,
    string? WorkshopItemId = null,
    string? FileSha256 = null,
    IReadOnlyList<string>? RuleIds = null);

/// <summary>
/// 云端诊断工单（L1 脱敏预览 + MicroPow + SSDIAG1 上传 + 本地留档）与
/// 自愿匿名雷达（L2 Failure / 公开工坊高危启发式脉冲）客户端服务。
/// </summary>
internal sealed partial class CloudTelemetryClient : IDisposable
{
    /// <summary>未知启发式工坊文件参与 L2 脉冲上报的最低风险分数门槛。</summary>
    internal const int WorkshopHeuristicMinimumScore = 70;

    /// <summary>L1 挑战请求最大响应字节数（16 KiB）。</summary>
    internal const int MaximumChallengeResponseBytes = 16 * 1024;

    /// <summary>L1 工单提交回执最大响应字节数（64 KiB）。</summary>
    internal const int MaximumTicketResponseBytes = 64 * 1024;

    /// <summary>与 CloudHub 对齐的单次工单请求体上限（1 MiB）。</summary>
    internal const int MaximumTicketRequestBodyBytes = 1024 * 1024;

    /// <summary>L2 样本上传回执最大响应字节数（64 KiB）。</summary>
    internal const int MaximumSampleResponseBytes = 64 * 1024;

    /// <summary>与 CloudHub 对齐的单次加密样本信封请求体上限（16 MiB）。</summary>
    internal const int MaximumSampleRequestBodyBytes = SampleEnvelopeCrypto.MaximumEnvelopeBytes;

    /// <summary>L1 获取 PoW 挑战超时（15 秒）。</summary>
    internal static readonly TimeSpan ChallengeTimeout = TimeSpan.FromSeconds(15);

    /// <summary>L1 上传加密工单超时（30 秒）。</summary>
    internal static readonly TimeSpan TicketSubmitTimeout = TimeSpan.FromSeconds(30);

    /// <summary>L2 上传加密疑似样本超时（240 秒，低于 5 分钟挑战有效期）。</summary>
    internal static readonly TimeSpan SampleUploadTimeout = TimeSpan.FromSeconds(240);

    /// <summary>L2 匿名脉冲超时（5 秒，超时或异常一律静默返回 false）。</summary>
    internal static readonly TimeSpan PulseTimeout = TimeSpan.FromSeconds(5);

    private static readonly JsonSerializerOptions WireJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        PropertyNameCaseInsensitive = false,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false,
        MaxDepth = 16
    };

    private static readonly JsonSerializerOptions SampleMetaArchiveJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = true,
        MaxDepth = 16
    };

    private static readonly JsonSerializerOptions ResponseJsonOptions = new()
    {
        PropertyNameCaseInsensitive = true,
        MaxDepth = 8
    };

    private readonly SocketsHttpHandler? _ownedHandler;
    private readonly HttpClient _httpClient;
    private readonly string _sentTicketsDirectory;
    private readonly RSA? _diagnosticPublicKeyOverride;
    private readonly string? _diagnosticKeyIdOverride;
    private readonly string _appVersion;
    private readonly string _osBuild;
    private bool _disposed;

    [GeneratedRegex(@"^SS-[A-Z0-9]{4}-[A-Z0-9]{4}$", RegexOptions.CultureInvariant)]
    private static partial Regex TicketCodeRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._-]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeTokenRegex();

    [GeneratedRegex(@"^[0-9]{1,20}$", RegexOptions.CultureInvariant)]
    private static partial Regex DigitsOnlyRegex();

    /// <summary>默认本地已发送诊断工单留档目录（%LOCALAPPDATA%\SteamSentinel\SentTickets）。</summary>
    internal static string DefaultSentTicketsDirectory => Path.Combine(AppPaths.UserStateRoot, "SentTickets");

    /// <summary>构造云端遥测与诊断客户端（支持注入测试 HttpMessageHandler、留档目录与测试 RSA 公钥）。</summary>
    internal CloudTelemetryClient(
        HttpMessageHandler? httpMessageHandler = null,
        string? sentTicketsDirectory = null,
        RSA? diagnosticPublicKeyOverride = null,
        string? diagnosticKeyIdOverride = null,
        string? appVersionOverride = null,
        string? osBuildOverride = null)
    {
        if (httpMessageHandler is null)
        {
            _ownedHandler = new SocketsHttpHandler
            {
                UseCookies = false,
                AllowAutoRedirect = false,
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
        _sentTicketsDirectory = string.IsNullOrWhiteSpace(sentTicketsDirectory)
            ? DefaultSentTicketsDirectory
            : Path.GetFullPath(sentTicketsDirectory);
        _diagnosticPublicKeyOverride = diagnosticPublicKeyOverride;
        _diagnosticKeyIdOverride = diagnosticKeyIdOverride;
        _appVersion = NormalizeSafeToken(appVersionOverride ?? ProductInfo.Version, "0.5.5", 32);
        _osBuild = NormalizeSafeToken(osBuildOverride ?? Environment.OSVersion.Version.ToString(), "10.0.0.0", 64);
    }

    /// <summary>执行本地脱敏与 Brotli 门控瘦身，生成可展示给用户核验的诊断包预览。</summary>
    public DiagnosticTicketPreview BuildTicketPreview(TelemetrySanitizationInput input)
    {
        ArgumentNullException.ThrowIfNull(input);
        TelemetrySanitizeResult sanitized = TelemetrySanitizer.Sanitize(input);
        return CreatePreview(sanitized);
    }

    /// <summary>
    /// 完成 L1 诊断工单全流程：脱敏瘦身 -> SSDIAG1 混合加密 -> 拉取 PoW 挑战 -> 求解 MicroPow ->
    /// POST /v1/tickets -> 校验工单短码并将发送前脱敏明文 JSON 原子留档至 SentTickets。
    /// </summary>
    public async Task<TicketSubmissionReceipt> SubmitDiagnosticTicketAsync(
        NetworkSettings settings,
        TelemetrySanitizationInput input,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(input);

        TelemetrySanitizeResult sanitized = TelemetrySanitizer.Sanitize(input);
        return await SubmitSanitizedBytesAsync(
            settings,
            sanitized.Utf8JsonBytes,
            sanitized.CompressedBytes,
            cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// 提交用户已在界面核验过的本地脱敏诊断预览包，确保实际加密外发与 SentTickets 留档内容和预览逐字节一致。
    /// </summary>
    public async Task<TicketSubmissionReceipt> SubmitDiagnosticTicketAsync(
        NetworkSettings settings,
        DiagnosticTicketPreview preview,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(preview);

        byte[] utf8JsonBytes = Encoding.UTF8.GetBytes(preview.PreviewJson);
        return await SubmitSanitizedBytesAsync(
            settings,
            utf8JsonBytes,
            preview.CompressedBytes,
            cancellationToken).ConfigureAwait(false);
    }

    private async Task<TicketSubmissionReceipt> SubmitSanitizedBytesAsync(
        NetworkSettings settings,
        byte[] sanitizedUtf8Json,
        int compressedBytes,
        CancellationToken cancellationToken)
    {
        NetworkSettings normalized = NetworkSettingsStore.ValidateAndNormalize(settings);
        _ = NetworkSettingsStore.TryNormalizeServiceBaseUrl(normalized.ServiceBaseUrl, out string baseUrlText, out bool isLoopbackHttp);
        Uri baseUri = NetworkSettingsStore.BuildBaseServiceUri(baseUrlText);

        DiagnosticEnvelope envelope = DiagnosticEnvelopeCrypto.EncryptAndCompress(
            sanitizedUtf8Json,
            _diagnosticPublicKeyOverride,
            _diagnosticKeyIdOverride);

        Uri challengeUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
            baseUri,
            "v1/tickets/challenge",
            allowLoopbackHttp: isLoopbackHttp);

        ChallengeResponse challengeResponse = await RequestChallengeAsync(challengeUri, cancellationToken)
            .ConfigureAwait(false);

        string powNonce = await Task.Run(
            () => MicroPow.Solve(challengeResponse.Challenge, challengeResponse.DifficultyBits, cancellationToken),
            cancellationToken).ConfigureAwait(false);

        TicketWireRequest requestPayload = new(
            challengeResponse.Challenge,
            powNonce,
            new EnvelopeWirePayload(
                envelope.Magic,
                envelope.KeyId,
                envelope.WrappedKeyBase64,
                envelope.NonceBase64,
                envelope.TagBase64,
                envelope.CiphertextBase64));

        byte[] requestJsonBytes = JsonSerializer.SerializeToUtf8Bytes(requestPayload, WireJsonOptions);
        if (requestJsonBytes.Length > MaximumTicketRequestBodyBytes)
        {
            throw new InvalidDataException(
                DisplayText.Format("V050.Ticket.EnvelopeTooLarge", MaximumTicketRequestBodyBytes / 1024));
        }

        Uri submitUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
            baseUri,
            "v1/tickets",
            allowLoopbackHttp: isLoopbackHttp);

        TicketCreatedResponse created = await PostTicketAsync(submitUri, requestJsonBytes, cancellationToken)
            .ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(created.TicketCode) ||
            !TicketCodeRegex().IsMatch(created.TicketCode.Trim()) ||
            created.ExpiresInDays <= 0)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Ticket.InvalidTicketCode"));
        }

        string ticketCode = created.TicketCode.Trim().ToUpperInvariant();
        string archivePath = await ArchiveSanitizedPlaintextAsync(
            ticketCode,
            sanitizedUtf8Json,
            cancellationToken).ConfigureAwait(false);

        return new TicketSubmissionReceipt(
            ticketCode,
            created.ExpiresInDays,
            archivePath,
            compressedBytes);
    }

    /// <summary>
    /// 完成 L2 加密疑似阻塞样本上传全流程：离线模式严格拒发 -> 校验工单短码 ->
    /// ClosureSampleCollector 安全只读采集与 SSSMPL1 混合加密 -> 拉取 PoW 挑战 -> 求解 MicroPow ->
    /// POST /v1/samples 二进制上传 -> 校验回执并将脱敏元数据原子留档至 SentTickets\&lt;ticketCode&gt;.sample.json。
    /// </summary>
    public async Task<SampleUploadReceipt> UploadClosureSamplesAsync(
        NetworkSettings settings,
        string ticketCode,
        ClosurePreflightSnapshot snapshot,
        IReadOnlyList<string> selectedLocalPaths,
        CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        ArgumentNullException.ThrowIfNull(settings);
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(selectedLocalPaths);

        if (settings.UpdateMode == NetworkUpdateMode.OfflineManualOnly)
        {
            throw new InvalidOperationException(DisplayText.Get("V054.Sample.OfflineBlocked"));
        }

        string normalizedTicketCode = (ticketCode ?? string.Empty).Trim().ToUpperInvariant();
        if (!TicketCodeRegex().IsMatch(normalizedTicketCode))
        {
            throw new ArgumentException(DisplayText.Get("V054.Sample.InvalidTicketCode"), nameof(ticketCode));
        }

        if (selectedLocalPaths.Count == 0)
        {
            throw new ArgumentException(DisplayText.Get("V054.Sample.NoneSelected"), nameof(selectedLocalPaths));
        }

        NetworkSettings normalized = NetworkSettingsStore.ValidateAndNormalize(settings);
        _ = NetworkSettingsStore.TryNormalizeServiceBaseUrl(normalized.ServiceBaseUrl, out string baseUrlText, out bool isLoopbackHttp);
        Uri baseUri = NetworkSettingsStore.BuildBaseServiceUri(baseUrlText);

        SampleCollectionResult collected = await ClosureSampleCollector.CollectAndEncryptAsync(
            snapshot,
            selectedLocalPaths,
            normalizedTicketCode,
            _appVersion,
            _diagnosticPublicKeyOverride,
            _diagnosticKeyIdOverride,
            cancellationToken).ConfigureAwait(false);

        if (collected.EnvelopeBytes is null ||
            collected.EnvelopeBytes.Length == 0 ||
            collected.EnvelopeBytes.Length > MaximumSampleRequestBodyBytes)
        {
            throw new InvalidDataException(
                DisplayText.Format("V054.Sample.Error.PayloadTooLarge", MaximumSampleRequestBodyBytes / (1024 * 1024)));
        }

        Uri challengeUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
            baseUri,
            "v1/tickets/challenge",
            allowLoopbackHttp: isLoopbackHttp);

        ChallengeResponse challengeResponse = await RequestChallengeAsync(challengeUri, cancellationToken)
            .ConfigureAwait(false);

        string powNonce = await Task.Run(
            () => MicroPow.Solve(challengeResponse.Challenge, challengeResponse.DifficultyBits, cancellationToken),
            cancellationToken).ConfigureAwait(false);

        Uri samplesUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
            baseUri,
            "v1/samples",
            allowLoopbackHttp: isLoopbackHttp);

        SampleCreatedResponse created = await PostSamplesAsync(
            samplesUri,
            challengeResponse.Challenge,
            powNonce,
            normalizedTicketCode,
            collected.EnvelopeBytes,
            cancellationToken).ConfigureAwait(false);

        if (string.IsNullOrWhiteSpace(created.TicketCode) ||
            !TicketCodeRegex().IsMatch(created.TicketCode.Trim()) ||
            !string.Equals(created.TicketCode.Trim(), normalizedTicketCode, StringComparison.OrdinalIgnoreCase) ||
            string.IsNullOrWhiteSpace(created.SampleCode) ||
            !TicketCodeRegex().IsMatch(created.SampleCode.Trim()) ||
            created.StoredBytes <= 0 ||
            created.ExpiresInDays <= 0)
        {
            throw new InvalidDataException(DisplayText.Get("V054.Sample.Error.InvalidResponse"));
        }

        string sampleCode = created.SampleCode.Trim().ToUpperInvariant();
        string localMetaArchivePath = string.Empty;
        try
        {
            localMetaArchivePath = await ArchiveSampleMetadataAsync(
                normalizedTicketCode,
                sampleCode,
                created.StoredBytes,
                created.ExpiresInDays,
                collected,
                cancellationToken).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            throw;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException)
        {
            // 服务端已返回 201 接收成功，本地脱敏回执写入失败绝不能推翻结果导致用户重复撞 409。
            AppErrorLog.Write("ArchiveSampleMetadata", ex);
        }

        return new SampleUploadReceipt(
            TicketCode: normalizedTicketCode,
            SampleCode: sampleCode,
            StoredBytes: created.StoredBytes,
            ExpiresInDays: created.ExpiresInDays,
            LocalMetaArchivePath: localMetaArchivePath,
            SampleCount: collected.Manifest.Samples.Count,
            TotalRawBytes: collected.TotalRawBytes,
            SkippedItems: collected.SkippedItems);
    }

    /// <summary>构造绝不含任何文件路径的无路径故障原因码脉冲载荷。</summary>
    public PulseSubmissionPayload BuildFailurePulse(string reasonCode, string? hresult = null)
    {
        if (string.IsNullOrWhiteSpace(reasonCode))
        {
            throw new ArgumentException(DisplayText.Get("V050.Ticket.InvalidPulseReasonCode"), nameof(reasonCode));
        }

        string trimmedReason = reasonCode.Trim();
        if (!IsValidSafeToken(trimmedReason, 64))
        {
            throw new ArgumentException(DisplayText.Get("V050.Ticket.InvalidPulseReasonCode"), nameof(reasonCode));
        }

        string? normalizedHResult = null;
        if (!string.IsNullOrWhiteSpace(hresult))
        {
            string trimmedHResult = hresult.Trim();
            if (!IsValidSafeToken(trimmedHResult, 32))
            {
                throw new ArgumentException(DisplayText.Get("V050.Ticket.InvalidPulseHResult"), nameof(hresult));
            }

            normalizedHResult = trimmedHResult;
        }

        return new PulseSubmissionPayload(
            EventKind: PulseEventKind.Failure,
            AppVersion: _appVersion,
            OsBuild: _osBuild,
            ReasonCode: trimmedReason,
            HResult: normalizedHResult);
    }

    /// <summary>使用整型 HRESULT 构造无路径故障原因码脉冲载荷的便捷重载。</summary>
    public PulseSubmissionPayload BuildFailurePulse(string reasonCode, int hresult) =>
        BuildFailurePulse(reasonCode, $"0x{hresult:X8}");

    /// <summary>
    /// 从扫描报告中筛选位于已发现公开 Steam 创意工坊目录（steamapps\workshop\content\&lt;AppId&gt;\&lt;WorkshopId&gt;\...）
    /// 且属于未知高分启发式（!IsKnownMalware &amp;&amp; Score &gt;= 70）的最高风险文件，提取纯数字标识与规则 ID 脉冲。
    /// </summary>
    public PulseSubmissionPayload? TryBuildWorkshopHeuristicPulse(ScanReport report, SteamLayout layout)
    {
        IReadOnlyList<PulseSubmissionPayload> candidates = BuildWorkshopHeuristicPulses(report, layout);
        return candidates.Count > 0 ? candidates[0] : null;
    }

    /// <summary>提取所有符合条件的公开创意工坊高分未知启发式文件脉冲列表（按最高风险评分降序去重聚合）。</summary>
    public IReadOnlyList<PulseSubmissionPayload> BuildWorkshopHeuristicPulses(ScanReport report, SteamLayout layout)
    {
        ArgumentNullException.ThrowIfNull(report);
        ArgumentNullException.ThrowIfNull(layout);

        List<string> layoutRoots = CollectWorkshopLayoutRoots(layout);
        if (layoutRoots.Count == 0 || report.Findings.Count == 0)
        {
            return [];
        }

        Dictionary<(string AppId, string WorkshopId, string FileSha256), WorkshopPulseAggregate> grouped = new();

        foreach (Finding finding in report.Findings)
        {
            if (finding is null ||
                finding.Category == FindingCategory.Coverage ||
                finding.IsKnownMalware ||
                finding.Score < WorkshopHeuristicMinimumScore)
            {
                continue;
            }

            if (!TryExtractVerifiedWorkshopIds(finding, layoutRoots, out string appId, out string workshopId))
            {
                continue;
            }

            string? normalizedSha256 = NormalizeOptionalSha256(finding.Sha256 ?? finding.TargetSha256);
            if (!string.IsNullOrWhiteSpace(finding.Sha256 ?? finding.TargetSha256) && normalizedSha256 is null)
            {
                continue;
            }

            (string AppId, string WorkshopId, string FileSha256) key = (appId, workshopId, normalizedSha256 ?? string.Empty);
            if (!grouped.TryGetValue(key, out WorkshopPulseAggregate? aggregate))
            {
                aggregate = new WorkshopPulseAggregate(appId, workshopId, normalizedSha256, finding.Score);
                grouped[key] = aggregate;
            }
            else if (finding.Score > aggregate.MaxScore)
            {
                aggregate.MaxScore = finding.Score;
            }

            if (!string.IsNullOrWhiteSpace(finding.RuleId) &&
                IsValidSafeToken(finding.RuleId.Trim(), 64) &&
                aggregate.RuleIds.Count < 32)
            {
                aggregate.RuleIds.Add(finding.RuleId.Trim());
            }
        }

        if (grouped.Count == 0)
        {
            return [];
        }

        return grouped.Values
            .OrderByDescending(item => item.MaxScore)
            .ThenBy(item => item.AppId, StringComparer.Ordinal)
            .ThenBy(item => item.WorkshopId, StringComparer.Ordinal)
            .ThenBy(item => item.FileSha256 ?? string.Empty, StringComparer.Ordinal)
            .Select(item => new PulseSubmissionPayload(
                EventKind: PulseEventKind.WorkshopHeuristic,
                AppVersion: _appVersion,
                OsBuild: _osBuild,
                WorkshopAppId: item.AppId,
                WorkshopItemId: item.WorkshopId,
                FileSha256: item.FileSha256,
                RuleIds: item.RuleIds.Count > 0 ? item.RuleIds.OrderBy(id => id, StringComparer.Ordinal).ToArray() : null))
            .ToArray();
    }

    /// <summary>
    /// 尝试发送 L2 自愿匿名脉冲；当未开启 Opt-in、处于离线模式或发生任何超时/网络/服务端错误时，
    /// 立即或静默返回 false，绝不阻塞或向上层抛出异常。
    /// </summary>
    public async Task<bool> TrySendAnonymousPulseAsync(
        NetworkSettings settings,
        PulseSubmissionPayload payload,
        CancellationToken cancellationToken = default)
    {
        if (_disposed ||
            settings is null ||
            payload is null ||
            !settings.OptInAnonymousPulse ||
            settings.UpdateMode == NetworkUpdateMode.OfflineManualOnly)
        {
            return false;
        }

        try
        {
            if (!NetworkSettingsStore.TryNormalizeServiceBaseUrl(settings.ServiceBaseUrl, out string baseUrlText, out bool isLoopbackHttp))
            {
                return false;
            }

            if (!TryConvertPulseWireRequest(payload, out PulseWireRequest? wireRequest) || wireRequest is null)
            {
                return false;
            }

            Uri baseUri = NetworkSettingsStore.BuildBaseServiceUri(baseUrlText);
            Uri pulseUri = NetworkSettingsStore.ValidateAndResolveRemoteUri(
                baseUri,
                "v1/pulse",
                allowLoopbackHttp: isLoopbackHttp);

            byte[] bodyBytes = JsonSerializer.SerializeToUtf8Bytes(wireRequest, WireJsonOptions);
            if (bodyBytes.Length > 4096)
            {
                return false;
            }

            using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeoutCts.CancelAfter(PulseTimeout);

            using HttpRequestMessage request = new(HttpMethod.Post, pulseUri)
            {
                Content = new ByteArrayContent(bodyBytes)
            };
            request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
            {
                CharSet = "utf-8"
            };

            using HttpResponseMessage response = await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token).ConfigureAwait(false);

            return response.IsSuccessStatusCode;
        }
        catch
        {
            return false;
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

    private static DiagnosticTicketPreview CreatePreview(TelemetrySanitizeResult sanitized)
    {
        TelemetrySanitizedPackage pkg = sanitized.Package;
        int findingCount = pkg.Scan.Findings.Count;
        int foldedLow = pkg.Scan.FoldedLowFindingCount;
        int dropped = pkg.Scan.DroppedFindingCount;
        int logCount = pkg.RecentErrorLogs.Count;
        bool hasRemediation = pkg.Remediation is not null;

        string summary = sanitized.Slimmed
            ? DisplayText.Format(
                "V050.Ticket.PreviewSummarySlimmed",
                findingCount,
                foldedLow,
                logCount,
                sanitized.RawJsonBytes,
                sanitized.CompressedBytes,
                sanitized.SlimmingTier,
                dropped)
            : DisplayText.Format(
                "V050.Ticket.PreviewSummary",
                findingCount,
                foldedLow,
                logCount,
                sanitized.RawJsonBytes,
                sanitized.CompressedBytes);

        return new DiagnosticTicketPreview(
            pkg,
            sanitized.Json,
            sanitized.RawJsonBytes,
            sanitized.CompressedBytes,
            sanitized.Slimmed,
            sanitized.SlimmingTier,
            findingCount,
            foldedLow,
            dropped,
            logCount,
            hasRemediation,
            summary);
    }

    private async Task<ChallengeResponse> RequestChallengeAsync(Uri challengeUri, CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(ChallengeTimeout);

        using HttpRequestMessage request = new(HttpMethod.Get, challengeUri);
        using HttpResponseMessage response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            timeoutCts.Token).ConfigureAwait(false);

        if (!response.IsSuccessStatusCode)
        {
            throw new HttpRequestException(
                DisplayText.Format("V050.Ticket.ChallengeFailed", (int)response.StatusCode),
                null,
                response.StatusCode);
        }

        byte[] bytes = await ReadBoundedResponseAsync(response, MaximumChallengeResponseBytes, timeoutCts.Token)
            .ConfigureAwait(false);

        ChallengeResponse? parsed = JsonSerializer.Deserialize<ChallengeResponse>(bytes, ResponseJsonOptions);
        if (parsed is null ||
            string.IsNullOrWhiteSpace(parsed.Challenge) ||
            parsed.Challenge.Length > 256 ||
            parsed.Challenge.Contains(':') ||
            parsed.DifficultyBits < 1 ||
            parsed.DifficultyBits > MicroPow.MaximumSolveDifficultyBits)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Ticket.ChallengePayloadInvalid"));
        }

        return parsed;
    }

    private async Task<TicketCreatedResponse> PostTicketAsync(
        Uri submitUri,
        byte[] requestJsonBytes,
        CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(TicketSubmitTimeout);

        using HttpRequestMessage request = new(HttpMethod.Post, submitUri)
        {
            Content = new ByteArrayContent(requestJsonBytes)
        };
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/json")
        {
            CharSet = "utf-8"
        };

        using HttpResponseMessage response = await _httpClient.SendAsync(
            request,
            HttpCompletionOption.ResponseHeadersRead,
            timeoutCts.Token).ConfigureAwait(false);

        byte[] responseBytes = await ReadBoundedResponseAsync(response, MaximumTicketResponseBytes, timeoutCts.Token)
            .ConfigureAwait(false);

        if (response.StatusCode == HttpStatusCode.TooManyRequests)
        {
            throw new HttpRequestException(
                DisplayText.Get("V050.Ticket.RateLimited"),
                null,
                response.StatusCode);
        }

        if (!response.IsSuccessStatusCode)
        {
            string errorCode = TryReadErrorCode(responseBytes) ?? response.ReasonPhrase ?? string.Empty;
            throw new HttpRequestException(
                DisplayText.Format("V050.Ticket.SubmitFailed", (int)response.StatusCode, errorCode),
                null,
                response.StatusCode);
        }

        TicketCreatedResponse? created = JsonSerializer.Deserialize<TicketCreatedResponse>(responseBytes, ResponseJsonOptions);
        return created ?? throw new InvalidDataException(DisplayText.Get("V050.Ticket.InvalidTicketCode"));
    }

    private async Task<SampleCreatedResponse> PostSamplesAsync(
        Uri samplesUri,
        string challenge,
        string powNonce,
        string ticketCode,
        byte[] envelopeBytes,
        CancellationToken cancellationToken)
    {
        using CancellationTokenSource timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        timeoutCts.CancelAfter(SampleUploadTimeout);

        using HttpRequestMessage request = new(HttpMethod.Post, samplesUri)
        {
            Content = new ByteArrayContent(envelopeBytes)
        };
        request.Content.Headers.ContentType = new System.Net.Http.Headers.MediaTypeHeaderValue("application/octet-stream");
        request.Headers.Add("X-SS-Challenge", challenge);
        request.Headers.Add("X-SS-Nonce", powNonce);
        request.Headers.Add("X-SS-Ticket-Code", ticketCode);

        using HttpResponseMessage response = await SendSamplesWithTimeoutAsync(request, timeoutCts, cancellationToken)
            .ConfigureAwait(false);

        byte[] responseBytes;
        try
        {
            responseBytes = await ReadBoundedResponseAsync(response, MaximumSampleResponseBytes, timeoutCts.Token)
                .ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V054.Sample.Error.Timeout"),
                msg => new TimeoutException(msg));
        }

        if (!response.IsSuccessStatusCode)
        {
            string? errorCode = TryReadErrorCode(responseBytes);
            string message = response.StatusCode switch
            {
                HttpStatusCode.NotFound when string.Equals(errorCode, "ticket_not_found", StringComparison.OrdinalIgnoreCase) =>
                    DisplayText.Get("V054.Sample.Error.TicketNotFound"),
                HttpStatusCode.NotFound => DisplayText.Get("V054.Sample.Error.RouteUnavailable"),
                HttpStatusCode.Conflict => DisplayText.Get("V054.Sample.Error.AlreadyUploaded"),
                HttpStatusCode.RequestEntityTooLarge => DisplayText.Format(
                    "V054.Sample.Error.PayloadTooLarge",
                    MaximumSampleRequestBodyBytes / (1024 * 1024)),
                HttpStatusCode.TooManyRequests => DisplayText.Get("V054.Sample.Error.RateLimited"),
                HttpStatusCode.InsufficientStorage => DisplayText.Get("V054.Sample.Error.StorageFull"),
                _ => DisplayText.Format(
                    "V054.Sample.Error.UploadFailed",
                    (int)response.StatusCode,
                    errorCode ?? response.ReasonPhrase ?? string.Empty)
            };
            throw new HttpRequestException(message, null, response.StatusCode);
        }

        SampleCreatedResponse? created = JsonSerializer.Deserialize<SampleCreatedResponse>(responseBytes, ResponseJsonOptions);
        return created ?? throw new InvalidDataException(DisplayText.Get("V054.Sample.Error.InvalidResponse"));
    }

    private async Task<HttpResponseMessage> SendSamplesWithTimeoutAsync(
        HttpRequestMessage request,
        CancellationTokenSource timeoutCts,
        CancellationToken cancellationToken)
    {
        try
        {
            return await _httpClient.SendAsync(
                request,
                HttpCompletionOption.ResponseHeadersRead,
                timeoutCts.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested && timeoutCts.IsCancellationRequested)
        {
            throw MessageExceptions.Create(
                MessageText.Create("V054.Sample.Error.Timeout"),
                msg => new TimeoutException(msg));
        }
    }

    private async Task<string> ArchiveSampleMetadataAsync(
        string ticketCode,
        string sampleCode,
        int storedBytes,
        int expiresInDays,
        SampleCollectionResult collected,
        CancellationToken cancellationToken)
    {
        string safeDir = NetworkSettingsStore.EnsureSafeLocalDirectory(_sentTicketsDirectory);
        string archivePath = Path.Combine(safeDir, ticketCode + ".sample.json");
        string tempPath = Path.Combine(safeDir, $".{ticketCode}.sample.{Guid.NewGuid():N}.tmp");

        SampleMetaArchiveRecord metadata = new(
            SchemaVersion: 1,
            TicketCode: ticketCode,
            SampleCode: sampleCode,
            StoredBytes: storedBytes,
            ExpiresInDays: expiresInDays,
            UploadedAtUtc: DateTimeOffset.UtcNow,
            AppVersion: collected.Manifest.AppVersion,
            SampleCount: collected.Manifest.Samples.Count,
            TotalRawBytes: collected.TotalRawBytes,
            Samples: collected.Manifest.Samples
                .Select(entry => new SampleMetaArchiveEntry(
                    EntryName: entry.EntryName,
                    Sha256: entry.Sha256,
                    SizeBytes: entry.SizeBytes,
                    MaskedPath: SteamAlertClosurePreflight.FormatMaskedDisplayPath(entry.MaskedPath),
                    SanitizedFileName: SteamAlertClosurePreflight.SanitizeDisplayFileName(entry.SanitizedFileName),
                    ClosureReason: entry.ClosureReason,
                    ClosureErrorCode: entry.ClosureErrorCode,
                    ManagedCodeFingerprint: entry.ManagedCodeFingerprint))
                .ToArray(),
            SkippedItems: collected.SkippedItems
                .Select(skipped => new SampleMetaArchiveSkippedItem(
                    MaskedPath: SteamAlertClosurePreflight.FormatMaskedDisplayPath(skipped.MaskedPath),
                    Reason: skipped.Reason.ToString()))
                .ToArray());

        byte[] metadataBytes = JsonSerializer.SerializeToUtf8Bytes(metadata, SampleMetaArchiveJsonOptions);

        try
        {
            await using (FileStream stream = new(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 16 * 1024,
                useAsync: true))
            {
                await stream.WriteAsync(metadataBytes, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            if (Validation.IsRedirectingReparsePoint(archivePath))
            {
                throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", archivePath));
            }

            File.Move(tempPath, archivePath, overwrite: true);
            return archivePath;
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private async Task<string> ArchiveSanitizedPlaintextAsync(
        string ticketCode,
        byte[] sanitizedUtf8Json,
        CancellationToken cancellationToken)
    {
        string safeDir = NetworkSettingsStore.EnsureSafeLocalDirectory(_sentTicketsDirectory);
        string archivePath = Path.Combine(safeDir, ticketCode + ".json");
        string tempPath = Path.Combine(safeDir, $".{ticketCode}.{Guid.NewGuid():N}.tmp");

        try
        {
            await using (FileStream stream = new(
                tempPath,
                FileMode.CreateNew,
                FileAccess.Write,
                FileShare.None,
                bufferSize: 64 * 1024,
                useAsync: true))
            {
                await stream.WriteAsync(sanitizedUtf8Json, cancellationToken).ConfigureAwait(false);
                await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
                stream.Flush(flushToDisk: true);
            }

            if (Validation.IsRedirectingReparsePoint(archivePath))
            {
                throw new IOException(DisplayText.Format("V050.Network.UnsafeLocalPath", archivePath));
            }

            File.Move(tempPath, archivePath, overwrite: true);
            return archivePath;
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private static async Task<byte[]> ReadBoundedResponseAsync(
        HttpResponseMessage response,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        if (response.Content.Headers.ContentLength is long declared && declared > maxBytes)
        {
            throw new InvalidDataException(DisplayText.Get("V050.Ticket.ChallengePayloadInvalid"));
        }

        await using Stream stream = await response.Content.ReadAsStreamAsync(cancellationToken).ConfigureAwait(false);
        using MemoryStream memory = new();
        byte[] buffer = ArrayPool<byte>.Shared.Rent(8192);
        long total = 0;

        try
        {
            while (true)
            {
                int read = await stream.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }

                total += read;
                if (total > maxBytes)
                {
                    throw new InvalidDataException(DisplayText.Get("V050.Ticket.ChallengePayloadInvalid"));
                }

                memory.Write(buffer, 0, read);
            }
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer, clearArray: true);
        }

        return memory.ToArray();
    }

    private static string? TryReadErrorCode(byte[] responseBytes)
    {
        if (responseBytes.Length == 0)
        {
            return null;
        }

        try
        {
            using JsonDocument doc = JsonDocument.Parse(responseBytes);
            if (doc.RootElement.ValueKind == JsonValueKind.Object &&
                doc.RootElement.TryGetProperty("error", out JsonElement errorProp) &&
                errorProp.ValueKind == JsonValueKind.String)
            {
                return errorProp.GetString();
            }
        }
        catch (JsonException)
        {
            // 忽略非 JSON 错误体。
        }

        return null;
    }

    private static List<string> CollectWorkshopLayoutRoots(SteamLayout layout)
    {
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        List<string> roots = [];

        void AddCandidate(string? path)
        {
            if (string.IsNullOrWhiteSpace(path))
            {
                return;
            }

            try
            {
                string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
                if (seen.Add(full))
                {
                    roots.Add(full);
                }
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                // 忽略异常布局路径。
            }
        }

        foreach (string root in layout.LibraryRoots) AddCandidate(root);
        foreach (string root in layout.SteamRoots) AddCandidate(root);
        foreach (string root in layout.WorkshopRoots) AddCandidate(root);
        foreach (ContentRoot content in layout.ContentRoots)
        {
            if (string.Equals(content.Kind, "workshop", StringComparison.OrdinalIgnoreCase))
            {
                AddCandidate(content.Path);
            }
        }

        return roots;
    }

    private static bool TryExtractVerifiedWorkshopIds(
        Finding finding,
        IReadOnlyList<string> layoutRoots,
        out string appId,
        out string workshopId)
    {
        appId = string.Empty;
        workshopId = string.Empty;

        string?[] candidates = [finding.Target, finding.ContentPath];
        foreach (string? rawCandidate in candidates)
        {
            if (string.IsNullOrWhiteSpace(rawCandidate))
            {
                continue;
            }

            string normalized = StripContainerSuffix(rawCandidate.Trim()).Replace('/', '\\');
            if (!Path.IsPathFullyQualified(normalized) || normalized.StartsWith(@"\\", StringComparison.Ordinal))
            {
                continue;
            }

            bool insideSteamLayout = layoutRoots.Any(root => ContentDiscovery.IsWithin(normalized, root));
            if (!insideSteamLayout)
            {
                continue;
            }

            if (TryParseWorkshopContentSegments(normalized, out appId, out workshopId))
            {
                return true;
            }
        }

        return false;
    }

    private static string StripContainerSuffix(string path)
    {
        int markerIndex = path.IndexOf("!/", StringComparison.Ordinal);
        return markerIndex >= 0 ? path[..markerIndex] : path;
    }

    private static bool TryParseWorkshopContentSegments(
        string normalizedPath,
        out string appId,
        out string workshopId)
    {
        appId = string.Empty;
        workshopId = string.Empty;

        int searchStart = 0;
        while (searchStart < normalizedPath.Length)
        {
            int idx = normalizedPath.IndexOf(@"steamapps\workshop\content\", searchStart, StringComparison.OrdinalIgnoreCase);
            if (idx < 0)
            {
                return false;
            }

            if (idx > 0 && normalizedPath[idx - 1] != '\\' && normalizedPath[idx - 1] != ':')
            {
                searchStart = idx + 1;
                continue;
            }

            string tail = normalizedPath[idx..];
            string[] parts = tail.Split('\\', StringSplitOptions.RemoveEmptyEntries);
            // 至少需要 steamapps\workshop\content\<AppId>\<WorkshopId>\<File...> 共 6 段。
            if (parts.Length >= 6 &&
                parts[0].Equals("steamapps", StringComparison.OrdinalIgnoreCase) &&
                parts[1].Equals("workshop", StringComparison.OrdinalIgnoreCase) &&
                parts[2].Equals("content", StringComparison.OrdinalIgnoreCase) &&
                DigitsOnlyRegex().IsMatch(parts[3]) &&
                DigitsOnlyRegex().IsMatch(parts[4]))
            {
                appId = parts[3];
                workshopId = parts[4];
                return true;
            }

            searchStart = idx + 1;
        }

        return false;
    }

    private static bool TryConvertPulseWireRequest(PulseSubmissionPayload payload, out PulseWireRequest? request)
    {
        request = null;
        if (!IsValidSafeToken(payload.AppVersion, 32) || !IsValidSafeToken(payload.OsBuild, 64))
        {
            return false;
        }

        switch (payload.EventKind)
        {
            case PulseEventKind.Failure:
                if (!IsValidSafeToken(payload.ReasonCode, 64))
                {
                    return false;
                }

                string? hresult = null;
                if (!string.IsNullOrEmpty(payload.HResult))
                {
                    if (!IsValidSafeToken(payload.HResult, 32))
                    {
                        return false;
                    }

                    hresult = payload.HResult;
                }

                request = new PulseWireRequest(
                    SchemaVersion: 1,
                    AppVersion: payload.AppVersion,
                    OsBuild: payload.OsBuild,
                    EventKind: "Failure",
                    ReasonCode: payload.ReasonCode,
                    HResult: hresult,
                    WorkshopAppId: null,
                    WorkshopItemId: null,
                    FileSha256: null,
                    RuleIds: null);
                return true;

            case PulseEventKind.WorkshopHeuristic:
                if (string.IsNullOrEmpty(payload.WorkshopAppId) ||
                    !DigitsOnlyRegex().IsMatch(payload.WorkshopAppId) ||
                    string.IsNullOrEmpty(payload.WorkshopItemId) ||
                    !DigitsOnlyRegex().IsMatch(payload.WorkshopItemId))
                {
                    return false;
                }

                string? normalizedSha = NormalizeOptionalSha256(payload.FileSha256);
                if (!string.IsNullOrEmpty(payload.FileSha256) && normalizedSha is null)
                {
                    return false;
                }

                List<string>? validRuleIds = null;
                if (payload.RuleIds is not null)
                {
                    if (payload.RuleIds.Count > 32)
                    {
                        return false;
                    }

                    validRuleIds = new List<string>(payload.RuleIds.Count);
                    foreach (string ruleId in payload.RuleIds)
                    {
                        if (!IsValidSafeToken(ruleId, 64))
                        {
                            return false;
                        }

                        validRuleIds.Add(ruleId);
                    }
                }

                request = new PulseWireRequest(
                    SchemaVersion: 1,
                    AppVersion: payload.AppVersion,
                    OsBuild: payload.OsBuild,
                    EventKind: "WorkshopHeuristic",
                    ReasonCode: null,
                    HResult: null,
                    WorkshopAppId: payload.WorkshopAppId,
                    WorkshopItemId: payload.WorkshopItemId,
                    FileSha256: normalizedSha,
                    RuleIds: validRuleIds);
                return true;

            default:
                return false;
        }
    }

    private static string? NormalizeOptionalSha256(string? value)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return null;
        }

        string trimmed = value.Trim();
        return Validation.IsHexSha256(trimmed) ? trimmed.ToUpperInvariant() : null;
    }

    private static bool IsValidSafeToken(string? value, int maxLength)
    {
        if (string.IsNullOrEmpty(value) || value.Length > maxLength || value.Contains("..", StringComparison.Ordinal))
        {
            return false;
        }

        return SafeTokenRegex().IsMatch(value);
    }

    private static string NormalizeSafeToken(string? raw, string fallback, int maxLength)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return fallback;
        }

        string trimmed = raw.Trim().Split('+')[0];
        if (IsValidSafeToken(trimmed, maxLength))
        {
            return trimmed;
        }

        string filtered = new(trimmed.Where(ch => char.IsAsciiLetterOrDigit(ch) || ch is '.' or '_' or '-').Take(maxLength).ToArray());
        return IsValidSafeToken(filtered, maxLength) ? filtered : fallback;
    }

    private sealed class WorkshopPulseAggregate(string appId, string workshopId, string? fileSha256, int maxScore)
    {
        public string AppId { get; } = appId;
        public string WorkshopId { get; } = workshopId;
        public string? FileSha256 { get; } = fileSha256;
        public int MaxScore { get; set; } = maxScore;
        public HashSet<string> RuleIds { get; } = new(StringComparer.Ordinal);
    }

    private sealed record ChallengeResponse(
        string Challenge,
        int DifficultyBits,
        DateTimeOffset ExpiresAtUtc);

    private sealed record TicketCreatedResponse(
        string? TicketCode,
        int ExpiresInDays);

    private sealed record SampleCreatedResponse(
        string? TicketCode,
        string? SampleCode,
        int StoredBytes,
        int ExpiresInDays);

    private sealed record SampleMetaArchiveRecord(
        int SchemaVersion,
        string TicketCode,
        string SampleCode,
        int StoredBytes,
        int ExpiresInDays,
        DateTimeOffset UploadedAtUtc,
        string AppVersion,
        int SampleCount,
        int TotalRawBytes,
        IReadOnlyList<SampleMetaArchiveEntry> Samples,
        IReadOnlyList<SampleMetaArchiveSkippedItem> SkippedItems);

    private sealed record SampleMetaArchiveEntry(
        string EntryName,
        string Sha256,
        long SizeBytes,
        string MaskedPath,
        string SanitizedFileName,
        string ClosureReason,
        string ClosureErrorCode,
        string? ManagedCodeFingerprint);

    private sealed record SampleMetaArchiveSkippedItem(
        string MaskedPath,
        string Reason);

    private sealed record TicketWireRequest(
        [property: JsonPropertyName("challenge")] string Challenge,
        [property: JsonPropertyName("nonce")] string Nonce,
        [property: JsonPropertyName("envelope")] EnvelopeWirePayload Envelope);

    private sealed record EnvelopeWirePayload(
        [property: JsonPropertyName("magic")] string Magic,
        [property: JsonPropertyName("keyId")] string KeyId,
        [property: JsonPropertyName("wrappedKeyBase64")] string WrappedKeyBase64,
        [property: JsonPropertyName("nonceBase64")] string NonceBase64,
        [property: JsonPropertyName("tagBase64")] string TagBase64,
        [property: JsonPropertyName("ciphertextBase64")] string CiphertextBase64);

    private sealed record PulseWireRequest(
        [property: JsonPropertyName("schemaVersion")] int SchemaVersion,
        [property: JsonPropertyName("appVersion")] string AppVersion,
        [property: JsonPropertyName("osBuild")] string OsBuild,
        [property: JsonPropertyName("eventKind")] string EventKind,
        [property: JsonPropertyName("reasonCode")] string? ReasonCode,
        [property: JsonPropertyName("hresult")] string? HResult,
        [property: JsonPropertyName("workshopAppId")] string? WorkshopAppId,
        [property: JsonPropertyName("workshopItemId")] string? WorkshopItemId,
        [property: JsonPropertyName("fileSha256")] string? FileSha256,
        [property: JsonPropertyName("ruleIds")] List<string>? RuleIds);
}
