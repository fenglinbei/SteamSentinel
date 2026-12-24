using System.Buffers.Binary;
using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Text.RegularExpressions;
using Microsoft.Extensions.Options;

namespace SteamSentinel.CloudHub;

/// <summary>
/// CloudHub 核心存储、挑战签发、PoW 校验、隐私限流与数据留存服务。
/// 绝不将任何客户端原始 IP 写入磁盘或日志。
/// </summary>
public sealed partial class CloudHubService
{
    public const int MaxTicketBodyBytes = 1024 * 1024;
    public const int MaxSampleBodyBytes = 16 * 1024 * 1024;
    public const int MaxPulseBodyBytes = 4096;

    private const string TicketAlphabet = "23456789ABCDEFGHJKLMNPQRSTUVWXYZ";
    private const byte ChallengeTokenVersion = 1;
    private const int ChallengePayloadLength = 25;
    private const int ChallengeTotalLength = 57;
    private const int MaxRateLimitBuckets = 100_000;

    private static readonly JsonSerializerOptions StrictJsonOptions = new()
    {
        PropertyNameCaseInsensitive = false,
        MaxDepth = 8,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        AllowTrailingCommas = false,
        ReadCommentHandling = JsonCommentHandling.Disallow
    };

    private static readonly JsonSerializerOptions CompactJsonOptions = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
        WriteIndented = false
    };

    private readonly CloudHubOptions _options;
    private readonly ILogger<CloudHubService> _logger;
    private readonly byte[] _challengeSecret;
    private readonly byte[] _ephemeralIpHashKey;
    private readonly byte[]? _allowedSampleKeyId;
    private readonly string _dataRoot;
    private readonly string _updatesDir;
    private readonly string _rulesDir;
    private readonly string _ticketsDir;
    private readonly string _samplesDir;
    private readonly string _pulseDir;

    private readonly object _replayGate = new();
    private readonly Dictionary<string, DateTimeOffset> _usedChallenges = new(StringComparer.Ordinal);
    private readonly Queue<(string Challenge, DateTimeOffset ExpiresAt)> _challengeQueue = new();

    private readonly object _ticketRateGate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _ticketRateBuckets = new(StringComparer.Ordinal);

    private readonly object _pulseRateGate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _pulseRateBuckets = new(StringComparer.Ordinal);

    private readonly object _ticketWriteGate = new();
    private readonly object _sampleWriteGate = new();
    private readonly Dictionary<string, Queue<DateTimeOffset>> _sampleRateBuckets = new(StringComparer.Ordinal);
    private readonly object _pulseWriteGate = new();

    private int SampleRetentionDays => Math.Clamp(_options.SampleRetentionDays, 1, 90);

    [GeneratedRegex(@"^[A-Za-z0-9._-]+\.srules$", RegexOptions.CultureInvariant)]
    private static partial Regex RuleFileNameRegex();

    [GeneratedRegex(@"^SS-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}-[23456789ABCDEFGHJKLMNPQRSTUVWXYZ]{4}$", RegexOptions.CultureInvariant)]
    private static partial Regex TicketCodeRegex();

    [GeneratedRegex(@"^[A-Fa-f0-9]{40}$", RegexOptions.CultureInvariant)]
    private static partial Regex KeyIdRegex();

    [GeneratedRegex(@"^[A-Fa-f0-9]{64}$", RegexOptions.CultureInvariant)]
    private static partial Regex Sha256Regex();

    [GeneratedRegex(@"^[A-Za-z0-9]{1,64}$", RegexOptions.CultureInvariant)]
    private static partial Regex PowNonceRegex();

    [GeneratedRegex(@"^[A-Za-z0-9_-]{76}$", RegexOptions.CultureInvariant)]
    private static partial Regex ChallengeTokenRegex();

    [GeneratedRegex(@"^[A-Za-z0-9._-]+$", RegexOptions.CultureInvariant)]
    private static partial Regex SafeTokenRegex();

    [GeneratedRegex(@"^[0-9]+$", RegexOptions.CultureInvariant)]
    private static partial Regex DigitsOnlyRegex();

    public CloudHubService(IOptions<CloudHubOptions> options, ILogger<CloudHubService> logger)
    {
        _options = options.Value;
        _logger = logger;

        if (!string.IsNullOrEmpty(_options.AllowedSampleKeyId))
        {
            if (_options.AllowedSampleKeyId.Length != 40 || !KeyIdRegex().IsMatch(_options.AllowedSampleKeyId))
            {
                throw new InvalidDataException("CloudHub:AllowedSampleKeyId 必须是 40 位十六进制证书指纹。");
            }
            _allowedSampleKeyId = Convert.FromHexString(_options.AllowedSampleKeyId);
        }

        _dataRoot = Path.GetFullPath(string.IsNullOrWhiteSpace(_options.DataRoot)
            ? CloudHubOptions.DefaultDataRoot
            : _options.DataRoot);
        _updatesDir = Path.Combine(_dataRoot, "updates");
        _rulesDir = Path.Combine(_updatesDir, "rules");
        _ticketsDir = Path.Combine(_dataRoot, "tickets");
        _samplesDir = Path.Combine(_dataRoot, "samples");
        _pulseDir = Path.Combine(_dataRoot, "pulse");

        EnsureDirectory(_dataRoot, isPrivate: false);
        EnsureDirectory(_updatesDir, isPrivate: false);
        EnsureDirectory(_rulesDir, isPrivate: false);
        EnsureDirectory(_ticketsDir, isPrivate: true);
        EnsureDirectory(_samplesDir, isPrivate: true);
        EnsureDirectory(_pulseDir, isPrivate: true);

        _challengeSecret = LoadOrCreateChallengeSecret(Path.Combine(_dataRoot, "challenge-secret.key"));
        _ephemeralIpHashKey = RandomNumberGenerator.GetBytes(32);
    }

    public string GetLatestRuleVersion()
    {
        string manifestPath = Path.Combine(_updatesDir, "manifest.sjson");
        try
        {
            if (!File.Exists(manifestPath))
            {
                return string.Empty;
            }

            byte[] raw = File.ReadAllBytes(manifestPath);
            using JsonDocument envelopeDoc = JsonDocument.Parse(raw);
            if (!envelopeDoc.RootElement.TryGetProperty("payloadBase64", out JsonElement payloadProp) ||
                payloadProp.ValueKind != JsonValueKind.String)
            {
                return string.Empty;
            }

            string? payloadBase64 = payloadProp.GetString();
            if (string.IsNullOrEmpty(payloadBase64))
            {
                return string.Empty;
            }

            byte[] payloadBytes = Convert.FromBase64String(payloadBase64);
            using JsonDocument payloadDoc = JsonDocument.Parse(payloadBytes);
            if (payloadDoc.RootElement.TryGetProperty("latestRuleVersion", out JsonElement versionProp) &&
                versionProp.ValueKind == JsonValueKind.String)
            {
                return versionProp.GetString() ?? string.Empty;
            }
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or JsonException or FormatException)
        {
            _logger.LogWarning("读取最新规则清单版本号失败，已忽略。");
        }

        return string.Empty;
    }

    public (bool Exists, byte[]? Bytes, string? ETag) TryReadManifest()
    {
        string manifestPath = Path.Combine(_updatesDir, "manifest.sjson");
        if (!File.Exists(manifestPath))
        {
            return (false, null, null);
        }

        byte[] bytes = File.ReadAllBytes(manifestPath);
        string etag = ComputeETag(bytes);
        return (true, bytes, etag);
    }

    public (bool ValidName, bool Exists, byte[]? Bytes, string? ETag) TryReadRuleFile(string? fileName)
    {
        if (!IsValidRuleFileName(fileName))
        {
            return (false, false, null, null);
        }

        string fullPath = Path.GetFullPath(Path.Combine(_rulesDir, fileName!));
        string rulesDirPrefix = Path.GetFullPath(_rulesDir).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        if (!fullPath.StartsWith(rulesDirPrefix, StringComparison.Ordinal))
        {
            return (false, false, null, null);
        }

        if (!File.Exists(fullPath))
        {
            return (true, false, null, null);
        }

        byte[] bytes = File.ReadAllBytes(fullPath);
        string etag = ComputeETag(bytes);
        return (true, true, bytes, etag);
    }

    public static bool IsValidRuleFileName(string? fileName)
    {
        if (string.IsNullOrEmpty(fileName) || fileName.Length > 128)
        {
            return false;
        }

        if (fileName.StartsWith('.') ||
            fileName.Contains("..", StringComparison.Ordinal) ||
            fileName.Contains('/') ||
            fileName.Contains('\\') ||
            fileName.Contains(':') ||
            fileName.Any(char.IsControl))
        {
            return false;
        }

        return RuleFileNameRegex().IsMatch(fileName);
    }

    public static bool MatchesIfNoneMatch(string? ifNoneMatchHeader, string currentETag)
    {
        if (string.IsNullOrWhiteSpace(ifNoneMatchHeader))
        {
            return false;
        }

        foreach (string rawToken in ifNoneMatchHeader.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            if (rawToken == "*")
            {
                return true;
            }

            string normalized = rawToken.StartsWith("W/", StringComparison.Ordinal) ? rawToken[2..].Trim() : rawToken;
            if (string.Equals(normalized, currentETag, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    public (string Challenge, int DifficultyBits, DateTimeOffset ExpiresAtUtc) IssueChallenge(DateTimeOffset? nowOverride = null)
    {
        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
        int lifetimeMinutes = Math.Clamp(_options.ChallengeLifetimeMinutes, 1, 30);
        int difficultyBits = Math.Clamp(_options.ChallengeDifficultyBits, 1, 28);
        DateTimeOffset expiresAt = DateTimeOffset.FromUnixTimeSeconds(now.AddMinutes(lifetimeMinutes).ToUnixTimeSeconds());

        Span<byte> tokenBytes = stackalloc byte[ChallengeTotalLength];
        tokenBytes[0] = ChallengeTokenVersion;
        System.Buffers.Binary.BinaryPrimitives.WriteInt64BigEndian(tokenBytes.Slice(1, 8), expiresAt.ToUnixTimeSeconds());
        RandomNumberGenerator.Fill(tokenBytes.Slice(9, 16));

        Span<byte> hmac = stackalloc byte[32];
        HMACSHA256.HashData(_challengeSecret, tokenBytes[..ChallengePayloadLength], hmac);
        hmac.CopyTo(tokenBytes[ChallengePayloadLength..]);

        string token = Base64Url.EncodeToString(tokenBytes);
        return (token, difficultyBits, expiresAt);
    }

    public bool TryVerifyChallengeToken(string? challenge, DateTimeOffset now, out DateTimeOffset expiresAtUtc)
    {
        expiresAtUtc = default;
        if (string.IsNullOrEmpty(challenge) ||
            challenge.Contains(':') ||
            !ChallengeTokenRegex().IsMatch(challenge))
        {
            return false;
        }

        Span<byte> tokenBytes = stackalloc byte[ChallengeTotalLength];
        if (!Base64Url.TryDecodeFromChars(challenge, tokenBytes, out int written) ||
            written != ChallengeTotalLength ||
            tokenBytes[0] != ChallengeTokenVersion)
        {
            return false;
        }

        Span<byte> expectedHmac = stackalloc byte[32];
        HMACSHA256.HashData(_challengeSecret, tokenBytes[..ChallengePayloadLength], expectedHmac);
        if (!CryptographicOperations.FixedTimeEquals(expectedHmac, tokenBytes[ChallengePayloadLength..]))
        {
            return false;
        }

        long expiresUnix = System.Buffers.Binary.BinaryPrimitives.ReadInt64BigEndian(tokenBytes.Slice(1, 8));
        try
        {
            expiresAtUtc = DateTimeOffset.FromUnixTimeSeconds(expiresUnix);
        }
        catch (ArgumentOutOfRangeException)
        {
            return false;
        }

        int maxLifetime = Math.Clamp(_options.ChallengeLifetimeMinutes, 1, 30) + 1;
        return expiresAtUtc > now && expiresAtUtc <= now.AddMinutes(maxLifetime);
    }

    public static bool VerifyMicroPow(string challenge, string? nonce, int difficultyBits)
    {
        if (string.IsNullOrEmpty(challenge) ||
            challenge.Contains(':') ||
            string.IsNullOrEmpty(nonce) ||
            !PowNonceRegex().IsMatch(nonce))
        {
            return false;
        }

        int byteCount = Encoding.UTF8.GetByteCount(challenge) + 1 + Encoding.UTF8.GetByteCount(nonce);
        byte[] input = new byte[byteCount];
        int written = Encoding.UTF8.GetBytes(challenge, input);
        input[written++] = (byte)':';
        Encoding.UTF8.GetBytes(nonce, input.AsSpan(written));

        Span<byte> digest = stackalloc byte[32];
        SHA256.HashData(input, digest);

        int zeroBits = 0;
        foreach (byte b in digest)
        {
            if (b == 0)
            {
                zeroBits += 8;
                continue;
            }

            zeroBits += BitOperations.LeadingZeroCount((uint)b) - 24;
            break;
        }

        return zeroBits >= difficultyBits;
    }

    public TicketSubmitResult SubmitTicket(byte[] rawBody, IPAddress clientIp, DateTimeOffset? nowOverride = null)
    {
        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;

        if (!TryParseStrictJson<TicketSubmissionRequest>(rawBody, out TicketSubmissionRequest? request) || request is null)
        {
            return TicketSubmitResult.BadRequest("invalid_json");
        }

        if (!TryVerifyChallengeToken(request.Challenge, now, out DateTimeOffset expiresAtUtc))
        {
            return TicketSubmitResult.BadRequest("invalid_challenge");
        }

        int difficultyBits = Math.Clamp(_options.ChallengeDifficultyBits, 1, 28);
        if (!VerifyMicroPow(request.Challenge!, request.Nonce, difficultyBits))
        {
            return TicketSubmitResult.BadRequest("invalid_pow");
        }

        if (!ValidateEnvelope(request.Envelope, out DiagnosticEnvelopePayload? normalizedEnvelope))
        {
            return TicketSubmitResult.BadRequest("invalid_envelope");
        }

        if (IsChallengeAlreadyUsed(request.Challenge!, now))
        {
            return TicketSubmitResult.BadRequest("replayed_challenge");
        }

        string hashedIp = HashClientIp(clientIp);
        if (!TryConsumeRateLimit(_ticketRateBuckets, _ticketRateGate, hashedIp, _options.TicketRateLimitPerHour, now, out int retryAfterSeconds))
        {
            return TicketSubmitResult.TooManyRequests(retryAfterSeconds);
        }

        if (!TryMarkChallengeUsed(request.Challenge!, expiresAtUtc, now))
        {
            return TicketSubmitResult.BadRequest("replayed_challenge");
        }

        string ticketCode = SaveTicketAtomic(normalizedEnvelope!);
        int retentionDays = Math.Clamp(_options.TicketRetentionDays, 1, 90);
        return TicketSubmitResult.Created(ticketCode, retentionDays);
    }

    // 这里只检查帧边界和可选的收件人指纹。只有管理员私钥持有者能验证认证标签。
    public bool ValidateSampleEnvelopeHeader(ReadOnlySpan<byte> envelope)
    {
        if (envelope.Length <= 64 + 128 || envelope.Length > MaxSampleBodyBytes ||
            !envelope.StartsWith("SSSMPL1\0"u8) ||
            BinaryPrimitives.ReadUInt16BigEndian(envelope[8..]) != 1 ||
            (_allowedSampleKeyId is not null && !envelope[10..30].SequenceEqual(_allowedSampleKeyId)))
        {
            return false;
        }

        int wrappedKeyLength = BinaryPrimitives.ReadUInt16BigEndian(envelope[30..]);
        int headerLength = 64 + wrappedKeyLength;
        // 用实际余量比较无符号长度，避免把不可信的密文长度加到偏移量上。
        return wrappedKeyLength is >= 128 and <= 1024 &&
            envelope.Length > headerLength &&
            BinaryPrimitives.ReadUInt32BigEndian(envelope[(60 + wrappedKeyLength)..]) == envelope.Length - headerLength;
    }

    public SampleSubmitResult SubmitSample(
        byte[] rawBody, IHeaderDictionary headers, IPAddress clientIp, DateTimeOffset? nowOverride = null)
    {
        const string mediaType = "application/octet-stream";
        if (!TryGetSingleHeader(headers, "Content-Type", mediaType.Length, out string contentType) ||
            !contentType.Equals(mediaType, StringComparison.OrdinalIgnoreCase) ||
            !TryGetSingleHeader(headers, "X-SS-Challenge", 76, out string challenge) ||
            !TryGetSingleHeader(headers, "X-SS-Nonce", 64, out string nonce) ||
            !TryGetSingleHeader(headers, "X-SS-Ticket-Code", 64, out string code))
        {
            return SampleSubmitResult.BadRequest("invalid_headers");
        }
        if (!IsValidTicketCode(code, out string ticketCode))
        {
            return SampleSubmitResult.BadRequest("invalid_ticket_code");
        }

        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
        if (!TryVerifyChallengeToken(challenge, now, out DateTimeOffset expiresAtUtc))
        {
            return SampleSubmitResult.BadRequest("invalid_challenge");
        }
        if (!VerifyMicroPow(challenge, nonce, Math.Clamp(_options.ChallengeDifficultyBits, 1, 28)))
        {
            return SampleSubmitResult.BadRequest("invalid_pow");
        }
        if (!ValidateSampleEnvelopeHeader(rawBody))
        {
            return SampleSubmitResult.BadRequest("invalid_sample_envelope");
        }

        string ticketPath = Path.Combine(_ticketsDir, ticketCode + ".ssdiag");
        string samplePath = Path.Combine(_samplesDir, ticketCode + ".sssmpl");
        if (!File.Exists(ticketPath))
        {
            return SampleSubmitResult.TicketNotFound();
        }
        if (File.Exists(samplePath))
        {
            return SampleSubmitResult.Conflict();
        }

        // 限流检查和成功后的入队共用写锁，避免并发请求占用同一个剩余额度。
        lock (_sampleWriteGate)
        {
            int retryAfter = 0;
            Queue<DateTimeOffset>? bucket = IsChallengeAlreadyUsed(challenge, now)
                ? null
                : GetRateLimitBucketLocked(_sampleRateBuckets, HashClientIp(clientIp),
                    _options.SampleRateLimitPerHour, now, out retryAfter);

            // 在返回重放或限流错误之前重验磁盘状态，同一工单的并发请求优先返回 409。
            if (!File.Exists(ticketPath))
            {
                return SampleSubmitResult.TicketNotFound();
            }
            if (File.Exists(samplePath))
            {
                return SampleSubmitResult.Conflict();
            }
            if (bucket is null)
            {
                return SampleSubmitResult.BadRequest("replayed_challenge");
            }
            if (retryAfter > 0)
            {
                return new(429, "rate_limited", RetryAfterSeconds: retryAfter);
            }

            try
            {
                if (!HasSampleStorageSpace(rawBody.Length))
                {
                    return SampleSubmitResult.StorageFull();
                }
                if (!TryMarkChallengeUsed(challenge, expiresAtUtc, now))
                {
                    return SampleSubmitResult.BadRequest("replayed_challenge");
                }

                SaveSampleAtomic(samplePath, rawBody);
                // 仅在原子发布成功后计入限流，容量不足、磁盘写满和竞争失败均不扣额度。
                bucket.Enqueue(now);
                return new(201, null, ticketCode, SampleRetentionDays);
            }
            catch (IOException) when (File.Exists(samplePath))
            {
                return SampleSubmitResult.Conflict();
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning("无法写入加密样本，请检查存储空间与目录权限。");
                return SampleSubmitResult.StorageFull();
            }
        }
    }

    private static bool TryGetSingleHeader(IHeaderDictionary headers, string name, int maxLength, out string value)
    {
        value = string.Empty;
        // 反向代理可能已将多个同名头合并为以逗号分隔的单个值。
        if (!headers.TryGetValue(name, out var values) || values.Count != 1 ||
            values[0] is not string text || string.IsNullOrWhiteSpace(text) || text.Length > maxLength || text.Contains(','))
        {
            return false;
        }
        value = text;
        return true;
    }

    public PulseSubmitResult SubmitPulse(byte[] rawBody, IPAddress clientIp, DateTimeOffset? nowOverride = null)
    {
        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;

        if (!TryParseStrictJson<PulseEventRequest>(rawBody, out PulseEventRequest? request) || request is null)
        {
            return PulseSubmitResult.BadRequest("invalid_json");
        }

        if (!ValidatePulseEvent(request, out object? normalizedRecord))
        {
            return PulseSubmitResult.BadRequest("invalid_pulse_payload");
        }

        string hashedIp = HashClientIp(clientIp);
        if (!TryConsumeRateLimit(_pulseRateBuckets, _pulseRateGate, hashedIp, _options.PulseRateLimitPerHour, now, out int retryAfterSeconds))
        {
            return PulseSubmitResult.TooManyRequests(retryAfterSeconds);
        }

        AppendPulseLineAtomic(now, normalizedRecord!);
        return PulseSubmitResult.Accepted();
    }

    public (bool ValidCode, bool Exists, byte[]? JsonBytes) TryReadTicket(string? code)
    {
        if (!IsValidTicketCode(code, out string normalizedCode))
        {
            return (false, false, null);
        }

        string path = Path.Combine(_ticketsDir, normalizedCode + ".ssdiag");
        if (!File.Exists(path))
        {
            return (true, false, null);
        }

        return (true, true, File.ReadAllBytes(path));
    }

    public (bool ValidCode, SampleMetadata? Metadata, byte[]? Bytes) TryReadSample(string? code, bool metadataOnly)
    {
        if (!IsValidTicketCode(code, out string normalizedCode))
        {
            return (false, null, null);
        }

        lock (_sampleWriteGate)
        {
            FileInfo file = new(Path.Combine(_samplesDir, normalizedCode + ".sssmpl"));
            if (!file.Exists || file.Length > MaxSampleBodyBytes)
            {
                return (true, null, null);
            }

            SampleMetadata metadata = new(normalizedCode, true, file.Length, file.LastWriteTimeUtc);
            return (true, metadata, metadataOnly ? null : File.ReadAllBytes(file.FullName));
        }
    }

    public (bool ValidCode, bool Deleted, string? NormalizedCode) TryDeleteTicket(string? code) =>
        TryDeleteArtifact(code, _ticketsDir, ".ssdiag");

    public (bool ValidCode, bool Deleted, string? NormalizedCode) TryDeleteSample(string? code) =>
        TryDeleteArtifact(code, _samplesDir, ".sssmpl");

    private (bool ValidCode, bool Deleted, string? NormalizedCode) TryDeleteArtifact(string? code, string directory, string extension)
    {
        if (!IsValidTicketCode(code, out string normalizedCode))
        {
            return (false, false, null);
        }

        string path = Path.Combine(directory, normalizedCode + extension);
        lock (_sampleWriteGate)
        {
            if (!File.Exists(path))
            {
                return (true, false, normalizedCode);
            }

            File.Delete(path);
            return (true, true, normalizedCode);
        }
    }

    public PulseSummaryReport BuildPulseSummary(int days, DateTimeOffset? nowOverride = null)
    {
        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
        DateTime todayUtc = now.UtcDateTime.Date;
        DateTime fromDateUtc = todayUtc.AddDays(-(days - 1));

        Dictionary<string, int> failureByReason = new(StringComparer.Ordinal);
        Dictionary<(string ReasonCode, string HResult), int> failureDetails = new();
        Dictionary<(string AppId, string ItemId, string FileSha256), WorkshopAggregate> workshopTotals = new();

        int totalEvents = 0;
        int failureCount = 0;
        int workshopCount = 0;

        for (int offset = 0; offset < days; offset++)
        {
            DateTime targetDay = fromDateUtc.AddDays(offset);
            string filePath = Path.Combine(_pulseDir, $"pulse-{targetDay:yyyyMMdd}.jsonl");
            if (!File.Exists(filePath))
            {
                continue;
            }

            foreach (string line in File.ReadLines(filePath, Encoding.UTF8))
            {
                if (string.IsNullOrWhiteSpace(line))
                {
                    continue;
                }

                try
                {
                    using JsonDocument doc = JsonDocument.Parse(line);
                    JsonElement root = doc.RootElement;
                    if (root.ValueKind != JsonValueKind.Object)
                    {
                        continue;
                    }

                    string? kind = root.TryGetProperty("eventKind", out JsonElement kindEl) && kindEl.ValueKind == JsonValueKind.String
                        ? kindEl.GetString()
                        : null;
                    if (string.Equals(kind, "Failure", StringComparison.Ordinal))
                    {
                        totalEvents++;
                        failureCount++;
                        string reason = ReadStringProperty(root, "reasonCode") ?? "UNKNOWN";
                        string hresult = ReadStringProperty(root, "hresult") ?? string.Empty;
                        failureByReason[reason] = failureByReason.TryGetValue(reason, out int c) ? c + 1 : 1;
                        (string, string) detailKey = (reason, hresult);
                        failureDetails[detailKey] = failureDetails.TryGetValue(detailKey, out int dc) ? dc + 1 : 1;
                    }
                    else if (string.Equals(kind, "WorkshopHeuristic", StringComparison.Ordinal))
                    {
                        totalEvents++;
                        workshopCount++;
                        string appId = ReadStringProperty(root, "workshopAppId") ?? string.Empty;
                        string itemId = ReadStringProperty(root, "workshopItemId") ?? string.Empty;
                        string sha256 = ReadStringProperty(root, "fileSha256") ?? string.Empty;
                        (string, string, string) key = (appId, itemId, sha256);

                        if (!workshopTotals.TryGetValue(key, out WorkshopAggregate? agg))
                        {
                            agg = new WorkshopAggregate();
                            workshopTotals[key] = agg;
                        }

                        agg.Count++;
                        if (root.TryGetProperty("ruleIds", out JsonElement ruleIdsEl) && ruleIdsEl.ValueKind == JsonValueKind.Array)
                        {
                            foreach (JsonElement ruleEl in ruleIdsEl.EnumerateArray())
                            {
                                if (ruleEl.ValueKind == JsonValueKind.String && ruleEl.GetString() is { Length: > 0 } ruleId)
                                {
                                    agg.RuleIds.Add(ruleId);
                                }
                            }
                        }
                    }
                }
                catch (JsonException)
                {
                    // 忽略单行异常 JSON，防止坏行阻断聚合查询
                }
            }
        }

        List<FailureReasonCount> reasonList = failureByReason
            .OrderByDescending(kv => kv.Value)
            .ThenBy(kv => kv.Key, StringComparer.Ordinal)
            .Select(kv => new FailureReasonCount(kv.Key, kv.Value))
            .ToList();

        List<FailureDetailCount> detailList = failureDetails
            .OrderByDescending(kv => kv.Value)
            .ThenBy(kv => kv.Key.ReasonCode, StringComparer.Ordinal)
            .Select(kv => new FailureDetailCount(kv.Key.ReasonCode, kv.Key.HResult, kv.Value))
            .Take(100)
            .ToList();

        List<WorkshopHeuristicRank> workshopTop = workshopTotals
            .OrderByDescending(kv => kv.Value.Count)
            .ThenBy(kv => kv.Key.AppId, StringComparer.Ordinal)
            .ThenBy(kv => kv.Key.ItemId, StringComparer.Ordinal)
            .Take(100)
            .Select(kv => new WorkshopHeuristicRank(
                kv.Key.AppId,
                kv.Key.ItemId,
                kv.Key.FileSha256,
                kv.Value.Count,
                kv.Value.RuleIds.OrderBy(id => id, StringComparer.Ordinal).ToList()))
            .ToList();

        return new PulseSummaryReport(
            days,
            fromDateUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            todayUtc.ToString("yyyy-MM-dd", CultureInfo.InvariantCulture),
            totalEvents,
            failureCount,
            workshopCount,
            reasonList,
            detailList,
            workshopTop);
    }

    public (int DeletedTickets, int DeletedPulseFiles, int DeletedSamples, int DeletedSampleTemps) PurgeExpiredArtifacts(
        DateTimeOffset? nowOverride = null)
    {
        DateTimeOffset now = nowOverride ?? DateTimeOffset.UtcNow;
        int pulseRetentionDays = Math.Clamp(_options.PulseRetentionDays, 1, 365);
        DateTime pulseDateCutoff = now.UtcDateTime.Date.AddDays(-pulseRetentionDays);

        int deletedTickets = PurgeOlderFiles(_ticketsDir, "*.ssdiag", now.AddDays(-Math.Clamp(_options.TicketRetentionDays, 1, 90)));
        int deletedSamples = PurgeOlderFiles(_samplesDir, "*.sssmpl", now.AddDays(-SampleRetentionDays));
        int deletedSampleTemps = PurgeOlderFiles(_samplesDir, ".tmp-*", now.AddHours(-1));

        int deletedPulse = 0;
        if (Directory.Exists(_pulseDir))
        {
            foreach (string file in Directory.EnumerateFiles(_pulseDir, "pulse-*.jsonl", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    string name = Path.GetFileNameWithoutExtension(file);
                    bool expired;
                    if (name.Length == "pulse-YYYYMMDD".Length &&
                        DateTime.TryParseExact(name.AsSpan("pulse-".Length), "yyyyMMdd", CultureInfo.InvariantCulture, DateTimeStyles.None, out DateTime parsedDate))
                    {
                        expired = parsedDate.Date <= pulseDateCutoff;
                    }
                    else
                    {
                        DateTimeOffset modified = new(File.GetLastWriteTimeUtc(file), TimeSpan.Zero);
                        expired = modified <= now.AddDays(-pulseRetentionDays);
                    }

                    if (expired)
                    {
                        File.Delete(file);
                        deletedPulse++;
                    }
                }
                catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
                {
                    _logger.LogWarning("清理过期脉冲日志文件失败：{File}", Path.GetFileName(file));
                }
            }
        }

        return (deletedTickets, deletedPulse, deletedSamples, deletedSampleTemps);
    }

    private int PurgeOlderFiles(string directory, string pattern, DateTimeOffset cutoff)
    {
        if (!Directory.Exists(directory))
        {
            return 0;
        }

        int deleted = 0;
        foreach (string file in Directory.EnumerateFiles(directory, pattern, SearchOption.TopDirectoryOnly))
        {
            try
            {
                lock (_sampleWriteGate)
                {
                    if (File.Exists(file) && File.GetLastWriteTimeUtc(file) <= cutoff.UtcDateTime)
                    {
                        File.Delete(file);
                        deleted++;
                    }
                }
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                _logger.LogWarning("清理过期文件失败，文件类型 {Pattern}。", pattern);
            }
        }
        return deleted;
    }

    public static IPAddress ResolveClientIp(HttpContext context)
    {
        IPAddress? remote = context.Connection.RemoteIpAddress;
        if (remote is not null && IPAddress.IsLoopback(remote) &&
            context.Request.Headers.TryGetValue("X-Real-IP", out Microsoft.Extensions.Primitives.StringValues values) &&
            values.Count == 1)
        {
            string? candidate = values[0]?.Trim();
            if (!string.IsNullOrEmpty(candidate) && IPAddress.TryParse(candidate, out IPAddress? parsed))
            {
                return NormalizeIp(parsed);
            }
        }

        return remote is not null ? NormalizeIp(remote) : IPAddress.Loopback;
    }

    public static async Task<(byte[]? Bytes, bool TooLarge)> ReadBoundedBodyAsync(
        HttpRequest request,
        int maxBytes,
        CancellationToken cancellationToken)
    {
        long? contentLength = request.ContentLength;
        if (contentLength > maxBytes)
        {
            return (null, true);
        }

        using MemoryStream buffer = new(contentLength is > 0 ? (int)Math.Min(contentLength.Value, 64 * 1024) : 1024);
        byte[] chunk = new byte[4096];
        int totalRead = 0;

        while (true)
        {
            int read;
            try
            {
                read = await request.Body.ReadAsync(chunk, cancellationToken);
            }
            catch (BadHttpRequestException ex) when (ex.StatusCode == StatusCodes.Status413PayloadTooLarge)
            {
                // 分块传输没有预先声明的总长度，Kestrel 可能在读取中途触发限制。
                return (null, true);
            }
            if (read == 0)
            {
                break;
            }

            totalRead += read;
            if (totalRead > maxBytes)
            {
                return (null, true);
            }

            buffer.Write(chunk, 0, read);
        }

        return (buffer.Length == buffer.Capacity ? buffer.GetBuffer() : buffer.ToArray(), false);
    }

    private static IPAddress NormalizeIp(IPAddress address) =>
        address.IsIPv4MappedToIPv6 ? address.MapToIPv4() : address;

    private string HashClientIp(IPAddress clientIp)
    {
        Span<byte> hash = stackalloc byte[32];
        HMACSHA256.HashData(_ephemeralIpHashKey, clientIp.GetAddressBytes(), hash);
        return Convert.ToHexString(hash);
    }

    private static bool TryConsumeRateLimit(
        Dictionary<string, Queue<DateTimeOffset>> buckets,
        object gate,
        string hashedIp,
        int limitPerHour,
        DateTimeOffset now,
        out int retryAfterSeconds)
    {
        lock (gate)
        {
            Queue<DateTimeOffset> bucket = GetRateLimitBucketLocked(buckets, hashedIp, limitPerHour, now, out retryAfterSeconds);
            if (retryAfterSeconds > 0)
            {
                return false;
            }

            bucket.Enqueue(now);
            return true;
        }
    }

    // 调用方持有该限流桶的锁，并在成功接收后入队。
    private static Queue<DateTimeOffset> GetRateLimitBucketLocked(
        Dictionary<string, Queue<DateTimeOffset>> buckets,
        string hashedIp,
        int limitPerHour,
        DateTimeOffset now,
        out int retryAfterSeconds)
    {
        retryAfterSeconds = 0;
        int effectiveLimit = Math.Max(1, limitPerHour);
        DateTimeOffset windowStart = now.AddHours(-1);

        if (buckets.Count >= MaxRateLimitBuckets && !buckets.ContainsKey(hashedIp))
        {
            List<string> emptyKeys = [];
            foreach ((string key, Queue<DateTimeOffset> q) in buckets)
            {
                while (q.Count > 0 && q.Peek() <= windowStart)
                {
                    q.Dequeue();
                }
                if (q.Count == 0)
                {
                    emptyKeys.Add(key);
                }
            }
            foreach (string key in emptyKeys)
            {
                buckets.Remove(key);
            }

            if (buckets.Count >= MaxRateLimitBuckets)
            {
                string? oldestKey = buckets.Keys.FirstOrDefault();
                if (oldestKey is not null)
                {
                    buckets.Remove(oldestKey);
                }
            }
        }

        if (!buckets.TryGetValue(hashedIp, out Queue<DateTimeOffset>? queue))
        {
            queue = new Queue<DateTimeOffset>();
            buckets[hashedIp] = queue;
        }

        while (queue.Count > 0 && queue.Peek() <= windowStart)
        {
            queue.Dequeue();
        }

        if (queue.Count >= effectiveLimit)
        {
            DateTimeOffset oldest = queue.Peek();
            int waitSeconds = (int)Math.Ceiling((oldest.AddHours(1) - now).TotalSeconds);
            retryAfterSeconds = Math.Max(1, waitSeconds);
        }

        return queue;
    }

    private bool IsChallengeAlreadyUsed(string challenge, DateTimeOffset now)
    {
        lock (_replayGate)
        {
            PruneReplayCacheLocked(now);
            return _usedChallenges.ContainsKey(challenge);
        }
    }

    private bool TryMarkChallengeUsed(string challenge, DateTimeOffset expiresAtUtc, DateTimeOffset now)
    {
        lock (_replayGate)
        {
            PruneReplayCacheLocked(now);
            if (_usedChallenges.ContainsKey(challenge))
            {
                return false;
            }

            int capacity = Math.Clamp(_options.ReplayCacheCapacity, 1000, 1_000_000);
            while (_usedChallenges.Count >= capacity && _challengeQueue.Count > 0)
            {
                (string oldest, _) = _challengeQueue.Dequeue();
                _usedChallenges.Remove(oldest);
            }

            _usedChallenges[challenge] = expiresAtUtc;
            _challengeQueue.Enqueue((challenge, expiresAtUtc));
            return true;
        }
    }

    private void PruneReplayCacheLocked(DateTimeOffset now)
    {
        while (_challengeQueue.Count > 0 && _challengeQueue.Peek().ExpiresAt <= now)
        {
            (string expired, DateTimeOffset expiresAt) = _challengeQueue.Dequeue();
            if (_usedChallenges.TryGetValue(expired, out DateTimeOffset recorded) && recorded == expiresAt)
            {
                _usedChallenges.Remove(expired);
            }
        }
    }

    private string SaveTicketAtomic(DiagnosticEnvelopePayload envelope)
    {
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(envelope, CompactJsonOptions);
        string tempPath = Path.Combine(_ticketsDir, ".tmp-" + Guid.NewGuid().ToString("N"));
        try
        {
            using (FileStream fs = new(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(jsonBytes);
                fs.Flush(flushToDisk: true);
            }
            SetPrivateFileMode(tempPath);

            lock (_ticketWriteGate)
            {
                for (int attempt = 0; attempt < 32; attempt++)
                {
                    string code = GenerateTicketCode();
                    string finalPath = Path.Combine(_ticketsDir, code + ".ssdiag");
                    if (File.Exists(finalPath) || File.Exists(Path.Combine(_samplesDir, code + ".sssmpl")))
                    {
                        continue;
                    }

                    File.Move(tempPath, finalPath, overwrite: false);
                    return code;
                }
            }

            throw new IOException("无法在有限次数内分配唯一工单短码。");
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private bool HasSampleStorageSpace(int incomingBytes)
    {
        long remaining = _options.MaxSamplesStorageBytes;
        if (remaining < incomingBytes)
        {
            return false;
        }

        // 目录中的临时文件同样占用空间。逐项扣除，避免加总溢出。
        remaining -= incomingBytes;
        foreach (FileInfo file in new DirectoryInfo(_samplesDir).EnumerateFiles())
        {
            if (file.Length > remaining)
            {
                return false;
            }
            remaining -= file.Length;
        }
        return true;
    }

    private void SaveSampleAtomic(string samplePath, byte[] envelope)
    {
        string tempPath = Path.Combine(_samplesDir, ".tmp-" + Guid.NewGuid().ToString("N"));
        FileStreamOptions options = new() { Mode = FileMode.CreateNew, Access = FileAccess.Write, Share = FileShare.None };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        try
        {
            using (FileStream stream = new(tempPath, options))
            {
                stream.Write(envelope);
                stream.Flush(flushToDisk: true);
            }
            SetPrivateFileMode(tempPath);
            File.Move(tempPath, samplePath, overwrite: false);
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private void AppendPulseLineAtomic(DateTimeOffset now, object normalizedRecord)
    {
        string filePath = Path.Combine(_pulseDir, $"pulse-{now.UtcDateTime:yyyyMMdd}.jsonl");
        byte[] jsonBytes = JsonSerializer.SerializeToUtf8Bytes(normalizedRecord, CompactJsonOptions);

        lock (_pulseWriteGate)
        {
            bool creating = !File.Exists(filePath);
            using FileStream fs = new(filePath, FileMode.Append, FileAccess.Write, FileShare.Read);
            fs.Write(jsonBytes);
            fs.WriteByte((byte)'\n');
            fs.Flush(flushToDisk: true);
            if (creating)
            {
                SetPrivateFileMode(filePath);
            }
        }
    }

    private static string GenerateTicketCode()
    {
        Span<char> buffer = stackalloc char[12];
        buffer[0] = 'S';
        buffer[1] = 'S';
        buffer[2] = '-';
        for (int i = 0; i < 4; i++)
        {
            buffer[3 + i] = TicketAlphabet[RandomNumberGenerator.GetInt32(TicketAlphabet.Length)];
        }
        buffer[7] = '-';
        for (int i = 0; i < 4; i++)
        {
            buffer[8 + i] = TicketAlphabet[RandomNumberGenerator.GetInt32(TicketAlphabet.Length)];
        }
        return new string(buffer);
    }

    private static bool IsValidTicketCode(string? code, out string normalizedCode)
    {
        normalizedCode = string.Empty;
        if (string.IsNullOrWhiteSpace(code))
        {
            return false;
        }

        string trimmed = code.Trim().ToUpperInvariant();
        if (!TicketCodeRegex().IsMatch(trimmed))
        {
            return false;
        }

        normalizedCode = trimmed;
        return true;
    }

    private static bool ValidateEnvelope(DiagnosticEnvelopePayload? envelope, out DiagnosticEnvelopePayload? normalized)
    {
        normalized = null;
        if (envelope is null ||
            !string.Equals(envelope.Magic, "SSDIAG1", StringComparison.Ordinal) ||
            string.IsNullOrEmpty(envelope.KeyId) ||
            !KeyIdRegex().IsMatch(envelope.KeyId))
        {
            return false;
        }

        if (!TryDecodeBoundedBase64(envelope.WrappedKeyBase64, 128, 1024, out _) ||
            !TryDecodeBoundedBase64(envelope.NonceBase64, 12, 12, out _) ||
            !TryDecodeBoundedBase64(envelope.TagBase64, 16, 16, out _) ||
            !TryDecodeBoundedBase64(envelope.CiphertextBase64, 1, 786_432, out _))
        {
            return false;
        }

        normalized = new DiagnosticEnvelopePayload
        {
            Magic = "SSDIAG1",
            KeyId = envelope.KeyId.ToUpperInvariant(),
            WrappedKeyBase64 = envelope.WrappedKeyBase64,
            NonceBase64 = envelope.NonceBase64,
            TagBase64 = envelope.TagBase64,
            CiphertextBase64 = envelope.CiphertextBase64
        };
        return true;
    }

    private static bool TryDecodeBoundedBase64(string? value, int minBytes, int maxBytes, out byte[] decoded)
    {
        decoded = [];
        if (string.IsNullOrEmpty(value) || value.Length > maxBytes * 2)
        {
            return false;
        }

        try
        {
            byte[] raw = Convert.FromBase64String(value);
            if (raw.Length < minBytes || raw.Length > maxBytes)
            {
                return false;
            }
            decoded = raw;
            return true;
        }
        catch (FormatException)
        {
            return false;
        }
    }

    private static bool ValidatePulseEvent(PulseEventRequest request, out object? normalizedRecord)
    {
        normalizedRecord = null;
        if (request.SchemaVersion != 1)
        {
            return false;
        }

        if (!string.Equals(request.EventKind, "Failure", StringComparison.Ordinal) &&
            !string.Equals(request.EventKind, "WorkshopHeuristic", StringComparison.Ordinal))
        {
            return false;
        }

        if (!IsSafeAsciiToken(request.AppVersion, required: true, maxLength: 32) ||
            !IsSafeAsciiToken(request.OsBuild, required: true, maxLength: 64))
        {
            return false;
        }

        bool isFailure = string.Equals(request.EventKind, "Failure", StringComparison.Ordinal);
        bool isWorkshop = string.Equals(request.EventKind, "WorkshopHeuristic", StringComparison.Ordinal);

        if (!IsSafeAsciiToken(request.ReasonCode, required: isFailure, maxLength: 64) ||
            !IsSafeAsciiToken(request.HResult, required: false, maxLength: 32) ||
            !IsSafeDigits(request.WorkshopAppId, required: isWorkshop, maxLength: 20) ||
            !IsSafeDigits(request.WorkshopItemId, required: isWorkshop, maxLength: 20) ||
            !IsSafeOptionalSha256(request.FileSha256, out string? normalizedSha256))
        {
            return false;
        }

        List<string>? normalizedRuleIds = null;
        if (request.RuleIds is not null)
        {
            if (request.RuleIds.Count > 32)
            {
                return false;
            }

            normalizedRuleIds = new List<string>(request.RuleIds.Count);
            foreach (string? ruleId in request.RuleIds)
            {
                if (!IsSafeAsciiToken(ruleId, required: true, maxLength: 64))
                {
                    return false;
                }
                normalizedRuleIds.Add(ruleId!);
            }
        }

        normalizedRecord = new
        {
            schemaVersion = request.SchemaVersion,
            appVersion = request.AppVersion,
            osBuild = request.OsBuild,
            eventKind = request.EventKind,
            reasonCode = string.IsNullOrEmpty(request.ReasonCode) ? null : request.ReasonCode,
            hresult = string.IsNullOrEmpty(request.HResult) ? null : request.HResult,
            workshopAppId = string.IsNullOrEmpty(request.WorkshopAppId) ? null : request.WorkshopAppId,
            workshopItemId = string.IsNullOrEmpty(request.WorkshopItemId) ? null : request.WorkshopItemId,
            fileSha256 = normalizedSha256,
            ruleIds = normalizedRuleIds
        };
        return true;
    }

    private static bool HasForbiddenCharacters(string value)
    {
        if (value.Contains("..", StringComparison.Ordinal))
        {
            return true;
        }

        foreach (char c in value)
        {
            if (c is '/' or '\\' or ':' || char.IsControl(c))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsSafeAsciiToken(string? value, bool required, int maxLength)
    {
        if (value is null)
        {
            return !required;
        }

        if (HasForbiddenCharacters(value))
        {
            return false;
        }

        if (value.Length == 0)
        {
            return !required;
        }

        return value.Length <= maxLength && SafeTokenRegex().IsMatch(value);
    }

    private static bool IsSafeDigits(string? value, bool required, int maxLength)
    {
        if (value is null)
        {
            return !required;
        }

        if (HasForbiddenCharacters(value))
        {
            return false;
        }

        if (value.Length == 0)
        {
            return !required;
        }

        return value.Length <= maxLength && DigitsOnlyRegex().IsMatch(value);
    }

    private static bool IsSafeOptionalSha256(string? value, out string? normalized)
    {
        normalized = null;
        if (value is null)
        {
            return true;
        }

        if (HasForbiddenCharacters(value))
        {
            return false;
        }

        if (value.Length == 0)
        {
            return true;
        }

        if (!Sha256Regex().IsMatch(value))
        {
            return false;
        }

        normalized = value.ToUpperInvariant();
        return true;
    }

    private static bool TryParseStrictJson<T>(byte[] rawBytes, out T? value)
    {
        value = default;
        if (rawBytes.Length == 0)
        {
            return false;
        }

        try
        {
            RejectDuplicateProperties(rawBytes);
            value = JsonSerializer.Deserialize<T>(rawBytes, StrictJsonOptions);
            return value is not null;
        }
        catch (Exception ex) when (ex is JsonException or InvalidDataException)
        {
            return false;
        }
    }

    private static void RejectDuplicateProperties(byte[] bytes)
    {
        using JsonDocument doc = JsonDocument.Parse(bytes, new JsonDocumentOptions
        {
            MaxDepth = 8,
            AllowTrailingCommas = false,
            CommentHandling = JsonCommentHandling.Disallow
        });
        Walk(doc.RootElement);

        static void Walk(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                HashSet<string> names = new(StringComparer.Ordinal);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                    {
                        throw new InvalidDataException("Duplicate JSON property.");
                    }
                    Walk(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement item in element.EnumerateArray())
                {
                    Walk(item);
                }
            }
        }
    }

    private static string? ReadStringProperty(JsonElement obj, string name) =>
        obj.TryGetProperty(name, out JsonElement prop) && prop.ValueKind == JsonValueKind.String
            ? prop.GetString()
            : null;

    private static string ComputeETag(byte[] bytes) =>
        $"\"{Convert.ToHexString(SHA256.HashData(bytes))}\"";

    private static byte[] LoadOrCreateChallengeSecret(string path)
    {
        if (File.Exists(path))
        {
            byte[] existing = File.ReadAllBytes(path);
            if (existing.Length != 32)
            {
                throw new InvalidDataException($"Challenge 密钥文件长度非法（期望 32 字节，实际 {existing.Length} 字节）。");
            }
            SetPrivateFileMode(path);
            return existing;
        }

        byte[] generated = RandomNumberGenerator.GetBytes(32);
        string tempPath = path + ".tmp-" + Guid.NewGuid().ToString("N");
        try
        {
            using (FileStream fs = new(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                fs.Write(generated);
                fs.Flush(flushToDisk: true);
            }
            SetPrivateFileMode(tempPath);
            File.Move(tempPath, path, overwrite: false);
            return generated;
        }
        catch (IOException) when (File.Exists(path))
        {
            byte[] existing = File.ReadAllBytes(path);
            if (existing.Length != 32)
            {
                throw new InvalidDataException("Challenge 密钥文件长度非法。");
            }
            return existing;
        }
        finally
        {
            if (File.Exists(tempPath))
            {
                File.Delete(tempPath);
            }
        }
    }

    private static void EnsureDirectory(string path, bool isPrivate)
    {
        Directory.CreateDirectory(path);
        if (!OperatingSystem.IsWindows())
        {
            UnixFileMode mode = isPrivate
                ? UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute
                : UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
                  UnixFileMode.GroupRead | UnixFileMode.GroupExecute;
            File.SetUnixFileMode(path, mode);
        }
    }

    private static void SetPrivateFileMode(string path)
    {
        if (!OperatingSystem.IsWindows())
        {
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite);
        }
    }

    private sealed class WorkshopAggregate
    {
        public int Count { get; set; }
        public HashSet<string> RuleIds { get; } = new(StringComparer.Ordinal);
    }
}

public sealed record TicketSubmitResult(
    int StatusCode,
    string? TicketCode,
    int ExpiresInDays,
    string? ErrorCode,
    int RetryAfterSeconds)
{
    public static TicketSubmitResult Created(string code, int days) => new(201, code, days, null, 0);
    public static TicketSubmitResult BadRequest(string errorCode) => new(400, null, 0, errorCode, 0);
    public static TicketSubmitResult TooManyRequests(int retryAfterSeconds) => new(429, null, 0, "rate_limited", retryAfterSeconds);
}

public sealed record SampleMetadata(string TicketCode, bool Exists, long SizeBytes, DateTimeOffset StoredAtUtc);

public sealed record SampleSubmitResult(
    int StatusCode,
    string? ErrorCode,
    string? TicketCode = null,
    int ExpiresInDays = 0,
    int RetryAfterSeconds = 0)
{
    public static SampleSubmitResult BadRequest(string error) => new(400, error);
    public static SampleSubmitResult TicketNotFound() => new(404, "ticket_not_found");
    public static SampleSubmitResult Conflict() => new(409, "sample_already_exists");
    public static SampleSubmitResult StorageFull() => new(507, "sample_storage_full");
}

public sealed record PulseSubmitResult(int StatusCode, string? ErrorCode, int RetryAfterSeconds)
{
    public static PulseSubmitResult Accepted() => new(202, null, 0);
    public static PulseSubmitResult BadRequest(string errorCode) => new(400, errorCode, 0);
    public static PulseSubmitResult TooManyRequests(int retryAfterSeconds) => new(429, "rate_limited", retryAfterSeconds);
}

public sealed record FailureReasonCount(string ReasonCode, int Count);

public sealed record FailureDetailCount(string ReasonCode, string HResult, int Count);

public sealed record WorkshopHeuristicRank(
    string WorkshopAppId,
    string WorkshopItemId,
    string FileSha256,
    int Count,
    List<string> RuleIds);

public sealed record PulseSummaryReport(
    int Days,
    string FromDateUtc,
    string ToDateUtc,
    int TotalEvents,
    int FailureCount,
    int WorkshopHeuristicCount,
    List<FailureReasonCount> FailureReasonCounts,
    List<FailureDetailCount> FailureDetails,
    List<WorkshopHeuristicRank> WorkshopHeuristicTop);
