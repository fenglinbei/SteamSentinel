using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using SteamSentinel.App;
using SteamSentinel.App.Controls;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Telemetry;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.4 客户端 L2 加密样本上传（CloudTelemetryClient）、
    /// 2A 独立开关极简 UI（ClosureTriageCard / DiagnosticTicketDialog / MainWindow 透传）
    /// 及 V054.* 双语资源自检。
    /// </summary>
    private static async Task TestV054SampleUiAndClientAsync(string root)
    {
        string work = Path.Combine(root, "v054-sample-ui-client-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            TestV054LocalizationResources();
            await TestV054CloudTelemetrySampleUploadAsync(work);
            await UiFixtureApplication.RunOnStaApplicationAsync(async _ =>
            {
                TestV054ClosureTriageCardSampleSwitchUi();
                await TestV054DiagnosticTicketDialogAndMainWindowAsync(work);
            });
        }
        finally
        {
            try
            {
                if (Directory.Exists(work))
                {
                    Directory.Delete(work, recursive: true);
                }
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }
    }

    private sealed class V054MockHttpHandler(
        Func<HttpRequestMessage, CancellationToken, Task<HttpResponseMessage>> handler) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return handler(request, cancellationToken);
        }
    }

    private static string? ReadSingleHeader(HttpRequestMessage request, string name) =>
        request.Headers.TryGetValues(name, out IEnumerable<string>? values)
            ? values.FirstOrDefault()
            : null;

    private static HttpResponseMessage MakeJsonResponse(HttpStatusCode statusCode, object payload) =>
        new(statusCode)
        {
            Content = new StringContent(JsonSerializer.Serialize(payload), Encoding.UTF8, "application/json")
        };

    private static ClosureBlockerItem CreateV054Blocker(
        string localPath,
        ClosureBlockReason reason,
        long fileSizeBytes,
        string? sha256 = null,
        string errorCode = "closure.resident_unknown_payload")
    {
        string fileName = Path.GetFileName(localPath);
        return new ClosureBlockerItem(
            DisplayPath: SteamAlertClosurePreflight.FormatMaskedDisplayPath(localPath),
            LocalPath: localPath,
            FileName: fileName,
            Reason: reason,
            ErrorCode: errorCode,
            IsRunning: false,
            HasAutostartReference: false,
            IsSigned: false,
            FileSizeBytes: fileSizeBytes,
            Sha256: sha256,
            Fingerprint: new ClosureBlockerFingerprint(
                IsManagedPe: false,
                ManifestResourceCount: 0,
                PInvokeHits: [],
                LoadsSiblingAssembly: false,
                FamilyTokenIds: [],
                ReadStatus: "Ok",
                SizeBucket: SteamAlertClosurePreflight.BucketFileSize(fileSizeBytes)));
    }

    private static ClosurePreflightSnapshot CreateV054Snapshot(IReadOnlyList<ClosureBlockerItem> blockers) =>
        new(
            IsBlocked: true,
            SummaryErrorCode: blockers.FirstOrDefault()?.ErrorCode ?? "closure.resident_unknown_payload",
            Blockers: blockers,
            PlaceholderNotes: [],
            IncompleteChecks: [],
            CheckedAtUtc: new DateTimeOffset(2026, 12, 24, 2, 0, 0, TimeSpan.Zero));

    private static bool ContainsV054ForbiddenL3Text(FrameworkElement root)
    {
        string[] forbidden =
        [
            "打开位置", "打开文件位置", "Open location", "Open file location", "Open folder",
            "离线包", "离线ZIP", "离线导出", "Export ZIP", "保存到本地", "Save locally", "Export package"
        ];
        IEnumerable<string> texts = UiLayoutHarness.Descendants<Button>(root)
            .Select(button => button.Content?.ToString() ?? string.Empty)
            .Concat(UiLayoutHarness.Descendants<TextBlock>(root).Select(block => block.Text ?? string.Empty))
            .Concat(UiLayoutHarness.Descendants<CheckBox>(root).Select(box => box.Content?.ToString() ?? string.Empty));
        return texts.Any(text => forbidden.Any(bad => text.Contains(bad, StringComparison.OrdinalIgnoreCase)));
    }

    private static bool HasCjkCharacters(string? text) =>
        !string.IsNullOrEmpty(text) && Regex.IsMatch(text, @"[\u4e00-\u9fff]");

    private static bool ShouldAssertUserNameAbsentInJson(string? userName)
    {
        if (string.IsNullOrWhiteSpace(userName) || userName.Length < 3)
        {
            return false;
        }

        // 避开极端环境下与固定 JSON 字段/目录词重叠的短词，常规用户名均执行严格检测。
        const string schemaWords =
            "schemaversion ticketcode samplecode storedbytes expiresindays uploadedatutc " +
            "appversion samplecount totalrawbytes samples entryname sha256 sizebytes maskedpath " +
            "sanitizedfilename closurereason closureerrorcode managedcodefingerprint skippeditems " +
            "reason unknownpayload localappdata temp";
        return !schemaWords.Contains(userName, StringComparison.OrdinalIgnoreCase);
    }

    private static void TestV054LocalizationResources()
    {
        (string Key, object?[] Args)[] entries =
        [
            ("V054.Sample.OfflineBlocked", []),
            ("V054.Sample.InvalidTicketCode", []),
            ("V054.Sample.NoneSelected", []),
            ("V054.Sample.Error.TicketNotFound", []),
            ("V054.Sample.Error.AlreadyUploaded", []),
            ("V054.Sample.Error.PayloadTooLarge", [16]),
            ("V054.Sample.Error.RateLimited", []),
            ("V054.Sample.Error.StorageFull", []),
            ("V054.Sample.Error.UploadFailed", [500, "internal_error"]),
            ("V054.Sample.Error.InvalidResponse", []),
            ("V054.Sample.Ui.SwitchLabel", [2]),
            ("V054.Sample.Ui.SwitchLabelSelected", [1, 2]),
            ("V054.Sample.Ui.PrivacyNotice", []),
            ("V054.Sample.Ui.SelectionCount", [1, 2]),
            ("V054.Sample.Ui.ItemEntry", [@"%LOCALAPPDATA%\DeskMate\mystery.bin", "64 KB"]),
            ("V054.Sample.Ui.RemoveButton", []),
            ("V054.Sample.Ui.RemoveItemAutomation", [@"%LOCALAPPDATA%\DeskMate\mystery.bin"]),
            ("V054.Sample.Ui.Uploading", []),
            ("V054.Sample.Ui.UploadSucceeded", [2, 7]),
            ("V054.Sample.Ui.UploadSucceededWithSkipped", [1, 1, 7]),
            ("V054.Sample.Ui.MetaArchivePath", [@"C:\SentTickets\SS-7K9M-2Q4P.sample.json"]),
            ("V054.Sample.Ui.PartialFailure", ["HTTP 507"]),
            ("V054.Sample.Ui.RetryButton", []),
            ("V054.Sample.Ui.UploadCancelled", []),
            ("V054.Sample.AllSkipped", ["HashChanged"]),
            ("V054.Sample.Error.RouteUnavailable", []),
            ("V054.Sample.Error.Timeout", []),
            ("V054.Sample.Ui.AlreadyExistsOnServer", [])
        ];

        bool allOk = true;
        foreach ((string key, object?[] args) in entries)
        {
            string zh;
            string en;
            using (DisplayText.UseCulture(DisplayText.Chinese))
            {
                zh = args.Length == 0 ? DisplayText.Get(key) : DisplayText.Format(key, args);
            }

            using (DisplayText.UseCulture(DisplayText.English))
            {
                en = args.Length == 0 ? DisplayText.Get(key) : DisplayText.Format(key, args);
            }

            if (string.IsNullOrWhiteSpace(zh) ||
                string.IsNullOrWhiteSpace(en) ||
                zh.Contains("Unrecognized display", StringComparison.Ordinal) ||
                en.Contains("Unrecognized display", StringComparison.Ordinal) ||
                HasCjkCharacters(en))
            {
                allOk = false;
                break;
            }
        }

        Check("V054 双语资源键（全部 24 组客户端/UI/错误文案）中英文完整、占位符可格式化且英文无中文残留", allOk);
    }

    private static async Task TestV054CloudTelemetrySampleUploadAsync(string work)
    {
        using RSA testRsa = RSA.Create(2048);
        using RSA testPub = RSA.Create();
        testPub.ImportParameters(testRsa.ExportParameters(false));
        string testKeyId = Convert.ToHexString(SHA1.HashData(testPub.ExportSubjectPublicKeyInfo()));

        string userProfileRoot = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile).Replace('/', '\\').TrimEnd('\\');
        string fullWork = Path.GetFullPath(work).Replace('/', '\\');
        bool workUnderUserProfile = userProfileRoot.Length > 0 &&
            (fullWork.Equals(userProfileRoot, StringComparison.OrdinalIgnoreCase) ||
             fullWork.StartsWith(userProfileRoot + "\\", StringComparison.OrdinalIgnoreCase));
        const string syntheticUser = "V054SecretUser";
        string samplesDir = workUnderUserProfile
            ? Path.Combine(work, "sample-files")
            : Path.Combine(work, "Users", syntheticUser, "AppData", "Local", "DeskMate");
        string sentTicketsDir = Path.Combine(work, "SentTickets");
        Directory.CreateDirectory(samplesDir);

        const string alphaMarker = "INERT-V054-ALPHA-RAW-BYTES-DO-NOT-ARCHIVE-938471";
        const string betaMarker = "INERT-V054-BETA-RAW-BYTES-DO-NOT-ARCHIVE-561920";
        byte[] alphaBytes = Encoding.UTF8.GetBytes(alphaMarker + new string('A', 256));
        byte[] betaBytes = Encoding.UTF8.GetBytes(betaMarker + new string('B', 512));

        string alphaPath = Path.Combine(samplesDir, "sample-alpha.bin");
        string betaPath = Path.Combine(samplesDir, "sample-beta.bin");
        await File.WriteAllBytesAsync(alphaPath, alphaBytes);
        await File.WriteAllBytesAsync(betaPath, betaBytes);

        string alphaSha = await Hashing.Sha256FileAsync(alphaPath);
        string betaSha = await Hashing.Sha256FileAsync(betaPath);

        ClosurePreflightSnapshot snapshot = CreateV054Snapshot(
        [
            CreateV054Blocker(alphaPath, ClosureBlockReason.UnknownPayload, alphaBytes.Length, alphaSha),
            CreateV054Blocker(betaPath, ClosureBlockReason.UnknownPayload, betaBytes.Length, betaSha)
        ]);

        const string ticketCode = "SS-7K9M-2Q4P";
        const string challengeToken = "V054SampleChallengeToken8899";
        const int difficultyBits = 8;

        // 1. 端到端 Mock HTTP 上传：校验请求头、SSSMPL1 解密、manifest.json 与 SentTickets\*.sample.json 脱敏留档
        string? observedContentType = null;
        string? observedChallenge = null;
        string? observedNonce = null;
        string? observedTicketHeader = null;
        byte[]? observedBody = null;
        int challengeRequests = 0;
        int samplePosts = 0;

        V054MockHttpHandler successHandler = new(async (req, ct) =>
        {
            if (req.Method == HttpMethod.Get && req.RequestUri?.AbsolutePath == "/v1/tickets/challenge")
            {
                Interlocked.Increment(ref challengeRequests);
                return MakeJsonResponse(HttpStatusCode.OK, new
                {
                    challenge = challengeToken,
                    difficultyBits,
                    expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                });
            }

            if (req.Method == HttpMethod.Post && req.RequestUri?.AbsolutePath == "/v1/samples")
            {
                Interlocked.Increment(ref samplePosts);
                observedContentType = req.Content?.Headers.ContentType?.MediaType;
                observedChallenge = ReadSingleHeader(req, "X-SS-Challenge");
                observedNonce = ReadSingleHeader(req, "X-SS-Nonce");
                observedTicketHeader = ReadSingleHeader(req, "X-SS-Ticket-Code");
                observedBody = req.Content is null
                    ? []
                    : await req.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);

                return MakeJsonResponse(HttpStatusCode.Created, new
                {
                    ticketCode,
                    sampleCode = ticketCode,
                    storedBytes = observedBody.Length,
                    expiresInDays = 7
                });
            }

            return new HttpResponseMessage(HttpStatusCode.NotFound);
        });

        NetworkSettings onlineSettings = new()
        {
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            ServiceBaseUrl = "https://sentinel.yoxu.me"
        };

        using CloudTelemetryClient client = new(
            httpMessageHandler: successHandler,
            sentTicketsDirectory: sentTicketsDir,
            diagnosticPublicKeyOverride: testPub,
            diagnosticKeyIdOverride: testKeyId,
            appVersionOverride: "0.5.4",
            osBuildOverride: "10.0.26300.0");

        SampleUploadReceipt receipt = await client.UploadClosureSamplesAsync(
            onlineSettings,
            ticketCode,
            snapshot,
            [alphaPath, betaPath],
            CancellationToken.None);

        bool headerAndPowOk =
            challengeRequests == 1 &&
            samplePosts == 1 &&
            string.Equals(observedContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase) &&
            observedChallenge == challengeToken &&
            !string.IsNullOrEmpty(observedNonce) &&
            MicroPow.Verify(challengeToken, observedNonce, difficultyBits) &&
            observedTicketHeader == ticketCode &&
            observedBody is { Length: > 64 } &&
            observedBody.AsSpan(0, 8).SequenceEqual(SampleEnvelopeCrypto.MagicBytes) &&
            SampleEnvelopeCrypto.TryValidateHeader(observedBody, out string parsedKeyId, out _, out _, out _, out _, out _, out _) &&
            string.Equals(parsedKeyId, testKeyId, StringComparison.OrdinalIgnoreCase);

        bool decryptedZipOk = false;
        if (observedBody is { Length: > 64 })
        {
            byte[] zipBytes = SampleEnvelopeCrypto.DecryptAndDecompress(observedBody, testRsa, testKeyId);
            using MemoryStream zipStream = new(zipBytes);
            using ZipArchive archive = new(zipStream, ZipArchiveMode.Read);
            ZipArchiveEntry? manifestEntry = archive.GetEntry("manifest.json");
            if (manifestEntry is not null)
            {
                using StreamReader reader = new(manifestEntry.Open(), Encoding.UTF8);
                string manifestJson = await reader.ReadToEndAsync();
                using JsonDocument manifestDoc = JsonDocument.Parse(manifestJson);
                JsonElement rootElem = manifestDoc.RootElement;
                JsonElement samplesElem = rootElem.GetProperty("samples");

                bool manifestHeaderOk =
                    rootElem.GetProperty("schemaVersion").GetInt32() == 1 &&
                    rootElem.GetProperty("ticketCode").GetString() == ticketCode &&
                    samplesElem.GetArrayLength() == 2 &&
                    !manifestJson.Contains(alphaPath, StringComparison.OrdinalIgnoreCase) &&
                    !manifestJson.Contains(betaPath, StringComparison.OrdinalIgnoreCase);

                bool entriesOk = true;
                Dictionary<string, byte[]> expectedBySha = new(StringComparer.OrdinalIgnoreCase)
                {
                    [alphaSha] = alphaBytes,
                    [betaSha] = betaBytes
                };
                HashSet<string> matchedShas = new(StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < samplesElem.GetArrayLength(); i++)
                {
                    JsonElement item = samplesElem[i];
                    string entryName = item.GetProperty("entryName").GetString() ?? string.Empty;
                    string entrySha = item.GetProperty("sha256").GetString() ?? string.Empty;
                    string maskedPath = item.GetProperty("maskedPath").GetString() ?? string.Empty;
                    ZipArchiveEntry? fileEntry = archive.GetEntry(entryName);
                    if (fileEntry is null ||
                        !entryName.StartsWith("files/", StringComparison.Ordinal) ||
                        !entryName.EndsWith(".bin", StringComparison.Ordinal) ||
                        !maskedPath.StartsWith("%", StringComparison.Ordinal) ||
                        maskedPath.Contains(samplesDir, StringComparison.OrdinalIgnoreCase) ||
                        (!workUnderUserProfile && maskedPath.Contains(syntheticUser, StringComparison.OrdinalIgnoreCase)) ||
                        (ShouldAssertUserNameAbsentInJson(Environment.UserName) && maskedPath.Contains(Environment.UserName, StringComparison.OrdinalIgnoreCase)) ||
                        !expectedBySha.TryGetValue(entrySha, out byte[]? expectedPayload))
                    {
                        entriesOk = false;
                        break;
                    }

                    using MemoryStream entryMs = new();
                    using Stream entryStream = fileEntry.Open();
                    await entryStream.CopyToAsync(entryMs);
                    if (!entryMs.ToArray().SequenceEqual(expectedPayload))
                    {
                        entriesOk = false;
                        break;
                    }

                    matchedShas.Add(entrySha);
                }

                decryptedZipOk = manifestHeaderOk && entriesOk && matchedShas.Count == 2;
            }
        }

        string sampleMetaJson = File.Exists(receipt.LocalMetaArchivePath)
            ? await File.ReadAllTextAsync(receipt.LocalMetaArchivePath, Encoding.UTF8)
            : string.Empty;

        bool metaArchiveClean =
            receipt.TicketCode == ticketCode &&
            receipt.SampleCode == ticketCode &&
            receipt.StoredBytes == (observedBody?.Length ?? -1) &&
            receipt.ExpiresInDays == 7 &&
            receipt.SampleCount == 2 &&
            receipt.TotalRawBytes == alphaBytes.Length + betaBytes.Length &&
            receipt.SkippedItems.Count == 0 &&
            Path.GetFileName(receipt.LocalMetaArchivePath) == $"{ticketCode}.sample.json" &&
            Directory.GetFiles(sentTicketsDir, "*.tmp").Length == 0 &&
            !string.IsNullOrWhiteSpace(sampleMetaJson) &&
            sampleMetaJson.Contains(ticketCode, StringComparison.Ordinal) &&
            !sampleMetaJson.Contains(alphaMarker, StringComparison.Ordinal) &&
            !sampleMetaJson.Contains(betaMarker, StringComparison.Ordinal) &&
            !sampleMetaJson.Contains(Convert.ToBase64String(alphaBytes), StringComparison.Ordinal) &&
            !sampleMetaJson.Contains(Convert.ToBase64String(betaBytes), StringComparison.Ordinal) &&
            !sampleMetaJson.Contains(alphaPath, StringComparison.OrdinalIgnoreCase) &&
            !sampleMetaJson.Contains(betaPath, StringComparison.OrdinalIgnoreCase) &&
            (workUnderUserProfile || !sampleMetaJson.Contains(syntheticUser, StringComparison.OrdinalIgnoreCase)) &&
            (!ShouldAssertUserNameAbsentInJson(Environment.UserName) ||
             !sampleMetaJson.Contains(Environment.UserName, StringComparison.OrdinalIgnoreCase));

        Check("V054 UploadClosureSamplesAsync 端到端发送正确请求头与 SSSMPL1 密文（私钥可解密验 manifest.json）且本地 .sample.json 仅留脱敏元数据",
            headerAndPowOk && decryptedZipOk && metaArchiveClean);

        // 2. 离线模式严格拒发且零网络请求
        int offlineRequests = 0;
        V054MockHttpHandler offlineGuardHandler = new((_, _) =>
        {
            Interlocked.Increment(ref offlineRequests);
            return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK));
        });

        using CloudTelemetryClient offlineClient = new(
            httpMessageHandler: offlineGuardHandler,
            sentTicketsDirectory: sentTicketsDir,
            diagnosticPublicKeyOverride: testPub,
            diagnosticKeyIdOverride: testKeyId);

        NetworkSettings offlineSettings = new()
        {
            UpdateMode = NetworkUpdateMode.OfflineManualOnly,
            ServiceBaseUrl = "https://sentinel.yoxu.me"
        };

        bool offlineBlockedOk = false;
        using (DisplayText.UseCulture(DisplayText.Chinese))
        {
            try
            {
                _ = await offlineClient.UploadClosureSamplesAsync(offlineSettings, ticketCode, snapshot, [alphaPath]);
            }
            catch (InvalidOperationException ex)
            {
                offlineBlockedOk =
                    offlineRequests == 0 &&
                    ex.Message == DisplayText.Get("V054.Sample.OfflineBlocked");
            }
        }

        Check("V054 UploadClosureSamplesAsync 在离线/仅手动模式下严格拒发且零网络请求", offlineBlockedOk);

        // 3. 精确区分 404 / 409 / 413 / 429 / 507 并抛带本地化 V054.* 消息的 HttpRequestException（中英文双语核验）
        (HttpStatusCode Status, string ErrorBody, string ExpectedKey, object?[] Args)[] errorCases =
        [
            (HttpStatusCode.NotFound, "{\"error\":\"ticket_not_found\"}", "V054.Sample.Error.TicketNotFound", []),
            (HttpStatusCode.NotFound, "{\"error\":\"not_found\"}", "V054.Sample.Error.RouteUnavailable", []),
            (HttpStatusCode.Conflict, "{\"error\":\"sample_already_exists\"}", "V054.Sample.Error.AlreadyUploaded", []),
            (HttpStatusCode.RequestEntityTooLarge, "{\"error\":\"payload_too_large\"}", "V054.Sample.Error.PayloadTooLarge", [16]),
            (HttpStatusCode.TooManyRequests, "{\"error\":\"rate_limited\"}", "V054.Sample.Error.RateLimited", []),
            (HttpStatusCode.InsufficientStorage, "{\"error\":\"sample_storage_full\"}", "V054.Sample.Error.StorageFull", [])
        ];

        string errorArchiveDir = Path.Combine(work, "SentTickets-Errors");
        bool allStatusCodesMapped = true;
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable cultureScope = DisplayText.UseCulture(culture);
            foreach ((HttpStatusCode status, string errorBody, string expectedKey, object?[] args) in errorCases)
            {
                V054MockHttpHandler errorHandler = new((req, _) =>
                {
                    if (req.Method == HttpMethod.Get && req.RequestUri?.AbsolutePath == "/v1/tickets/challenge")
                    {
                        return Task.FromResult(MakeJsonResponse(HttpStatusCode.OK, new
                        {
                            challenge = challengeToken,
                            difficultyBits = 4,
                            expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                        }));
                    }

                    return Task.FromResult(new HttpResponseMessage(status)
                    {
                        Content = new StringContent(errorBody, Encoding.UTF8, "application/json")
                    });
                });

                using CloudTelemetryClient errorClient = new(
                    httpMessageHandler: errorHandler,
                    sentTicketsDirectory: errorArchiveDir,
                    diagnosticPublicKeyOverride: testPub,
                    diagnosticKeyIdOverride: testKeyId);

                string expectedMessage = args.Length == 0
                    ? DisplayText.Get(expectedKey)
                    : DisplayText.Format(expectedKey, args);

                bool matched = false;
                try
                {
                    _ = await errorClient.UploadClosureSamplesAsync(onlineSettings, "SS-2B3C-4D5E", snapshot, [alphaPath]);
                }
                catch (HttpRequestException ex)
                {
                    matched = ex.StatusCode == status &&
                              ex.Message == expectedMessage &&
                              (culture.Equals(DisplayText.Chinese) || !HasCjkCharacters(ex.Message));
                }

                if (!matched)
                {
                    allStatusCodesMapped = false;
                    break;
                }
            }
        }

        bool noErrorArchiveWritten = !Directory.Exists(errorArchiveDir) ||
                                     Directory.GetFiles(errorArchiveDir).Length == 0;

        Check("V054 UploadClosureSamplesAsync 精确区分 404/409/413/429/507 并抛带双语本地化消息的 HttpRequestException 且不留档",
            allStatusCodesMapped && noErrorArchiveWritten);

        // 4. 201 后本地 .sample.json 留档目录被同名文件阻塞 -> 仍返回成功回执且 LocalMetaArchivePath 为空
        string blockedArchiveDir = Path.Combine(work, "blocked-archive-file");
        await File.WriteAllTextAsync(blockedArchiveDir, "occupied");
        HttpMessageHandler ok201Handler = new V054MockHttpHandler((req, _) =>
        {
            if (req.RequestUri!.AbsolutePath.EndsWith("/v1/tickets/challenge", StringComparison.Ordinal))
            {
                string ch = "v054-201-fallback";
                return Task.FromResult(MakeJsonResponse(HttpStatusCode.OK, new { challenge = ch, difficultyBits = 12, expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5) }));
            }
            return Task.FromResult(MakeJsonResponse(HttpStatusCode.Created, new { ticketCode = "SS-9A8B-7C6D", sampleCode = "SS-9A8B-7C6D", storedBytes = 512, expiresInDays = 7 }));
        });
        using CloudTelemetryClient resilientClient = new(
            httpMessageHandler: ok201Handler,
            sentTicketsDirectory: blockedArchiveDir,
            diagnosticPublicKeyOverride: testPub,
            diagnosticKeyIdOverride: testKeyId,
            appVersionOverride: "0.5.4",
            osBuildOverride: "10.0.26300.0");
        SampleUploadReceipt resilientReceipt = await resilientClient.UploadClosureSamplesAsync(
            onlineSettings,
            "SS-9A8B-7C6D",
            snapshot,
            [alphaPath]);
        Check("V054 UploadClosureSamplesAsync 201 后本地留档失败仍返回成功回执且路径为空",
            resilientReceipt.TicketCode == "SS-9A8B-7C6D" &&
            resilientReceipt.SampleCount == 1 &&
            string.IsNullOrEmpty(resilientReceipt.LocalMetaArchivePath));

        // 5. ClosureSampleCollector 全跳过在英文模式下输出英文双语文案且保留原因码
        string allSkippedMessage;
        using (DisplayText.UseCulture(DisplayText.English))
        {
            try
            {
                await ClosureSampleCollector.CollectAndEncryptAsync(
                    snapshot,
                    [Path.Combine(work, "non-existent.bin")],
                    "SS-9A8B-7C6D",
                    "0.5.4",
                    testPub,
                    testKeyId);
                allSkippedMessage = string.Empty;
            }
            catch (InvalidOperationException ex)
            {
                allSkippedMessage = MessageExceptions.Display(ex);
            }
        }
        Check("V054 ClosureSampleCollector 全跳过异常绑定双语资源并保留原因码",
            !string.IsNullOrWhiteSpace(allSkippedMessage) &&
            !HasCjkCharacters(allSkippedMessage) &&
            allSkippedMessage.Contains(nameof(SampleCandidateSkipReason.UnsafePath), StringComparison.Ordinal));
    }

    private static void TestV054ClosureTriageCardSampleSwitchUi()
    {
        const string path1 = @"C:\Users\InertV054\AppData\Local\DeskMate\unknown-one.exe";
        const string path2 = @"C:\Users\InertV054\AppData\Local\DeskMate\unknown-two.dll";
        const string path3 = @"C:\Users\InertV054\AppData\Local\DeskMate\unknown-three.bin";

        ClosurePreflightSnapshot threeUnknowns = CreateV054Snapshot(
        [
            CreateV054Blocker(path1, ClosureBlockReason.UnknownPayload, 24 * 1024, new string('A', 64)),
            CreateV054Blocker(path2, ClosureBlockReason.UnknownPayload, 128 * 1024, new string('B', 64)),
            CreateV054Blocker(path3, ClosureBlockReason.UnknownPayload, 2 * 1024 * 1024, new string('C', 64))
        ]);

        ClosurePreflightSnapshot noEligibleSnap = CreateV054Snapshot(
        [
            CreateV054Blocker(path1, ClosureBlockReason.AccessDenied, 64 * 1024, null, "closure.access_denied"),
            CreateV054Blocker(path2, ClosureBlockReason.UnknownPayload, 0, null, "closure.resident_unknown_payload")
        ]);

        CultureInfo originalCulture = DisplayText.ApplicationCulture;
        try
        {
            foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
            {
                Localizer.Instance.ApplyLanguage(culture);
                using IDisposable cultureScope = DisplayText.UseCulture(culture);
                string tag = culture.Name;

                ClosureTriageCard card = new();
                Window host = new() { Content = card, Width = 860, Height = 600 };
                try
                {
                    using UiLayoutHarness layout = new(host, 860, 600);

                    CheckBox identifierSwitch = (CheckBox)card.FindName("ClosureIdentifierSwitch");
                    CheckBox sampleSwitch = (CheckBox)card.FindName("ClosureSampleUploadSwitch");
                    StackPanel samplePanel = (StackPanel)card.FindName("ClosureSampleUploadPanel");
                    Border sampleListBorder = (Border)card.FindName("ClosureSampleListBorder");
                    StackPanel sampleListPanel = (StackPanel)card.FindName("ClosureSampleListPanel");
                    TextBlock sampleCountText = (TextBlock)card.FindName("ClosureSampleSelectionCountText");

                    // 1. 状态一默认关闭且与识别码开关完全独立
                    card.ShowNeedsAction(threeUnknowns, rulesUpdateAvailable: false);
                    layout.Refresh();

                    bool defaultOffOk =
                        samplePanel.Visibility == Visibility.Visible &&
                        sampleSwitch.Visibility == Visibility.Visible &&
                        sampleSwitch.IsChecked == false &&
                        !card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.Count == 0 &&
                        sampleListBorder.Visibility == Visibility.Collapsed &&
                        !ContainsV054ForbiddenL3Text(card);

                    identifierSwitch.IsChecked = true;
                    layout.Refresh();
                    bool independentFromIdentifierOn =
                        card.IncludeBlockerIdentifiers &&
                        sampleSwitch.IsChecked == false &&
                        !card.IncludeSuspectedSamples;

                    // 2. 勾选即全选 3 个文件并展开轻量列表（脱敏路径 + 格式化大小 + 移除按钮）
                    sampleSwitch.IsChecked = true;
                    layout.Refresh();
                    List<Button> removeButtons3 = UiLayoutHarness.Descendants<Button>(sampleListPanel).ToList();
                    bool selectAllOk =
                        card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.SequenceEqual([path1, path2, path3]) &&
                        sampleListBorder.Visibility == Visibility.Visible &&
                        sampleListPanel.Children.Count == 3 &&
                        removeButtons3.Count == 3 &&
                        sampleCountText.Text.Contains("3", StringComparison.Ordinal) &&
                        !ContainsV054ForbiddenL3Text(card);

                    // 关闭识别码开关不影响样本开关与已选列表
                    identifierSwitch.IsChecked = false;
                    layout.Refresh();
                    bool independentFromIdentifierOff =
                        !card.IncludeBlockerIdentifiers &&
                        card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.Count == 3;

                    // 3. 单删第 2 项实时刷新选中计数，保持顺序稳定
                    removeButtons3[1].RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    layout.Refresh();
                    bool singleRemoveOk =
                        card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.SequenceEqual([path1, path3]) &&
                        sampleListPanel.Children.Count == 2 &&
                        sampleCountText.Text.Contains("2", StringComparison.Ordinal);

                    // 4. 实时切换语言保留勾选与已单删项状态且英文无中文残留
                    CultureInfo otherCulture = culture.Equals(DisplayText.Chinese) ? DisplayText.English : DisplayText.Chinese;
                    using (DisplayText.UseCulture(otherCulture))
                    {
                        Localizer.Instance.ApplyLanguage(otherCulture);
                        card.RefreshLocalizedTexts();
                        layout.Refresh();
                    }

                    bool langPreservedOk =
                        card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.SequenceEqual([path1, path3]) &&
                        sampleSwitch.IsChecked == true &&
                        sampleListPanel.Children.Count == 2 &&
                        (!otherCulture.Equals(DisplayText.English) ||
                         (!HasCjkCharacters(sampleSwitch.Content?.ToString()) &&
                          !HasCjkCharacters(sampleCountText.Text) &&
                          UiLayoutHarness.Descendants<Button>(sampleListPanel).All(b => !HasCjkCharacters(b.Content?.ToString()))));

                    // 恢复当前循环语言继续验证删空复位与再勾恢复
                    Localizer.Instance.ApplyLanguage(culture);
                    card.RefreshLocalizedTexts();
                    layout.Refresh();

                    // 5. 删空自动复位开关为未勾选，再次勾选恢复全选 3 项
                    UiLayoutHarness.Descendants<Button>(sampleListPanel).First().RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    layout.Refresh();
                    UiLayoutHarness.Descendants<Button>(sampleListPanel).First().RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                    layout.Refresh();
                    bool emptyAutoResetOk =
                        sampleSwitch.IsChecked == false &&
                        !card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.Count == 0 &&
                        sampleListBorder.Visibility == Visibility.Collapsed;

                    sampleSwitch.IsChecked = true;
                    layout.Refresh();
                    bool recheckRestoresAllOk =
                        card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.SequenceEqual([path1, path2, path3]) &&
                        sampleListPanel.Children.Count == 3;

                    // 6. 重新进入 ShowNeedsAction / ShowWaiting / ShowReadyToContinue / HideCard 均强制复位关闭
                    card.ShowNeedsAction(threeUnknowns, rulesUpdateAvailable: true);
                    bool resetOnReenterNeedsAction = sampleSwitch.IsChecked == false && !card.IncludeSuspectedSamples;

                    sampleSwitch.IsChecked = true;
                    PendingClosureWaitRecord waitRecord = new(
                        "SS-7K9M-2Q4P",
                        [path1],
                        [SteamAlertClosurePreflight.FormatMaskedDisplayPath(path1)],
                        [],
                        "2026.12.24.1",
                        DateTimeOffset.UtcNow,
                        0,
                        DateTimeOffset.UtcNow.AddMinutes(5),
                        ClosureWaitResolution.None,
                        null);
                    card.ShowWaiting(waitRecord);
                    bool resetOnWaiting = sampleSwitch.IsChecked == false && !card.IncludeSuspectedSamples && samplePanel.Visibility == Visibility.Collapsed;

                    card.ShowReadyToContinue(waitRecord with { Resolution = ClosureWaitResolution.FileGone, NextPollAtUtc = null });
                    bool resetOnReady = sampleSwitch.IsChecked == false && !card.IncludeSuspectedSamples && samplePanel.Visibility == Visibility.Collapsed;

                    card.HideCard();
                    bool resetOnHide = sampleSwitch.IsChecked == false && !card.IncludeSuspectedSamples && samplePanel.Visibility == Visibility.Collapsed;

                    // 7. 无合格样本时隐藏独立开关
                    card.ShowNeedsAction(noEligibleSnap, rulesUpdateAvailable: false);
                    layout.Refresh();
                    bool hiddenWhenNoEligibleOk =
                        samplePanel.Visibility == Visibility.Collapsed &&
                        !card.IncludeSuspectedSamples &&
                        card.SelectedSampleLocalPaths.Count == 0 &&
                        !ContainsV054ForbiddenL3Text(card);

                    Check($"V054({tag}) ClosureTriageCard 2A 独立样本开关默认关、独立于识别码、全选/单删/删空复位/再勾恢复、语言热切换保态、无合格项隐藏且零 L3 按钮",
                        defaultOffOk &&
                        independentFromIdentifierOn &&
                        selectAllOk &&
                        independentFromIdentifierOff &&
                        singleRemoveOk &&
                        langPreservedOk &&
                        emptyAutoResetOk &&
                        recheckRestoresAllOk &&
                        resetOnReenterNeedsAction &&
                        resetOnWaiting &&
                        resetOnReady &&
                        resetOnHide &&
                        hiddenWhenNoEligibleOk);
                }
                finally
                {
                    host.Close();
                }
            }
        }
        finally
        {
            Localizer.Instance.ApplyLanguage(originalCulture);
        }
    }

    private static async Task TestV054DiagnosticTicketDialogAndMainWindowAsync(string work)
    {
        using RSA diagRsa = RSA.Create(2048);
        using RSA diagPub = RSA.Create();
        diagPub.ImportParameters(diagRsa.ExportParameters(false));
        string diagKeyId = Convert.ToHexString(SHA1.HashData(diagPub.ExportSubjectPublicKeyInfo()));

        string samplesDir = Path.Combine(work, "dialog-samples");
        string sentTicketsDir = Path.Combine(work, "dialog-sent-tickets");
        string logsDir = Path.Combine(work, "dialog-logs");
        string netSettingsPath = Path.Combine(work, "dialog-network-settings.json");
        Directory.CreateDirectory(samplesDir);
        Directory.CreateDirectory(logsDir);

        byte[] sample1Bytes = Encoding.UTF8.GetBytes("INERT-V054-DIALOG-SAMPLE-ONE-" + new string('X', 300));
        byte[] sample2Bytes = Encoding.UTF8.GetBytes("INERT-V054-DIALOG-SAMPLE-TWO-" + new string('Y', 400));
        string sample1Path = Path.Combine(samplesDir, "dialog-unknown-1.bin");
        string sample2Path = Path.Combine(samplesDir, "dialog-unknown-2.bin");
        await File.WriteAllBytesAsync(sample1Path, sample1Bytes);
        await File.WriteAllBytesAsync(sample2Path, sample2Bytes);

        string sample1Sha = await Hashing.Sha256FileAsync(sample1Path);
        string sample2Sha = await Hashing.Sha256FileAsync(sample2Path);

        ClosurePreflightSnapshot snapshot = CreateV054Snapshot(
        [
            CreateV054Blocker(sample1Path, ClosureBlockReason.UnknownPayload, sample1Bytes.Length, sample1Sha),
            CreateV054Blocker(sample2Path, ClosureBlockReason.UnknownPayload, sample2Bytes.Length, sample2Sha)
        ]);

        NetworkSettings onlineSettings = new()
        {
            OnboardingCompleted = true,
            UpdateMode = NetworkUpdateMode.AutoRulesAndNotifyApp,
            OptInAnonymousPulse = false,
            ServiceBaseUrl = "https://sentinel.yoxu.me"
        };
        NetworkSettingsStore.Save(onlineSettings, netSettingsPath);

        ScanReport minimalReport = new()
        {
            ProductVersion = "0.5.4",
            RuleSetVersion = "2026.12.24.1",
            Mode = ScanMode.Quick,
            Findings = []
        };

        CultureInfo originalCulture = DisplayText.ApplicationCulture;
        try
        {
            Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
            using IDisposable zhScope = DisplayText.UseCulture(DisplayText.Chinese);

            // 1. 旧构造签名 100% 兼容：无 closurePreflight 时隐藏样本开关且不破坏旧调用
            using CloudTelemetryClient compatClient = new(
                sentTicketsDirectory: sentTicketsDir,
                diagnosticPublicKeyOverride: diagPub,
                diagnosticKeyIdOverride: diagKeyId);
            DiagnosticTicketDialog legacyDialog = new(
                compatClient,
                () => onlineSettings,
                note => new TelemetrySanitizationInput { ScanReport = minimalReport, UserNote = note });
            try
            {
                Border samplePanel = (Border)legacyDialog.FindName("TicketSampleUploadPanel");
                Check("V054 DiagnosticTicketDialog 保持旧构造函数 100% 兼容且无合格样本时默认折叠隐藏样本区",
                    samplePanel.Visibility == Visibility.Collapsed &&
                    !legacyDialog.IncludeSuspectedSamples &&
                    legacyDialog.SelectedSampleLocalPaths.Count == 0);
            }
            finally
            {
                legacyDialog.Close();
            }

            // 2. MainWindow.ClosureTriage -> ClosureTriageCard 勾选并单删 -> CreateClosureDiagnosticTicketDialog 透传 + L1+L2 全成功
            const string successTicketCode = "SS-3R8T-5V6W";
            int successTicketPosts = 0;
            int successSamplePosts = 0;
            string? successSampleHeaderTicket = null;
            byte[]? successSampleBody = null;

            V054MockHttpHandler fullSuccessHandler = new(async (req, ct) =>
            {
                if (req.Method == HttpMethod.Get && req.RequestUri?.AbsolutePath == "/v1/tickets/challenge")
                {
                    return MakeJsonResponse(HttpStatusCode.OK, new
                    {
                        challenge = "V054DialogSuccessChallenge01",
                        difficultyBits = 4,
                        expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                    });
                }

                if (req.Method == HttpMethod.Post && req.RequestUri?.AbsolutePath == "/v1/tickets")
                {
                    Interlocked.Increment(ref successTicketPosts);
                    return MakeJsonResponse(HttpStatusCode.Created, new
                    {
                        ticketCode = successTicketCode,
                        expiresInDays = 14
                    });
                }

                if (req.Method == HttpMethod.Post && req.RequestUri?.AbsolutePath == "/v1/samples")
                {
                    Interlocked.Increment(ref successSamplePosts);
                    successSampleHeaderTicket = ReadSingleHeader(req, "X-SS-Ticket-Code");
                    successSampleBody = req.Content is null
                        ? []
                        : await req.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
                    return MakeJsonResponse(HttpStatusCode.Created, new
                    {
                        ticketCode = successTicketCode,
                        sampleCode = successTicketCode,
                        storedBytes = successSampleBody.Length,
                        expiresInDays = 7
                    });
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            using CloudTelemetryClient fullSuccessClient = new(
                httpMessageHandler: fullSuccessHandler,
                sentTicketsDirectory: sentTicketsDir,
                diagnosticPublicKeyOverride: diagPub,
                diagnosticKeyIdOverride: diagKeyId,
                appVersionOverride: "0.5.4");

            MainWindow mainWindow = new();
            try
            {
                using UiLayoutHarness mainLayout = new(mainWindow, 1148, 780);
                mainWindow.ConfigureCloudServicesForTesting(
                    networkSettingsPath: netSettingsPath,
                    cloudTelemetryClient: fullSuccessClient,
                    errorLogsDirectory: logsDir,
                    suppressInteractiveCloudStartup: true);
                mainWindow.ApplyScanReportForTesting(minimalReport);
                mainWindow.ApplyClosurePreflightSnapshot(snapshot, rulesUpdateAvailable: false);
                mainLayout.Refresh();

                ClosureTriageCard card = (ClosureTriageCard)mainWindow.FindName("ClosureTriageCard");
                CheckBox cardSampleSwitch = (CheckBox)card.FindName("ClosureSampleUploadSwitch");
                StackPanel cardSampleList = (StackPanel)card.FindName("ClosureSampleListPanel");
                cardSampleSwitch.IsChecked = true;
                mainLayout.Refresh();

                // 在卡片上移除第 1 项，仅保留第 2 项透传进弹窗
                UiLayoutHarness.Descendants<Button>(cardSampleList).First().RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                mainLayout.Refresh();

                string? copiedCode = null;
                DiagnosticTicketDialog dialog = mainWindow.CreateClosureDiagnosticTicketDialog(
                    copyToClipboard: code => copiedCode = code);
                try
                {
                    using UiLayoutHarness dialogLayout = new(dialog, 660, 520);
                    CheckBox dialogSampleCheckBox = (CheckBox)dialog.FindName("TicketSampleUploadCheckBox");
                    TextBlock noticeText = (TextBlock)dialog.FindName("TicketSampleUploadNoticeText");
                    Border resultBanner = (Border)dialog.FindName("TicketResultBanner");
                    TextBox ticketCodeBox = (TextBox)dialog.FindName("TicketCodeBox");
                    Border sampleStatusBanner = (Border)dialog.FindName("TicketSampleStatusBanner");
                    TextBlock sampleArchiveText = (TextBlock)dialog.FindName("TicketSampleArchivePathText");
                    Button retryButton = (Button)dialog.FindName("RetrySampleUploadButton");

                    bool forwardedOk =
                        dialogSampleCheckBox.IsChecked == true &&
                        dialog.IncludeSuspectedSamples &&
                        dialog.SelectedSampleLocalPaths.SequenceEqual([sample2Path]) &&
                        !string.IsNullOrWhiteSpace(noticeText.Text) &&
                        noticeText.Text.Contains("7", StringComparison.Ordinal) &&
                        !ContainsV054ForbiddenL3Text(dialog);

                    TicketSubmissionReceipt? l1Receipt = await dialog.SubmitAsync();
                    dialogLayout.Refresh();

                    bool l1AndL2Ok =
                        l1Receipt is not null &&
                        dialog.LastReceipt is not null &&
                        dialog.LastReceipt.TicketCode == successTicketCode &&
                        copiedCode == successTicketCode &&
                        resultBanner.Visibility == Visibility.Visible &&
                        ticketCodeBox.Text == successTicketCode &&
                        dialog.LastSampleReceipt is not null &&
                        dialog.LastSampleReceipt.TicketCode == successTicketCode &&
                        dialog.LastSampleReceipt.SampleCount == 1 &&
                        dialog.LastSampleReceipt.ExpiresInDays == 7 &&
                        File.Exists(dialog.LastSampleReceipt.LocalMetaArchivePath) &&
                        sampleStatusBanner.Visibility == Visibility.Visible &&
                        sampleArchiveText.Visibility == Visibility.Visible &&
                        sampleArchiveText.Text.Contains(dialog.LastSampleReceipt.LocalMetaArchivePath, StringComparison.Ordinal) &&
                        retryButton.Visibility == Visibility.Collapsed &&
                        successTicketPosts == 1 &&
                        successSamplePosts == 1 &&
                        successSampleHeaderTicket == successTicketCode &&
                        successSampleBody is { Length: > 64 };

                    Check("V054 MainWindow 透传 ClosureTriageCard 已选样本至 DiagnosticTicketDialog 并完成 L1+L2 串联加密上传",
                        forwardedOk && l1AndL2Ok);
                }
                finally
                {
                    dialog.Close();
                }
            }
            finally
            {
                CloseSummaryFixture(mainWindow);
            }

            // 3. L1 成功 + L2 失败优雅降级：绝不清空 LastReceipt，展示温和橙色提示与「重试上传样本」，重试不重复建工单
            const string degradedTicketCode = "SS-4N7P-8X9Y";
            int degradedTicketPosts = 0;
            int degradedSamplePosts = 0;
            bool failSampleAttempt = true;
            List<string?> sampleTicketHeaders = [];

            V054MockHttpHandler partialFailHandler = new(async (req, ct) =>
            {
                if (req.Method == HttpMethod.Get && req.RequestUri?.AbsolutePath == "/v1/tickets/challenge")
                {
                    return MakeJsonResponse(HttpStatusCode.OK, new
                    {
                        challenge = "V054DialogPartialChallenge02",
                        difficultyBits = 4,
                        expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5)
                    });
                }

                if (req.Method == HttpMethod.Post && req.RequestUri?.AbsolutePath == "/v1/tickets")
                {
                    Interlocked.Increment(ref degradedTicketPosts);
                    return MakeJsonResponse(HttpStatusCode.Created, new
                    {
                        ticketCode = degradedTicketCode,
                        expiresInDays = 14
                    });
                }

                if (req.Method == HttpMethod.Post && req.RequestUri?.AbsolutePath == "/v1/samples")
                {
                    Interlocked.Increment(ref degradedSamplePosts);
                    sampleTicketHeaders.Add(ReadSingleHeader(req, "X-SS-Ticket-Code"));
                    byte[] body = req.Content is null
                        ? []
                        : await req.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
                    if (failSampleAttempt)
                    {
                        return MakeJsonResponse(HttpStatusCode.InsufficientStorage, new { error = "sample_storage_full" });
                    }

                    return MakeJsonResponse(HttpStatusCode.Created, new
                    {
                        ticketCode = degradedTicketCode,
                        sampleCode = degradedTicketCode,
                        storedBytes = body.Length,
                        expiresInDays = 7
                    });
                }

                return new HttpResponseMessage(HttpStatusCode.NotFound);
            });

            using CloudTelemetryClient degradedClient = new(
                httpMessageHandler: partialFailHandler,
                sentTicketsDirectory: sentTicketsDir,
                diagnosticPublicKeyOverride: diagPub,
                diagnosticKeyIdOverride: diagKeyId,
                appVersionOverride: "0.5.4");

            string? degradedCopiedCode = null;
            DiagnosticTicketDialog degradedDialog = new(
                degradedClient,
                () => onlineSettings,
                note => new TelemetrySanitizationInput
                {
                    ScanReport = minimalReport,
                    UserNote = note,
                    ClosurePreflight = snapshot
                },
                copyToClipboard: code => degradedCopiedCode = code,
                closurePreflight: snapshot,
                includeBlockerIdentifiers: false,
                allowBlockerIdentifierToggle: true,
                includeSuspectedSamples: true,
                selectedSampleLocalPaths: [sample1Path, sample2Path]);

            try
            {
                using UiLayoutHarness degradedLayout = new(degradedDialog, 660, 560);
                Border resultBanner = (Border)degradedDialog.FindName("TicketResultBanner");
                TextBox ticketCodeBox = (TextBox)degradedDialog.FindName("TicketCodeBox");
                Border sampleStatusBanner = (Border)degradedDialog.FindName("TicketSampleStatusBanner");
                TextBlock sampleStatusText = (TextBlock)degradedDialog.FindName("TicketSampleStatusText");
                Button retryButton = (Button)degradedDialog.FindName("RetrySampleUploadButton");

                TicketSubmissionReceipt? l1Receipt = await degradedDialog.SubmitAsync();
                degradedLayout.Refresh();

                Color? warningBorderColor = (sampleStatusBanner.BorderBrush as SolidColorBrush)?.Color;
                bool partialDegradeOk =
                    l1Receipt is not null &&
                    degradedDialog.LastReceipt is not null &&
                    degradedDialog.LastReceipt.TicketCode == degradedTicketCode &&
                    degradedCopiedCode == degradedTicketCode &&
                    resultBanner.Visibility == Visibility.Visible &&
                    ticketCodeBox.Text == degradedTicketCode &&
                    degradedDialog.LastSampleReceipt is null &&
                    sampleStatusBanner.Visibility == Visibility.Visible &&
                    warningBorderColor == Color.FromRgb(0xFD, 0xBA, 0x74) &&
                    !string.IsNullOrWhiteSpace(sampleStatusText.Text) &&
                    retryButton.Visibility == Visibility.Visible &&
                    retryButton.IsEnabled &&
                    degradedTicketPosts == 1 &&
                    degradedSamplePosts == 1;

                // 部分失败态下热切换英文，仍保留 LastReceipt 与重试按钮且按钮文案切为英文
                using (DisplayText.UseCulture(DisplayText.English))
                {
                    Localizer.Instance.ApplyLanguage(DisplayText.English);
                    degradedDialog.RefreshLocalizedTexts();
                    degradedLayout.Refresh();
                }

                bool englishRetryLabelOk =
                    degradedDialog.LastReceipt?.TicketCode == degradedTicketCode &&
                    retryButton.Visibility == Visibility.Visible &&
                    retryButton.Content?.ToString() == "Retry sample upload" &&
                    !HasCjkCharacters(retryButton.Content?.ToString());

                // 弹窗内单删 1 项后再点击重试：仅上传剩余 1 项，绝不重复 POST /v1/tickets，复用已有 LastReceipt.TicketCode
                StackPanel degradedSampleList = (StackPanel)degradedDialog.FindName("TicketSampleListPanel");
                UiLayoutHarness.Descendants<Button>(degradedSampleList).First().RaiseEvent(new RoutedEventArgs(Button.ClickEvent));
                degradedLayout.Refresh();
                bool dialogSingleRemoveOk =
                    degradedDialog.IncludeSuspectedSamples &&
                    degradedDialog.SelectedSampleLocalPaths.SequenceEqual([sample2Path]) &&
                    retryButton.IsEnabled;

                failSampleAttempt = false;
                SampleUploadReceipt? retriedSampleReceipt = await degradedDialog.RetrySampleUploadAsync();
                degradedLayout.Refresh();

                bool retryWithoutDuplicateTicketOk =
                    dialogSingleRemoveOk &&
                    retriedSampleReceipt is not null &&
                    degradedDialog.LastSampleReceipt is not null &&
                    degradedDialog.LastSampleReceipt.TicketCode == degradedTicketCode &&
                    degradedDialog.LastSampleReceipt.SampleCount == 1 &&
                    degradedDialog.LastReceipt?.TicketCode == degradedTicketCode &&
                    degradedTicketPosts == 1 &&
                    degradedSamplePosts == 2 &&
                    sampleTicketHeaders.Count == 2 &&
                    sampleTicketHeaders.All(header => header == degradedTicketCode) &&
                    retryButton.Visibility == Visibility.Collapsed &&
                    File.Exists(degradedDialog.LastSampleReceipt.LocalMetaArchivePath);

                Check("V054 DiagnosticTicketDialog L1 成功 + L2 失败优雅降级保留 LastReceipt 与温和橙色提示，且重试上传样本绝不重复提交工单",
                    partialDegradeOk && englishRetryLabelOk && retryWithoutDuplicateTicketOk);
            }
            finally
            {
                degradedDialog.Close();
            }

            // 4. 服务端返回 409 时进入 AlreadyUploaded 终态（显示已绑定提示、隐藏重试按钮、禁用样本开关）
            const string conflictTicketCode = "SS-4K5M-6N7P";
            HttpMessageHandler conflictHandler = new V054MockHttpHandler((req, _) =>
            {
                string path = req.RequestUri!.AbsolutePath;
                if (path.EndsWith("/v1/tickets/challenge", StringComparison.Ordinal))
                {
                    return Task.FromResult(MakeJsonResponse(HttpStatusCode.OK, new { challenge = "v054-409-ch", difficultyBits = 12, expiresAtUtc = DateTimeOffset.UtcNow.AddMinutes(5) }));
                }
                if (path.EndsWith("/v1/tickets", StringComparison.Ordinal))
                {
                    return Task.FromResult(MakeJsonResponse(HttpStatusCode.Created, new { ticketCode = conflictTicketCode, expiresInDays = 14 }));
                }
                if (path.EndsWith("/v1/samples", StringComparison.Ordinal))
                {
                    return Task.FromResult(MakeJsonResponse(HttpStatusCode.Conflict, new { error = "sample_already_exists" }));
                }
                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.NotFound));
            });
            using CloudTelemetryClient conflictClient = new(
                httpMessageHandler: conflictHandler,
                sentTicketsDirectory: sentTicketsDir,
                diagnosticPublicKeyOverride: diagPub,
                diagnosticKeyIdOverride: diagKeyId,
                appVersionOverride: "0.5.4",
                osBuildOverride: "10.0.26300.0");
            DiagnosticTicketDialog conflictDialog = new(
                conflictClient,
                () => onlineSettings,
                note => new TelemetrySanitizationInput { ScanReport = minimalReport, UserNote = note, ClosurePreflight = snapshot },
                copyToClipboard: _ => { },
                closurePreflight: snapshot,
                includeSuspectedSamples: true,
                selectedSampleLocalPaths: [sample1Path]);
            try
            {
                await conflictDialog.SubmitAsync();
                TextBlock conflictBannerText = (TextBlock)conflictDialog.FindName("TicketSampleStatusText");
                Button conflictRetryBtn = (Button)conflictDialog.FindName("RetrySampleUploadButton");
                CheckBox conflictSwitch = (CheckBox)conflictDialog.FindName("TicketSampleUploadCheckBox");
                Check("V054 DiagnosticTicketDialog 遇 409 进入已绑定终态并隐藏重试按钮",
                    conflictDialog.LastReceipt?.TicketCode == conflictTicketCode &&
                    conflictDialog.LastSampleReceipt is null &&
                    conflictRetryBtn.Visibility == Visibility.Collapsed &&
                    !conflictSwitch.IsEnabled &&
                    conflictBannerText.Text == DisplayText.Get("V054.Sample.Ui.AlreadyExistsOnServer"));
            }
            finally
            {
                conflictDialog.Close();
            }

            // 5. 离线模式下打开弹窗自动禁用样本开关并展示 V054.Sample.OfflineBlocked
            NetworkSettings offlineSettings = new()
            {
                UpdateMode = NetworkUpdateMode.OfflineManualOnly,
                ServiceBaseUrl = "https://sentinel.yoxu.me"
            };
            DiagnosticTicketDialog offlineDialog = new(
                conflictClient,
                () => offlineSettings,
                note => new TelemetrySanitizationInput { ScanReport = minimalReport, UserNote = note, ClosurePreflight = snapshot },
                copyToClipboard: _ => { },
                closurePreflight: snapshot,
                includeSuspectedSamples: true,
                selectedSampleLocalPaths: [sample1Path]);
            try
            {
                CheckBox offlineSwitch = (CheckBox)offlineDialog.FindName("TicketSampleUploadCheckBox");
                TextBlock offlineNotice = (TextBlock)offlineDialog.FindName("TicketSampleUploadNoticeText");
                Check("V054 DiagnosticTicketDialog 离线模式下自动禁用样本开关并展示离线提示",
                    !offlineSwitch.IsEnabled &&
                    !offlineDialog.IncludeSuspectedSamples &&
                    offlineNotice.Text == DisplayText.Get("V054.Sample.OfflineBlocked"));
            }
            finally
            {
                offlineDialog.Close();
            }
        }
        finally
        {
            Localizer.Instance.ApplyLanguage(originalCulture);
        }
    }
}
