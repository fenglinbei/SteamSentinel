using System.Globalization;
using System.Text;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Steam;

/// <summary>清毒后 Steam 账号暴露面风险等级。</summary>
public enum SteamAccountExposureLevel
{
    None,
    Low,
    Elevated,
    Critical
}

/// <summary>
/// 脱敏后的 Steam 本地登录账号摘要。
/// 仅包含掩码账号名、SteamID64 末 4 位、是否最近登录与时间戳，绝不保留密码、Token、Sentry 或明文 SteamID。
/// </summary>
/// <param name="AccountMask">首尾掩码账号名（例如 a***z）。</param>
/// <param name="SteamIdSuffix">SteamID64 末 4 位数字后缀。</param>
/// <param name="MostRecent">loginusers.vdf 中的 MostRecent 标记。</param>
/// <param name="LastLoginUtc">最近一次记录的 UTC 登录时间。</param>
public sealed record MaskedSteamAccountSummary(
    string AccountMask,
    string SteamIdSuffix,
    bool MostRecent,
    DateTimeOffset? LastLoginUtc);

/// <summary>清毒后 Steam 账号四步止损行动清单中的单条步骤。</summary>
/// <param name="StepNumber">步骤序号（1-4）。</param>
/// <param name="StepKey">稳定步骤标识。</param>
/// <param name="TitleText">本地化标题。</param>
/// <param name="ActionText">本地化执行指引。</param>
public sealed record SteamAccountRemediationStep(
    int StepNumber,
    string StepKey,
    MessageText TitleText,
    MessageText ActionText);

/// <summary>清毒后 Steam 账号暴露面评估结果。</summary>
/// <param name="ExposureLevel">基于扫描检出项评定的暴露等级。</param>
/// <param name="Accounts">从各安全 SteamRoot\config\loginusers.vdf 解析的脱敏账号列表。</param>
/// <param name="ReasonTexts">双语暴露面风险判定依据。</param>
/// <param name="Checklist">结构化四步止损清单。</param>
/// <param name="SummaryText">双语总体评估摘要。</param>
public sealed record SteamAccountExposureAssessment(
    SteamAccountExposureLevel ExposureLevel,
    IReadOnlyList<MaskedSteamAccountSummary> Accounts,
    IReadOnlyList<MessageText> ReasonTexts,
    IReadOnlyList<SteamAccountRemediationStep> Checklist,
    MessageText SummaryText);

/// <summary>
/// 只读安全的 Steam 账号暴露面与清毒后止损评估器。
/// 仅对本地非重解析点且大小不超过 1 MiB 的 loginusers.vdf 提取严格脱敏字段，绝不接触凭证或会话密钥。
/// </summary>
public static class SteamAccountExposureAssessor
{
    /// <summary>loginusers.vdf 最大允许读取字节数（1 MiB）。</summary>
    public const int MaximumLoginUsersBytes = 1024 * 1024;

    private const int MaximumVdfDepth = 8;

    private static readonly HashSet<string> CriticalExposureRules = new(StringComparer.OrdinalIgnoreCase)
    {
        "STEAM-UI-SEMANTIC-TAMPERING",
        "STEAM-UI-EXTERNAL-SCRIPT",
        "STEAM-UI-LOOPBACK-SCRIPT",
        "STEAM-UI-CSS-SUPPRESSION",
        "STEAMALERT-UI-INJECTION",
        "STEAM-CLIENT-BINARY-MISSING",
        "STEAM-CLIENT-BINARY-TAMPERED",
        "STEAM-DLL-VERSION-FORWARDER",
        "STEAMALERT-EMBEDDED-CORE-HOST",
        "STEAMALERT-UPDATE-HANDOFF",
        "HEUR-STEAM-TOKEN-STEALER",
        "HEUR-STEAM-CREDENTIAL-PLUGIN",
        "HEUR-STEAM-UI-PATCHER",
        "TRUST-PROXY-SETTINGS",
        "TRUST-PROXY-WINHTTP"
    };

    /// <summary>基于扫描报告与 Steam 目录布局生成只读脱敏暴露面评估与四步止损清单。</summary>
    public static SteamAccountExposureAssessment Assess(ScanReport? report, SteamLayout? layout = null)
    {
        SteamLayout effectiveLayout = layout ?? SteamLocator.Discover();
        IReadOnlyList<MaskedSteamAccountSummary> accounts = ReadMaskedAccounts(effectiveLayout.SteamRoots);
        return AssessWithAccounts(report, accounts);
    }

    internal static SteamAccountExposureAssessment AssessWithAccounts(
        ScanReport? report,
        IReadOnlyList<MaskedSteamAccountSummary> accounts)
    {
        IReadOnlyList<Finding> findings = report?.Findings ?? [];
        List<Finding> relevantFindings = findings
            .Where(f => f.Category != FindingCategory.Coverage && f.Severity > FindingSeverity.Information)
            .ToList();

        int criticalCount = 0;
        int highCount = 0;
        int lowOrMediumCount = 0;
        bool hasSteamTampering = false;
        bool hasMalwareOrCredentialThreat = false;

        foreach (Finding finding in relevantFindings)
        {
            if (finding.IsKnownMalware ||
                finding.RuleId.StartsWith("STEAMALERT-", StringComparison.OrdinalIgnoreCase) ||
                CriticalExposureRules.Contains(finding.RuleId))
            {
                hasMalwareOrCredentialThreat = true;
            }

            if (finding.Category == FindingCategory.Steam &&
                finding.Severity >= FindingSeverity.High)
            {
                hasSteamTampering = true;
            }

            if (finding.Severity >= FindingSeverity.Critical)
                criticalCount++;
            else if (finding.Severity == FindingSeverity.High)
                highCount++;
            else
                lowOrMediumCount++;
        }

        SteamAccountExposureLevel level;
        if (criticalCount > 0 || hasMalwareOrCredentialThreat || hasSteamTampering)
            level = SteamAccountExposureLevel.Critical;
        else if (highCount > 0)
            level = SteamAccountExposureLevel.Elevated;
        else if (lowOrMediumCount > 0)
            level = SteamAccountExposureLevel.Low;
        else
            level = SteamAccountExposureLevel.None;

        List<MessageText> reasons = BuildReasonTexts(
            level,
            accounts,
            criticalCount,
            highCount,
            lowOrMediumCount,
            hasSteamTampering,
            hasMalwareOrCredentialThreat);

        IReadOnlyList<SteamAccountRemediationStep> checklist = BuildChecklist();
        int mostRecentCount = accounts.Count(a => a.MostRecent);
        MessageText summaryText = level switch
        {
            SteamAccountExposureLevel.Critical => MessageText.Create("Steam.AccountExposure.Summary.Critical", accounts.Count, mostRecentCount),
            SteamAccountExposureLevel.Elevated => MessageText.Create("Steam.AccountExposure.Summary.Elevated", accounts.Count, highCount),
            SteamAccountExposureLevel.Low => MessageText.Create("Steam.AccountExposure.Summary.Low", accounts.Count, lowOrMediumCount),
            _ => MessageText.Create("Steam.AccountExposure.Summary.None", accounts.Count)
        };

        return new SteamAccountExposureAssessment(level, accounts, reasons, checklist, summaryText);
    }

    /// <summary>只读安全遍历给定 Steam 根目录下的 config\loginusers.vdf 并提取脱敏账号视图。</summary>
    public static IReadOnlyList<MaskedSteamAccountSummary> ReadMaskedAccounts(IEnumerable<string> steamRoots)
    {
        if (steamRoots is null) return [];

        Dictionary<(string Suffix, string Mask), MaskedSteamAccountSummary> deduplicated = new();
        foreach (string rawRoot in steamRoots)
        {
            if (string.IsNullOrWhiteSpace(rawRoot) || !ContentDiscovery.IsLocalSafePath(rawRoot))
                continue;

            string loginUsersPath;
            try
            {
                string fullRoot = Path.GetFullPath(rawRoot);
                if (Validation.ContainsReparsePoint(fullRoot))
                    continue;
                loginUsersPath = Path.Combine(fullRoot, "config", "loginusers.vdf");
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                continue;
            }

            foreach (MaskedSteamAccountSummary account in ParseLoginUsersFile(loginUsersPath))
            {
                (string Suffix, string Mask) key = (account.SteamIdSuffix, account.AccountMask);
                if (!deduplicated.TryGetValue(key, out MaskedSteamAccountSummary? existing) ||
                    (account.MostRecent && !existing.MostRecent) ||
                    (account.LastLoginUtc > existing.LastLoginUtc))
                {
                    deduplicated[key] = account;
                }
            }
        }

        return deduplicated.Values
            .OrderByDescending(a => a.MostRecent)
            .ThenByDescending(a => a.LastLoginUtc ?? DateTimeOffset.MinValue)
            .ThenBy(a => a.SteamIdSuffix, StringComparer.Ordinal)
            .ToArray();
    }

    /// <summary>
    /// 只读解析单个 loginusers.vdf（校验本地非重解析点且不超过 1 MiB）。
    /// 仅保留首尾掩码账号名与 SteamID64 末 4 位，其余敏感字段在词法阶段直接丢弃。
    /// </summary>
    public static IReadOnlyList<MaskedSteamAccountSummary> ParseLoginUsersFile(string loginUsersPath)
    {
        if (string.IsNullOrWhiteSpace(loginUsersPath) ||
            !ContentDiscovery.IsLocalSafePath(loginUsersPath) ||
            Validation.ContainsReparsePoint(loginUsersPath) ||
            !File.Exists(loginUsersPath))
        {
            return [];
        }

        byte[]? rawBytes = null;
        string? vdfText = null;
        try
        {
            string fullPath = Path.GetFullPath(loginUsersPath);
            using FileStream stream = RelatedArtifactReader.Open(fullPath);
            RelatedArtifactReader.ValidatePath(stream.SafeFileHandle, fullPath);
            if (stream.Length <= 0 || stream.Length > MaximumLoginUsersBytes)
                return [];

            rawBytes = new byte[checked((int)stream.Length)];
            int offset = 0;
            while (offset < rawBytes.Length)
            {
                int read = stream.Read(rawBytes, offset, rawBytes.Length - offset);
                if (read == 0) break;
                offset += read;
            }

            vdfText = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: false)
                .GetString(rawBytes, 0, offset);
            return ParseLoginUsersVdfText(vdfText);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or System.ComponentModel.Win32Exception or NotSupportedException)
        {
            return [];
        }
        finally
        {
            if (rawBytes is not null)
                Array.Clear(rawBytes);
        }
    }

    internal static IReadOnlyList<MaskedSteamAccountSummary> ParseLoginUsersVdfText(string text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > MaximumLoginUsersBytes)
            return [];

        List<MaskedSteamAccountSummary> results = [];
        int index = 0;
        int depth = 0;
        string? pendingKey = null;

        bool insideUsersSection = false;
        int usersSectionDepth = -1;
        bool insideAccountSection = false;
        int accountSectionDepth = -1;

        string? currentIdSuffix = null;
        string? currentAccountMask = null;
        bool currentMostRecent = false;
        DateTimeOffset? currentTimestamp = null;

        void CommitCurrentAccount()
        {
            if (currentIdSuffix is null && currentAccountMask is null)
                return;

            results.Add(new MaskedSteamAccountSummary(
                AccountMask: currentAccountMask ?? "*",
                SteamIdSuffix: currentIdSuffix ?? "****",
                MostRecent: currentMostRecent,
                LastLoginUtc: currentTimestamp));

            currentIdSuffix = null;
            currentAccountMask = null;
            currentMostRecent = false;
            currentTimestamp = null;
        }

        while (TryReadNextToken(text, ref index, out string? token, out bool isBraceOpen, out bool isBraceClose))
        {
            if (isBraceOpen)
            {
                depth++;
                if (depth > MaximumVdfDepth)
                    return results;

                if (depth == 1 && pendingKey is not null && pendingKey.Equals("users", StringComparison.OrdinalIgnoreCase))
                {
                    insideUsersSection = true;
                    usersSectionDepth = depth;
                }
                else if (insideUsersSection && depth == usersSectionDepth + 1 && pendingKey is not null)
                {
                    insideAccountSection = true;
                    accountSectionDepth = depth;
                    currentIdSuffix = ExtractSteamIdSuffix(pendingKey);
                    currentAccountMask = null;
                    currentMostRecent = false;
                    currentTimestamp = null;
                }

                pendingKey = null;
                continue;
            }

            if (isBraceClose)
            {
                if (depth <= 0)
                    return results;

                if (insideAccountSection && depth == accountSectionDepth)
                {
                    CommitCurrentAccount();
                    insideAccountSection = false;
                    accountSectionDepth = -1;
                }
                else if (insideUsersSection && depth == usersSectionDepth)
                {
                    insideUsersSection = false;
                    usersSectionDepth = -1;
                }

                depth--;
                pendingKey = null;
                continue;
            }

            if (token is null)
                continue;

            if (pendingKey is null)
            {
                pendingKey = token;
                continue;
            }

            // 仅在账号主体层解析允许的 3 个脱敏元数据键，忽略 PersonaName、Token、密码或任何嵌套扩展块
            if (insideAccountSection && depth == accountSectionDepth)
            {
                if (pendingKey.Equals("AccountName", StringComparison.OrdinalIgnoreCase))
                    currentAccountMask = MaskAccountName(token);
                else if (pendingKey.Equals("MostRecent", StringComparison.OrdinalIgnoreCase))
                    currentMostRecent = token == "1" || token.Equals("true", StringComparison.OrdinalIgnoreCase);
                else if (pendingKey.Equals("Timestamp", StringComparison.OrdinalIgnoreCase) &&
                         long.TryParse(token, NumberStyles.Integer, CultureInfo.InvariantCulture, out long unixSeconds) &&
                         unixSeconds is > 0 and <= 253_402_300_799L)
                    currentTimestamp = DateTimeOffset.FromUnixTimeSeconds(unixSeconds);
            }

            pendingKey = null;
        }

        return results;
    }

    internal static string MaskAccountName(string? accountName)
    {
        if (string.IsNullOrWhiteSpace(accountName))
            return "*";
        string trimmed = accountName.Trim();
        if (trimmed.Length <= 1)
            return "*";
        if (trimmed.Length == 2)
            return string.Concat(trimmed[0], "*");
        return string.Concat(trimmed[0], "***", trimmed[^1]);
    }

    internal static string ExtractSteamIdSuffix(string? rawSteamId)
    {
        if (string.IsNullOrWhiteSpace(rawSteamId))
            return "****";
        string trimmed = rawSteamId.Trim();
        if (trimmed.Length >= 4 && trimmed.All(char.IsAsciiDigit))
            return trimmed[^4..];
        return "****";
    }

    private static bool TryReadNextToken(
        string text,
        ref int index,
        out string? token,
        out bool isBraceOpen,
        out bool isBraceClose)
    {
        token = null;
        isBraceOpen = false;
        isBraceClose = false;

        while (index < text.Length)
        {
            char c = text[index];
            if (char.IsWhiteSpace(c))
            {
                index++;
                continue;
            }

            if (c == '/' && index + 1 < text.Length && text[index + 1] == '/')
            {
                index += 2;
                while (index < text.Length && text[index] is not '\n' and not '\r')
                    index++;
                continue;
            }

            if (c == '{')
            {
                index++;
                isBraceOpen = true;
                return true;
            }

            if (c == '}')
            {
                index++;
                isBraceClose = true;
                return true;
            }

            if (c == '"')
            {
                index++;
                StringBuilder sb = new();
                while (index < text.Length)
                {
                    char ch = text[index++];
                    if (ch == '\\' && index < text.Length)
                    {
                        char escaped = text[index++];
                        sb.Append(escaped switch
                        {
                            'n' => '\n',
                            'r' => '\r',
                            't' => '\t',
                            _ => escaped
                        });
                        continue;
                    }
                    if (ch == '"')
                        break;
                    if (sb.Length < 256)
                        sb.Append(ch);
                }

                token = sb.ToString();
                return true;
            }

            int start = index;
            while (index < text.Length && !char.IsWhiteSpace(text[index]) && text[index] is not '{' and not '}' and not '"')
                index++;

            int length = Math.Min(index - start, 256);
            token = text.Substring(start, length);
            return true;
        }

        return false;
    }

    private static List<MessageText> BuildReasonTexts(
        SteamAccountExposureLevel level,
        IReadOnlyList<MaskedSteamAccountSummary> accounts,
        int criticalCount,
        int highCount,
        int lowOrMediumCount,
        bool hasSteamTampering,
        bool hasMalwareOrCredentialThreat)
    {
        List<MessageText> reasons = [];

        switch (level)
        {
            case SteamAccountExposureLevel.Critical:
                if (hasMalwareOrCredentialThreat)
                    reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.MalwareOrCredential"));
                if (hasSteamTampering)
                    reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.SteamTampering"));
                if (criticalCount > 0)
                    reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.CriticalFindings", criticalCount));
                break;

            case SteamAccountExposureLevel.Elevated:
                reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.HighRiskFindings", highCount));
                break;

            case SteamAccountExposureLevel.Low:
                reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.LowFindings", lowOrMediumCount));
                break;

            default:
                reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.Clean"));
                break;
        }

        if (accounts.Count > 0)
        {
            int mostRecentCount = accounts.Count(a => a.MostRecent);
            reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.LocalProfiles", accounts.Count, mostRecentCount));
        }
        else
        {
            reasons.Add(MessageText.Create("Steam.AccountExposure.Reason.NoLocalProfiles"));
        }

        return reasons;
    }

    private static IReadOnlyList<SteamAccountRemediationStep> BuildChecklist() =>
    [
        new(1, "RevokeApiKey",
            MessageText.Create("Steam.AccountExposure.Step1.Title"),
            MessageText.Create("Steam.AccountExposure.Step1.Action")),
        new(2, "DeauthorizeDevices",
            MessageText.Create("Steam.AccountExposure.Step2.Title"),
            MessageText.Create("Steam.AccountExposure.Step2.Action")),
        new(3, "InspectTradesAndMarket",
            MessageText.Create("Steam.AccountExposure.Step3.Title"),
            MessageText.Create("Steam.AccountExposure.Step3.Action")),
        new(4, "RotatePasswordAndRecoveryCode",
            MessageText.Create("Steam.AccountExposure.Step4.Title"),
            MessageText.Create("Steam.AccountExposure.Step4.Action"))
    ];
}
