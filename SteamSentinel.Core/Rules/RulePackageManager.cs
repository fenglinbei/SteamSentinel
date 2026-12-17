using System.Globalization;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Security.Principal;
using System.Text.Json;
using System.Text.Json.Serialization;
using Microsoft.Win32;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.Core.Rules;

/// <summary>规则版本单调防降级水位线存储契约。</summary>
public interface IRuleWatermarkStore
{
    /// <summary>读取已记录的最低允许规则版本号（尚未初始化或无效时返回 null）。</summary>
    string? ReadMinRuleVersion();

    /// <summary>单调递增推进最低允许规则版本号（仅管理员或 Broker 调用，严禁回退至更低版本）。</summary>
    void AdvanceMinRuleVersion(string ruleVersion);
}

/// <summary>
/// 基于 HKLM\SOFTWARE\SteamSentinel\Rules 的规则水位线存储实现。
/// 普通用户仅具备只读权限，管理员/Broker 可在受保护 ACL 校验后单调递增更新 MinRuleVersion。
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class RegistryRuleWatermarkStore : IRuleWatermarkStore
{
    public const string SubKeyPath = @"SOFTWARE\SteamSentinel\Rules";
    public const string ValueName = "MinRuleVersion";

    private const RegistryRights DangerousRights =
        RegistryRights.SetValue |
        RegistryRights.CreateSubKey |
        RegistryRights.Delete |
        RegistryRights.ChangePermissions |
        RegistryRights.TakeOwnership;

    public string? ReadMinRuleVersion()
    {
        try
        {
            using RegistryKey baseKey = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            using RegistryKey? rulesKey = baseKey.OpenSubKey(SubKeyPath, writable: false);
            if (rulesKey is null) return null;

            object? raw = rulesKey.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
            if (raw is string text && RulePackageManager.TryParseRuleVersion(text, out _))
                return text;
            return null;
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or IOException or System.Security.SecurityException)
        {
            return null;
        }
    }

    public void AdvanceMinRuleVersion(string ruleVersion)
    {
        if (!RulePackageManager.TryParseRuleVersion(ruleVersion, out Version? incoming))
            throw new InvalidDataException("规则水位线版本号格式无效。");

        using RegistryKey machine = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        using RegistryKey? software = machine.OpenSubKey("SOFTWARE", writable: true)
            ?? throw new UnauthorizedAccessException("无法打开 HKLM\\SOFTWARE 进行规则水位线更新。");
        EnsureKeyProtected(software, allowCreatorOwnerForTrustedOwner: true);

        using RegistryKey productKey = OpenOrCreateProtectedChild(
            software,
            "SteamSentinel",
            BuildAdminOnlyKeySecurity(),
            applyOnExisting: false);
        using RegistryKey rulesKey = OpenOrCreateProtectedChild(
            productKey,
            "Rules",
            BuildRulesKeySecurity(),
            applyOnExisting: true);

        object? existingRaw = rulesKey.GetValue(ValueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (existingRaw is not null)
        {
            if (existingRaw is not string existingText ||
                !RulePackageManager.TryParseRuleVersion(existingText, out Version? current))
            {
                throw new InvalidDataException("现有 HKLM 规则水位线值格式损坏，拒绝覆写。");
            }
            if (current >= incoming) return;
        }

        rulesKey.SetValue(ValueName, ruleVersion, RegistryValueKind.String);
        rulesKey.Flush();
    }

    internal static RegistrySecurity BuildAdminOnlyKeySecurity()
    {
        RegistrySecurity security = new();
        security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        security.AddAccessRule(new RegistryAccessRule(
            new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
            RegistryRights.FullControl,
            InheritanceFlags.ContainerInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        security.AddAccessRule(new RegistryAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
            RegistryRights.FullControl,
            InheritanceFlags.ContainerInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        return security;
    }

    internal static RegistrySecurity BuildRulesKeySecurity()
    {
        RegistrySecurity security = BuildAdminOnlyKeySecurity();
        security.AddAccessRule(new RegistryAccessRule(
            new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null),
            RegistryRights.ReadKey,
            InheritanceFlags.ContainerInherit,
            PropagationFlags.None,
            AccessControlType.Allow));
        return security;
    }

    private static RegistryKey OpenOrCreateProtectedChild(
        RegistryKey parent,
        string name,
        RegistrySecurity desiredSecurity,
        bool applyOnExisting)
    {
        RegistryKey? existing = parent.OpenSubKey(name, writable: true);
        if (existing is not null)
        {
            try
            {
                // 先核验既有子键的所有者与权限未被篡改，再按需刷新受保护 ACL
                EnsureKeyProtected(existing, allowCreatorOwnerForTrustedOwner: false);
                if (applyOnExisting) existing.SetAccessControl(desiredSecurity);
                return existing;
            }
            catch
            {
                existing.Dispose();
                throw;
            }
        }

        RegistryKey created = parent.CreateSubKey(
            name,
            RegistryKeyPermissionCheck.ReadWriteSubTree,
            RegistryOptions.None,
            desiredSecurity);
        try
        {
            EnsureKeyProtected(created, allowCreatorOwnerForTrustedOwner: false);
            return created;
        }
        catch
        {
            created.Dispose();
            throw;
        }
    }

    private static void EnsureKeyProtected(RegistryKey key, bool allowCreatorOwnerForTrustedOwner)
    {
        RegistrySecurity security = key.GetAccessControl(
            AccessControlSections.Access | AccessControlSections.Owner);
        if (!IsProtectedDescriptor(security, allowCreatorOwnerForTrustedOwner))
            throw new UnauthorizedAccessException("HKLM 规则水位线注册表键权限不受信任。");
    }

    internal static bool IsProtectedDescriptor(RegistrySecurity security, bool allowCreatorOwnerForTrustedOwner)
    {
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner ||
            !InstallationSecurity.IsTrustedOwnerSid(owner.Value))
        {
            return false;
        }
        if (new RawSecurityDescriptor(security.GetSecurityDescriptorBinaryForm(), 0).DiscretionaryAcl is null)
            return false;

        foreach (RegistryAccessRule rule in security.GetAccessRules(
                     includeExplicit: true,
                     includeInherited: true,
                     targetType: typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow ||
                (rule.PropagationFlags & PropagationFlags.InheritOnly) != 0 ||
                (rule.RegistryRights & DangerousRights) == 0 ||
                rule.IdentityReference is not SecurityIdentifier identity)
            {
                continue;
            }
            if (InstallationSecurity.IsTrustedOwnerSid(identity.Value)) continue;
            if (allowCreatorOwnerForTrustedOwner &&
                identity.IsWellKnown(WellKnownSidType.CreatorOwnerSid)) continue;
            return false;
        }
        return true;
    }
}

/// <summary>供自测注入的内存规则水位线存储，保证零宿主机 HKLM 注册表污染。</summary>
public sealed class InMemoryRuleWatermarkStore : IRuleWatermarkStore
{
    private readonly object _gate = new();
    private string? _minRuleVersion;

    public InMemoryRuleWatermarkStore(string? initialMinRuleVersion = null)
    {
        if (initialMinRuleVersion is not null)
        {
            if (!RulePackageManager.TryParseRuleVersion(initialMinRuleVersion, out _))
                throw new InvalidDataException("初始水位线规则版本号格式无效。");
            _minRuleVersion = initialMinRuleVersion;
        }
    }

    public string? ReadMinRuleVersion()
    {
        lock (_gate) return _minRuleVersion;
    }

    public void AdvanceMinRuleVersion(string ruleVersion)
    {
        if (!RulePackageManager.TryParseRuleVersion(ruleVersion, out Version? incoming))
            throw new InvalidDataException("规则水位线版本号格式无效。");

        lock (_gate)
        {
            if (_minRuleVersion is null ||
                (RulePackageManager.TryParseRuleVersion(_minRuleVersion, out Version? current) && incoming > current))
            {
                _minRuleVersion = ruleVersion;
            }
        }
    }
}

/// <summary>
/// 本地离线签名规则包管理器。仅信任内置发布者 RSA 公钥，使用 RSA-PSS/SHA-256 验签，
/// 支持 Schema v1/v2/v3、双层目录高版本优选、HKLM 单调防降级水位线校验、显式墓碑撤回与在线更新清单验签。
/// </summary>
public static class RulePackageManager
{
    public const string SigningKeyId = "3395882D18D66EFA1545C1FE6DD867EB004176D1";
    public const int MaximumPackageBytes = 4 * 1024 * 1024;
    public const int MaximumPayloadBytes = 3 * 1024 * 1024;
    public const string SourceBuiltIn = "BuiltIn";
    public const string SourceSignedPackage = "SignedPackage";
    private const string ProductName = "SteamSentinel";
    private static readonly object ImportLock = new();

    private static readonly JsonSerializerOptions PackageJsonOptions = new(JsonSerializerDefaults.Web)
    {
        PropertyNameCaseInsensitive = false,
        MaxDepth = 16,
        UnmappedMemberHandling = JsonUnmappedMemberHandling.Disallow,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string DefaultDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
        "SteamSentinel",
        "Rules");

    /// <summary>机器级受保护规则目录（%PROGRAMDATA%\SteamSentinel\Rules）。</summary>
    public static string MachineDirectory => Path.Combine(
        Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        "SteamSentinel",
        "Rules");

    /// <summary>
    /// 加载当前生效规则快照；未指定目录时同时核验 ProgramData 与 LocalAppData 双层规则目录并取版本最高者，
    /// 若生效版本低于 HKLM 水位线或在签名包验证失败回退时在 Metadata.Notice 写入双语警告。
    /// </summary>
    public static ActiveRuleSnapshot LoadActive(string? directory = null) =>
        directory is null
            ? LoadActiveCore(MachineDirectory, DefaultDirectory, watermarkStore: null, publicKey: null, now: null)
            : LoadActiveCore(machineDirectory: null, userDirectory: directory, watermarkStore: null, publicKey: null, now: null);

    /// <summary>双层规则目录与可注入水位线加载入口（支持测试隔离路径、内存水位线与测试公钥）。</summary>
    public static ActiveRuleSnapshot LoadActive(
        string? machineDirectory,
        string? userDirectory,
        IRuleWatermarkStore? watermarkStore = null,
        RSA? publicKey = null,
        DateTimeOffset? now = null) =>
        LoadActiveCore(machineDirectory, userDirectory, watermarkStore, publicKey, now);

    private static ActiveRuleSnapshot LoadActiveCore(
        string? machineDirectory,
        string? userDirectory,
        IRuleWatermarkStore? watermarkStore,
        RSA? publicKey,
        DateTimeOffset? now)
    {
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        ActiveRuleSnapshot selected = CreateSnapshot(builtIn, SourceBuiltIn);
        Version selectedVersion = ParseRuleVersionOrThrow(builtIn.Version);
        bool hasSignedCandidate = false;
        bool hasLoadFailure = false;
        DateTimeOffset effectiveNow = now ?? DateTimeOffset.UtcNow;

        List<string> candidateDirectories = [];
        HashSet<string> seenDirectories = new(StringComparer.OrdinalIgnoreCase);
        foreach (string? candidate in new[] { machineDirectory, userDirectory })
        {
            if (string.IsNullOrWhiteSpace(candidate)) continue;
            try
            {
                string fullDir = Path.GetFullPath(candidate);
                if (seenDirectories.Add(fullDir)) candidateDirectories.Add(fullDir);
            }
            catch (Exception ex) when (ex is ArgumentException or NotSupportedException or PathTooLongException)
            {
                hasLoadFailure = true;
            }
        }

        foreach (string dir in candidateDirectories)
        {
            string activePath = Path.Combine(dir, "active.rules.json");
            try
            {
                // 先区分“文件尚未部署”和“存在但不可读/重定向异常”
                try { _ = File.GetAttributes(activePath); }
                catch (FileNotFoundException) { continue; }
                catch (DirectoryNotFoundException) { continue; }

                using RSA? ownedKey = publicKey is null ? PublisherKey() : null;
                RSA verifyKey = publicKey ?? ownedKey!;
                RulePackagePayload payload = VerifyPackage(ReadLocalBytes(activePath), verifyKey, effectiveNow);
                RuleSet merged = MergeWithBuiltIn(builtIn, payload);
                Version candidateVersion = ParseRuleVersionOrThrow(payload.Version);

                // 同版本号优先保留机器级目录（candidateDirectories 按 Machine -> User 顺序遍历）
                if (!hasSignedCandidate || candidateVersion > selectedVersion)
                {
                    selected = CreateSnapshot(merged, SourceSignedPackage, versionOverride: payload.Version, publishedOverride: payload.PublishedAtUtc);
                    selectedVersion = candidateVersion;
                    hasSignedCandidate = true;
                }
            }
            catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException
                or CryptographicException or JsonException or ArgumentException or FormatException)
            {
                hasLoadFailure = true;
            }
        }

        string? downgradeNotice = null;
        try
        {
            IRuleWatermarkStore store = watermarkStore ?? new RegistryRuleWatermarkStore();
            string? minRuleVersion = store.ReadMinRuleVersion();
            if (!string.IsNullOrWhiteSpace(minRuleVersion) &&
                TryParseRuleVersion(minRuleVersion, out Version? minVersion) &&
                selectedVersion < minVersion)
            {
                downgradeNotice = DisplayText.Format("V050.Rules.WatermarkDowngradeNotice", selected.Metadata.Version, minRuleVersion);
            }
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            hasLoadFailure = true;
        }

        string? fallbackNotice = hasLoadFailure ? DisplayText.Get("Rules.Package.LoadFallbackNotice") : null;
        string? combinedNotice = (downgradeNotice, fallbackNotice) switch
        {
            ({ } d, { } f) => d + " " + f,
            ({ } d, null) => d,
            (null, { } f) => f,
            _ => null
        };

        return combinedNotice is null
            ? selected
            : selected with
            {
                Metadata = selected.Metadata with { Notice = combinedNotice }
            };
    }

    /// <summary>
    /// 验签并原子导入离线规则包，防止版本降级、规则被隐式删改以及多实例并发写入冲突。
    /// </summary>
    public static ActiveRuleSnapshot Import(string packagePath, string? directory = null) =>
        Import(packagePath, directory, watermarkStore: null, publicKey: null, now: null);

    /// <summary>带水位线与密钥注入的规则包导入入口（主要供 Broker 同步与测试使用）。</summary>
    public static ActiveRuleSnapshot Import(
        string packagePath,
        string? directory,
        IRuleWatermarkStore? watermarkStore,
        RSA? publicKey = null,
        DateTimeOffset? now = null)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(packagePath);
        byte[] bytes = ReadLocalBytes(packagePath);
        DateTimeOffset effectiveNow = now ?? DateTimeOffset.UtcNow;
        using RSA? ownedKey = publicKey is null ? PublisherKey() : null;
        RSA verifyKey = publicKey ?? ownedKey!;
        RulePackagePayload payload = VerifyPackage(bytes, verifyKey, effectiveNow);
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        RuleSet incoming = MergeWithBuiltIn(builtIn, payload);
        string targetDirectory = Path.GetFullPath(directory ?? DefaultDirectory);

        if (watermarkStore is not null)
        {
            string? minVersionText = watermarkStore.ReadMinRuleVersion();
            if (!string.IsNullOrWhiteSpace(minVersionText) &&
                TryParseRuleVersion(minVersionText, out Version? minVersion) &&
                ParseRuleVersionOrThrow(payload.Version) < minVersion)
            {
                throw new InvalidDataException("拒绝导入低于系统最低水位线版本的规则包。");
            }
        }

        lock (ImportLock)
        {
            EnsureLocal(targetDirectory);
            Directory.CreateDirectory(targetDirectory);
            EnsureLocal(targetDirectory);
            string lockPath = Path.Combine(targetDirectory, "import.lock");
            EnsureLocal(lockPath);

            using FileStream importLease = new(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            ActiveRuleSnapshot current = LoadActiveCore(
                machineDirectory: null,
                userDirectory: targetDirectory,
                watermarkStore: watermarkStore,
                publicKey: verifyKey,
                now: effectiveNow);
            ValidateTransition(current, payload.Version, incoming);

            if (CompareRuleVersions(payload.Version, current.Metadata.Version) == 0 &&
                current.Metadata.Notice is null &&
                current.Metadata.Source == SourceSignedPackage)
            {
                return current;
            }

            WriteActivePackageAtomic(targetDirectory, bytes, applyProtectedAcl: false);
            return LoadActiveCore(
                machineDirectory: null,
                userDirectory: targetDirectory,
                watermarkStore: watermarkStore,
                publicKey: verifyKey,
                now: effectiveNow);
        }
    }

    /// <summary>
    /// 由提权 Broker 调用：对锁定字节流再次执行 SHA-256 绑定与 RSA-PSS/SHA-256 验签，
    /// 检查水位线与规则迁移安全边界后原子写入 ProgramData\SteamSentinel\Rules\active.rules.json 并单调推进 HKLM 水位。
    /// </summary>
    public static ActiveRuleSnapshot PromoteToMachineStore(
        byte[] packageBytes,
        string expectedSha256,
        string? machineDirectory = null,
        IRuleWatermarkStore? watermarkStore = null,
        RSA? publicKey = null,
        DateTimeOffset? now = null,
        bool applyProtectedAcl = true)
    {
        ArgumentNullException.ThrowIfNull(packageBytes);
        if (!Validation.IsHexSha256(expectedSha256))
            throw new InvalidDataException("规则包预期 SHA-256 格式无效。");
        if (packageBytes.Length is 0 or > MaximumPackageBytes)
            throw new InvalidDataException("规则包大小超出限制。");

        string actualSha256 = Convert.ToHexString(SHA256.HashData(packageBytes));
        if (!actualSha256.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase))
            throw new InvalidDataException("规则包内容哈希与预期校验值不匹配。");

        DateTimeOffset effectiveNow = now ?? DateTimeOffset.UtcNow;
        using RSA? ownedKey = publicKey is null ? PublisherKey() : null;
        RSA verifyKey = publicKey ?? ownedKey!;
        RulePackagePayload payload = VerifyPackage(packageBytes, verifyKey, effectiveNow);
        RuleSet builtIn = RuleLoader.LoadEmbedded();
        RuleSet incoming = MergeWithBuiltIn(builtIn, payload);

        IRuleWatermarkStore store = watermarkStore ?? new RegistryRuleWatermarkStore();
        string? minVersionText = store.ReadMinRuleVersion();
        if (!string.IsNullOrWhiteSpace(minVersionText) &&
            TryParseRuleVersion(minVersionText, out Version? minVersion) &&
            ParseRuleVersionOrThrow(payload.Version) < minVersion)
        {
            throw new InvalidDataException("拒绝提升同步低于 HKLM 水位线的旧版规则包。");
        }

        string targetDirectory = Path.GetFullPath(machineDirectory ?? MachineDirectory);
        lock (ImportLock)
        {
            EnsureProtectedMachineDirectory(targetDirectory, applyProtectedAcl);
            string lockPath = Path.Combine(targetDirectory, "import.lock");
            EnsureLocal(lockPath);

            using FileStream importLease = new(lockPath, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            ActiveRuleSnapshot current = LoadActiveCore(
                machineDirectory: targetDirectory,
                userDirectory: null,
                watermarkStore: store,
                publicKey: verifyKey,
                now: effectiveNow);
            if (current.Metadata.Source == SourceSignedPackage)
                ValidateTransition(current, payload.Version, incoming);

            string activePath = Path.Combine(targetDirectory, "active.rules.json");
            bool sameActive = current.Metadata.Source == SourceSignedPackage &&
                              CompareRuleVersions(payload.Version, current.Metadata.Version) == 0 &&
                              File.Exists(activePath) &&
                              Convert.ToHexString(SHA256.HashData(ReadLocalBytes(activePath)))
                                  .Equals(actualSha256, StringComparison.OrdinalIgnoreCase);

            if (!sameActive)
                WriteActivePackageAtomic(targetDirectory, packageBytes, applyProtectedAcl);
            else if (applyProtectedAcl)
                ProtectMachineRuleFile(activePath);

            store.AdvanceMinRuleVersion(payload.Version);
            return LoadActiveCore(
                machineDirectory: targetDirectory,
                userDirectory: null,
                watermarkStore: store,
                publicKey: verifyKey,
                now: effectiveNow);
        }
    }

    /// <summary>只读核验机器级规则目录的 active.rules.json 是否匹配预期哈希且验签通过。</summary>
    public static bool VerifyMachineActivePackage(
        string? machineDirectory,
        string expectedSha256,
        RSA? publicKey = null,
        DateTimeOffset? now = null)
    {
        if (!Validation.IsHexSha256(expectedSha256)) return false;
        string targetDirectory = Path.GetFullPath(machineDirectory ?? MachineDirectory);
        string activePath = Path.Combine(targetDirectory, "active.rules.json");
        try
        {
            if (!File.Exists(activePath)) return false;
            byte[] bytes = ReadLocalBytes(activePath);
            string actualHash = Convert.ToHexString(SHA256.HashData(bytes));
            if (!actualHash.Equals(expectedSha256, StringComparison.OrdinalIgnoreCase)) return false;
            using RSA? ownedKey = publicKey is null ? PublisherKey() : null;
            _ = VerifyPackage(bytes, publicKey ?? ownedKey!, now ?? DateTimeOffset.UtcNow);
            return true;
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException
            or CryptographicException or JsonException or ArgumentException or FormatException)
        {
            return false;
        }
    }

    /// <summary>构建受保护机器规则目录安全描述符（SYSTEM/Administrators 完全控制，Users 只读遍历）。</summary>
    internal static DirectorySecurity BuildProtectedRuleDirectorySecurity() =>
        MachineStateSecurity.BuildProtectedDirectorySecurity(allowUsersBrowse: true);

    /// <summary>构建受保护机器规则文件安全描述符（SYSTEM/Administrators 完全控制，Users 仅只读）。</summary>
    internal static FileSecurity BuildProtectedRuleFileSecurity() =>
        MachineStateSecurity.BuildProtectedFileSecurity(new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null));

    /// <summary>
    /// 仅作为加密签名与数据边界契约的纯验证入口（便于独立测试使用临时 RSA 密钥验证正反用例）。
    /// </summary>
    public static RulePackagePayload VerifyPackage(byte[] bytes, RSA publicKey, DateTimeOffset now)
    {
        byte[] payloadBytes = VerifySignedEnvelope(bytes, publicKey, "规则包");
        RejectDuplicateProperties(payloadBytes);
        RulePackagePayload payload = JsonSerializer.Deserialize<RulePackagePayload>(payloadBytes, PackageJsonOptions)
            ?? throw new InvalidDataException("规则包载荷为空。");

        RuleSet builtIn = RuleLoader.LoadEmbedded();
        Version engineCurrent = ParseEngineVersion(ProductInfo.Version);
        if (payload.SchemaVersion is not (1 or 2 or 3) ||
            !string.Equals(payload.Product, ProductName, StringComparison.Ordinal) ||
            !TryParseRuleVersion(payload.Version, out Version? incomingVersion) ||
            !TryParseRuleVersion(builtIn.Version, out Version? builtInVersion) ||
            incomingVersion < builtInVersion ||
            !Version.TryParse(payload.MinimumEngineVersion, out Version? minimumEngine) ||
            minimumEngine > engineCurrent ||
            payload.PublishedAtUtc == default ||
            payload.ExpiresAtUtc == default ||
            payload.PublishedAtUtc > now.AddDays(2) ||
            payload.ExpiresAtUtc <= now ||
            payload.ExpiresAtUtc <= payload.PublishedAtUtc ||
            payload.ExpiresAtUtc - payload.PublishedAtUtc > TimeSpan.FromDays(366))
        {
            throw new InvalidDataException("规则包产品、版本、有效期或最低引擎要求不符合规定。");
        }

        _ = MergeWithBuiltIn(builtIn, payload);
        return payload;
    }

    /// <summary>使用内置发布者公钥验证在线更新清单的 RSA-PSS/SHA-256 签名及完整字段约束。</summary>
    public static RemoteUpdateManifest VerifyRemoteUpdateManifest(byte[] bytes, DateTimeOffset? now = null)
    {
        using RSA publicKey = PublisherKey();
        return VerifyRemoteUpdateManifest(bytes, publicKey, now ?? DateTimeOffset.UtcNow);
    }

    /// <summary>验证在线更新清单签名信封（支持测试注入临时 RSA 公钥验证正反用例）。</summary>
    public static RemoteUpdateManifest VerifyRemoteUpdateManifest(byte[] bytes, RSA publicKey, DateTimeOffset now)
    {
        byte[] payloadBytes = VerifySignedEnvelope(bytes, publicKey, "在线更新清单");
        RejectDuplicateProperties(payloadBytes);
        RemoteUpdateManifest manifest = JsonSerializer.Deserialize<RemoteUpdateManifest>(payloadBytes, PackageJsonOptions)
            ?? throw new InvalidDataException("在线更新清单载荷为空。");

        if (manifest.SchemaVersion is not (1 or 2) ||
            manifest.PublishedAtUtc == default ||
            manifest.ExpiresAtUtc == default ||
            manifest.PublishedAtUtc > now.AddDays(2) ||
            manifest.ExpiresAtUtc <= now ||
            manifest.ExpiresAtUtc <= manifest.PublishedAtUtc ||
            manifest.ExpiresAtUtc - manifest.PublishedAtUtc > TimeSpan.FromDays(366) ||
            !TryParseRuleVersion(manifest.LatestRuleVersion, out _) ||
            !IsSafeHttpsUrl(manifest.RulePackageUrl) ||
            !Validation.IsHexSha256(manifest.RulePackageSha256) ||
            !TryParseAppVersion(manifest.LatestAppVersion, out Version? latestApp) ||
            !TryParseAppVersion(manifest.MinimumSupportedAppVersion, out Version? minimumApp) ||
            minimumApp > latestApp ||
            manifest.AppDownloadUrls is null ||
            manifest.AppDownloadUrls.Count is < 1 or > 8 ||
            manifest.AppDownloadUrls.Any(url => !IsSafeHttpsUrl(url)) ||
            manifest.AppDownloadUrls.Distinct(StringComparer.OrdinalIgnoreCase).Count() != manifest.AppDownloadUrls.Count ||
            !Validation.IsHexSha256(manifest.AppInstallerSha256) ||
            !IsValidReleaseNotes(manifest.ReleaseNotesZh) ||
            !IsValidReleaseNotes(manifest.ReleaseNotesEn))
        {
            throw new InvalidDataException("在线更新清单架构版本、有效期、应用版本或下载地址校验失败。");
        }

        return manifest;
    }

    private static byte[] VerifySignedEnvelope(byte[] bytes, RSA publicKey, string label)
    {
        ArgumentNullException.ThrowIfNull(bytes);
        ArgumentNullException.ThrowIfNull(publicKey);
        if (bytes.Length is 0 or > MaximumPackageBytes)
            throw new InvalidDataException($"{label}大小超出限制。");

        RejectDuplicateProperties(bytes);
        RulePackageEnvelope envelope = JsonSerializer.Deserialize<RulePackageEnvelope>(bytes, PackageJsonOptions)
            ?? throw new InvalidDataException($"{label}信封为空。");
        if (envelope.SchemaVersion is not (1 or 2) ||
            !string.Equals(envelope.KeyId, SigningKeyId, StringComparison.Ordinal) ||
            string.IsNullOrEmpty(envelope.PayloadBase64) ||
            string.IsNullOrEmpty(envelope.SignatureBase64))
        {
            throw new InvalidDataException($"不支持的{label}格式或签名密钥身份。");
        }

        byte[] payloadBytes = Convert.FromBase64String(envelope.PayloadBase64);
        byte[] signature = Convert.FromBase64String(envelope.SignatureBase64);
        if (payloadBytes.Length is 0 or > MaximumPayloadBytes ||
            signature.Length != publicKey.KeySize / 8 ||
            !publicKey.VerifyData(payloadBytes, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pss))
        {
            throw new InvalidDataException($"{label} RSA-PSS/SHA-256 签名校验失败。");
        }

        return payloadBytes;
    }

    internal static RuleSet MergeWithBuiltIn(RuleSet builtIn, RulePackagePayload payload)
    {
        ArgumentNullException.ThrowIfNull(builtIn);
        ArgumentNullException.ThrowIfNull(payload);

        HashSet<string> revokedIds = new(StringComparer.OrdinalIgnoreCase);
        List<string> normalizedRevoked = [];
        if (payload.RevokedRuleIds is not null)
        {
            RuleLoader.ValidateRevokedRuleIds(payload.RevokedRuleIds);
            foreach (string id in payload.RevokedRuleIds)
            {
                if (revokedIds.Add(id)) normalizedRevoked.Add(id);
            }
        }

        List<HashRule> mergedHashes = builtIn.KnownHashes
            .Where(r => !revokedIds.Contains(r.Id))
            .ToList();
        Dictionary<string, HashRule> hashById = mergedHashes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        Dictionary<string, HashRule> hashByDigest = mergedHashes.ToDictionary(r => r.Sha256, StringComparer.OrdinalIgnoreCase);
        if (payload.KnownHashes is not null)
        {
            foreach (HashRule incoming in payload.KnownHashes)
            {
                if (incoming is null) throw new InvalidDataException("规则包内存在空哈希规则。");
                if (revokedIds.Contains(incoming.Id))
                    throw new InvalidDataException($"规则包不能同时定义并撤回同一哈希规则：{incoming.Id}");
                bool existingId = hashById.TryGetValue(incoming.Id, out HashRule? byIdRule);
                bool existingDigest = hashByDigest.TryGetValue(incoming.Sha256, out HashRule? byDigestRule);
                if (existingId || existingDigest)
                {
                    if (!existingId || !existingDigest || !SameHashRule(byIdRule!, incoming) || !SameHashRule(byDigestRule!, incoming))
                        throw new InvalidDataException($"规则包试图改写或冲突已有哈希规则：{incoming.Id}");
                    continue;
                }
                mergedHashes.Add(incoming);
                hashById.Add(incoming.Id, incoming);
                hashByDigest.Add(incoming.Sha256, incoming);
            }
        }

        List<StringRule> mergedStrings = builtIn.SuspiciousStrings
            .Where(r => !revokedIds.Contains(r.Id))
            .ToList();
        Dictionary<string, StringRule> stringById = mergedStrings.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        if (payload.SuspiciousStrings is not null)
        {
            foreach (StringRule incoming in payload.SuspiciousStrings)
            {
                if (incoming is null) throw new InvalidDataException("规则包内存在空字符串规则。");
                if (revokedIds.Contains(incoming.Id))
                    throw new InvalidDataException($"规则包不能同时定义并撤回同一字符串规则：{incoming.Id}");
                if (stringById.TryGetValue(incoming.Id, out StringRule? existing))
                {
                    if (!SameStringRule(existing, incoming))
                        throw new InvalidDataException($"规则包试图改写已有字符串规则：{incoming.Id}");
                    continue;
                }
                mergedStrings.Add(incoming);
                stringById.Add(incoming.Id, incoming);
            }
        }

        List<DeclarativeFamilyDefinition> mergedFamilies = builtIn.Families
            .Where(f => !revokedIds.Contains(f.FamilyId))
            .Select(NormalizeFamily)
            .ToList();
        Dictionary<string, DeclarativeFamilyDefinition> familyById = mergedFamilies
            .ToDictionary(f => f.FamilyId, StringComparer.OrdinalIgnoreCase);
        if (payload.Families is not null)
        {
            foreach (DeclarativeFamilyDefinition incoming in payload.Families)
            {
                if (incoming is null) throw new InvalidDataException("规则包内存在空声明式家族定义。");
                if (revokedIds.Contains(incoming.FamilyId))
                    throw new InvalidDataException($"规则包不能同时定义并撤回同一声明式家族：{incoming.FamilyId}");
                DeclarativeFamilyDefinition normalized = NormalizeFamily(incoming);
                if (familyById.TryGetValue(normalized.FamilyId, out DeclarativeFamilyDefinition? existing))
                {
                    if (!SameFamilyDefinition(existing, normalized))
                        throw new InvalidDataException($"规则包试图改写已有声明式家族：{normalized.FamilyId}");
                    continue;
                }
                mergedFamilies.Add(normalized);
                familyById.Add(normalized.FamilyId, normalized);
            }
        }

        string effectiveSchema = EffectiveSchemaVersion(builtIn.SchemaVersion, payload.SchemaVersion);
        // Schema v1/v2 包不得携带 v3 属性（0.5.0 客户端会因 Disallow 拒收，必须保持对称 fail-closed）
        if (payload.SchemaVersion < 3 &&
            (payload.VerifiedSteamBinaryHashes is not null || payload.KnownLocalCaHints is not null))
        {
            throw new InvalidDataException("Schema v1/v2 规则包不得包含 v3 专属的官方二进制白名单或本地 CA 提示字段。");
        }

        // v1/v2 包仅保留内置条目（受 RevokedRuleIds 撤回）；v3 包按 Id 合并去重且禁止改写已有条目
        List<VerifiedSteamBinaryRule> mergedBinaries = MergeById(
            builtIn.VerifiedSteamBinaryHashes,
            payload.VerifiedSteamBinaryHashes,
            rule => rule.Id,
            SameVerifiedSteamBinary,
            revokedIds,
            "官方二进制白名单");
        List<KnownLocalCaHintRule> mergedCaHints = MergeById(
            builtIn.KnownLocalCaHints,
            payload.KnownLocalCaHints,
            rule => rule.Id,
            SameKnownLocalCaHint,
            revokedIds,
            "本地 CA 提示");

        RuleSet merged = new()
        {
            SchemaVersion = effectiveSchema,
            Version = payload.Version,
            PublishedAtUtc = payload.PublishedAtUtc,
            KnownHashes = mergedHashes,
            KnownDomains = MergeTextList(builtIn.KnownDomains, payload.KnownDomains),
            KnownProcessNames = MergeTextList(builtIn.KnownProcessNames, payload.KnownProcessNames),
            KnownRunValueNames = MergeTextList(builtIn.KnownRunValueNames, payload.KnownRunValueNames),
            KnownTaskNames = MergeTextList(builtIn.KnownTaskNames, payload.KnownTaskNames),
            KnownPathTemplates = MergeTextList(builtIn.KnownPathTemplates, payload.KnownPathTemplates),
            SuspiciousStrings = mergedStrings,
            SteamInjectionNames = MergeTextList(builtIn.SteamInjectionNames, payload.SteamInjectionNames),
            DangerousExtensions = [.. builtIn.DangerousExtensions],
            ArchiveExtensions = [.. builtIn.ArchiveExtensions],
            RevokedRuleIds = normalizedRevoked,
            Families = mergedFamilies,
            VerifiedSteamBinaryHashes = mergedBinaries,
            KnownLocalCaHints = mergedCaHints
        };

        RuleLoader.Validate(merged);
        return merged;
    }

    /// <summary>合并后规则集架构版本取内置与外部规则包的最大值（"1"/"2"/"3"）。</summary>
    internal static string EffectiveSchemaVersion(string? builtInSchema, int payloadSchema)
    {
        int builtInValue = builtInSchema switch { "3" => 3, "2" => 2, "1" => 1, _ => 0 };
        if (builtInValue == 0 || payloadSchema is < 1 or > 3)
            throw new InvalidDataException("规则架构版本不受支持。");
        return Math.Max(builtInValue, payloadSchema).ToString(CultureInfo.InvariantCulture);
    }

    private static List<T> MergeById<T>(
        IEnumerable<T> builtInItems,
        IEnumerable<T>? additions,
        Func<T, string> idSelector,
        Func<T, T, bool> sameItem,
        IReadOnlySet<string> revokedIds,
        string label) where T : class
    {
        List<T> merged = [];
        Dictionary<string, T> byId = new(StringComparer.OrdinalIgnoreCase);
        foreach (T item in builtInItems)
        {
            if (item is null) throw new InvalidDataException($"内置{label}存在空条目。");
            string id = idSelector(item) ?? string.Empty;
            if (revokedIds.Contains(id)) continue;
            if (!byId.TryAdd(id, item)) throw new InvalidDataException($"内置{label}存在重复标识：{id}");
            merged.Add(item);
        }
        if (additions is null) return merged;

        foreach (T incoming in additions)
        {
            if (incoming is null) throw new InvalidDataException($"规则包内存在空{label}条目。");
            string id = idSelector(incoming) ?? string.Empty;
            if (revokedIds.Contains(id))
                throw new InvalidDataException($"规则包不能同时定义并撤回同一{label}：{id}");
            if (byId.TryGetValue(id, out T? existing))
            {
                if (!sameItem(existing, incoming))
                    throw new InvalidDataException($"规则包试图改写已有{label}：{id}");
                continue;
            }
            byId.Add(id, incoming);
            merged.Add(incoming);
        }
        return merged;
    }

    private static bool SameVerifiedSteamBinary(VerifiedSteamBinaryRule a, VerifiedSteamBinaryRule b) =>
        string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(NormalizeBinaryPath(a.RelativePath), NormalizeBinaryPath(b.RelativePath), StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Sha256, b.Sha256, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Label, b.Label, StringComparison.Ordinal);

    private static bool SameKnownLocalCaHint(KnownLocalCaHintRule a, KnownLocalCaHintRule b) =>
        string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.SubjectContains?.Trim(), b.SubjectContains?.Trim(), StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.DisplayName, b.DisplayName, StringComparison.Ordinal) &&
        string.Equals(a.Category, b.Category, StringComparison.Ordinal);

    private static string NormalizeBinaryPath(string? path) => (path ?? string.Empty).Replace('\\', '/');

    /// <summary>白名单/提示类列表按 Id 精确等价比较（仅用于同版本内容一致性校验）。</summary>
    private static bool SameItemsById<T>(IReadOnlyList<T>? left, IReadOnlyList<T>? right, Func<T, string> idSelector, Func<T, T, bool> sameItem)
    {
        IReadOnlyList<T> l = left ?? [];
        IReadOnlyList<T> r = right ?? [];
        if (l.Count != r.Count) return false;
        Dictionary<string, T> rightById = new(StringComparer.OrdinalIgnoreCase);
        foreach (T item in r)
            if (item is null || !rightById.TryAdd(idSelector(item), item)) return false;
        foreach (T item in l)
            if (item is null || !rightById.TryGetValue(idSelector(item), out T? other) || !sameItem(item, other)) return false;
        return true;
    }

    internal static void ValidateTransition(ActiveRuleSnapshot current, string nextVersion, RuleSet next)
    {
        if (CompareRuleVersions(nextVersion, current.Metadata.Version) < 0)
            throw new InvalidDataException("拒绝导入版本号低于当前生效规则的旧规则包。");

        if (!IsSupersetOrEqual(current.Rules, next))
            throw new InvalidDataException("更新规则包不得隐式删除或改写当前已生效的规则。");

        if (CompareRuleVersions(nextVersion, current.Metadata.Version) == 0 && !SameRuleSet(current.Rules, next))
            throw new InvalidDataException("同版本号规则包内容与当前生效规则存在冲突，请使用递增版本号发布。");
    }

    private static ActiveRuleSnapshot CreateSnapshot(RuleSet rules, string source, string? versionOverride = null, DateTimeOffset? publishedOverride = null) =>
        new(rules, new RuleSetMetadata(
            versionOverride ?? rules.Version,
            publishedOverride ?? rules.PublishedAtUtc,
            source,
            rules.KnownHashes.Count,
            rules.KnownDomains.Count));

    private static DeclarativeFamilyDefinition NormalizeFamily(DeclarativeFamilyDefinition family)
    {
        Dictionary<string, string> mappings = new(StringComparer.OrdinalIgnoreCase);
        if (family.RoleMappings is not null)
        {
            foreach ((string key, string value) in family.RoleMappings)
            {
                if (!mappings.TryAdd(key, value))
                    throw new InvalidDataException($"声明式家族存在大小写冲突的角色映射键：{key}");
            }
        }

        return new DeclarativeFamilyDefinition
        {
            FamilyId = family.FamilyId,
            ResidentDirectoryTemplates = family.ResidentDirectoryTemplates is null ? null! : [.. family.ResidentDirectoryTemplates],
            UpdaterDirectoryTemplates = family.UpdaterDirectoryTemplates is null ? null! : [.. family.UpdaterDirectoryTemplates],
            BackupExtensions = family.BackupExtensions is null ? null! : [.. family.BackupExtensions],
            WatchdogRequiredTokens = family.WatchdogRequiredTokens is null ? null! : [.. family.WatchdogRequiredTokens],
            RoleMappings = family.RoleMappings is null ? null! : mappings
        };
    }

    private static List<string> MergeTextList(IEnumerable<string> existing, IEnumerable<string>? additions)
    {
        List<string> merged = [];
        HashSet<string> seen = new(StringComparer.OrdinalIgnoreCase);
        foreach (string item in existing)
            if (seen.Add(item)) merged.Add(item);
        if (additions is not null)
        {
            foreach (string item in additions)
            {
                if (item is null) throw new InvalidDataException("规则包列表内包含空值。");
                if (seen.Add(item)) merged.Add(item);
            }
        }
        return merged;
    }

    /// <summary>校验候选取样是否为基线规则的超集或等价集合；允许通过候选项的 RevokedRuleIds 显式撤回非自保护规则。</summary>
    internal static bool IsSupersetOrEqual(RuleSet baseline, RuleSet candidate) =>
        IsSupersetOrEqualCore(baseline, candidate, allowRevocations: true);

    private static bool IsSupersetOrEqualCore(RuleSet baseline, RuleSet candidate, bool allowRevocations)
    {
        HashSet<string> revokedByCandidate = allowRevocations
            ? new HashSet<string>(candidate.RevokedRuleIds ?? [], StringComparer.OrdinalIgnoreCase)
            : new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (string revokedId in revokedByCandidate)
        {
            if (RuleLoader.IsProtectedBuiltInRuleId(revokedId)) return false;
        }

        Dictionary<string, HashRule> candidateHashes = candidate.KnownHashes.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        foreach (HashRule item in baseline.KnownHashes)
        {
            if (revokedByCandidate.Contains(item.Id))
            {
                if (candidateHashes.ContainsKey(item.Id)) return false;
                continue;
            }
            if (!candidateHashes.TryGetValue(item.Id, out HashRule? found) || !SameHashRule(item, found)) return false;
        }

        Dictionary<string, StringRule> candidateStrings = candidate.SuspiciousStrings.ToDictionary(r => r.Id, StringComparer.OrdinalIgnoreCase);
        foreach (StringRule item in baseline.SuspiciousStrings)
        {
            if (revokedByCandidate.Contains(item.Id))
            {
                if (candidateStrings.ContainsKey(item.Id)) return false;
                continue;
            }
            if (!candidateStrings.TryGetValue(item.Id, out StringRule? found) || !SameStringRule(item, found)) return false;
        }

        Dictionary<string, DeclarativeFamilyDefinition> candidateFamilies = candidate.Families.ToDictionary(f => f.FamilyId, StringComparer.OrdinalIgnoreCase);
        foreach (DeclarativeFamilyDefinition item in baseline.Families)
        {
            if (revokedByCandidate.Contains(item.FamilyId))
            {
                if (candidateFamilies.ContainsKey(item.FamilyId)) return false;
                continue;
            }
            if (!candidateFamilies.TryGetValue(item.FamilyId, out DeclarativeFamilyDefinition? found) ||
                !SameFamilyDefinition(item, found))
            {
                return false;
            }
        }

        return ContainsAll(candidate.KnownDomains, baseline.KnownDomains) &&
               ContainsAll(candidate.KnownProcessNames, baseline.KnownProcessNames) &&
               ContainsAll(candidate.KnownRunValueNames, baseline.KnownRunValueNames) &&
               ContainsAll(candidate.KnownTaskNames, baseline.KnownTaskNames) &&
               ContainsAll(candidate.KnownPathTemplates, baseline.KnownPathTemplates) &&
               ContainsAll(candidate.SteamInjectionNames, baseline.SteamInjectionNames);
    }

    // 说明：超集校验只约束检测类规则；v3 白名单与 CA 提示属于放行/归因类，后续包缩减它们只会使检测更保守，
    // 因此允许 v2 包在 v3 包之后发布；同版本内容一致性由 SameRuleSet 精确比较。
    private static bool SameRuleSet(RuleSet first, RuleSet second) =>
        IsSupersetOrEqualCore(first, second, allowRevocations: false) &&
        IsSupersetOrEqualCore(second, first, allowRevocations: false) &&
        SetEquals(first.RevokedRuleIds ?? [], second.RevokedRuleIds ?? []) &&
        SameItemsById(first.VerifiedSteamBinaryHashes, second.VerifiedSteamBinaryHashes, rule => rule.Id, SameVerifiedSteamBinary) &&
        SameItemsById(first.KnownLocalCaHints, second.KnownLocalCaHints, rule => rule.Id, SameKnownLocalCaHint);

    private static bool ContainsAll(IEnumerable<string> superset, IEnumerable<string> subset)
    {
        HashSet<string> set = new(superset, StringComparer.OrdinalIgnoreCase);
        return subset.All(set.Contains);
    }

    private static bool SetEquals(IEnumerable<string> left, IEnumerable<string> right)
    {
        HashSet<string> leftSet = new(left, StringComparer.OrdinalIgnoreCase);
        return leftSet.SetEquals(right);
    }

    private static bool SameFamilyDefinition(DeclarativeFamilyDefinition a, DeclarativeFamilyDefinition b)
    {
        if (!string.Equals(a.FamilyId, b.FamilyId, StringComparison.OrdinalIgnoreCase) ||
            !SetEquals(a.ResidentDirectoryTemplates, b.ResidentDirectoryTemplates) ||
            !SetEquals(a.UpdaterDirectoryTemplates, b.UpdaterDirectoryTemplates) ||
            !SetEquals(a.BackupExtensions, b.BackupExtensions) ||
            !SetEquals(a.WatchdogRequiredTokens, b.WatchdogRequiredTokens))
        {
            return false;
        }

        Dictionary<string, string> mapA = new(StringComparer.OrdinalIgnoreCase);
        foreach ((string k, string v) in a.RoleMappings) mapA[k] = v;
        Dictionary<string, string> mapB = new(StringComparer.OrdinalIgnoreCase);
        foreach ((string k, string v) in b.RoleMappings) mapB[k] = v;

        if (mapA.Count != mapB.Count) return false;
        foreach ((string key, string value) in mapA)
        {
            if (!mapB.TryGetValue(key, out string? other) ||
                !string.Equals(value, other, StringComparison.OrdinalIgnoreCase))
                return false;
        }
        return true;
    }

    private static bool SameHashRule(HashRule a, HashRule b) =>
        string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Sha256, b.Sha256, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Label, b.Label, StringComparison.Ordinal) &&
        a.Severity == b.Severity &&
        a.Malware == b.Malware &&
        a.Remediable == b.Remediable &&
        string.Equals(a.Evidence, b.Evidence, StringComparison.Ordinal) &&
        SameDisplayMessage(a.LabelMessage, b.LabelMessage) &&
        SameDisplayMessage(a.EvidenceMessage, b.EvidenceMessage);

    private static bool SameStringRule(StringRule a, StringRule b) =>
        string.Equals(a.Id, b.Id, StringComparison.OrdinalIgnoreCase) &&
        string.Equals(a.Value, b.Value, StringComparison.OrdinalIgnoreCase) &&
        a.Score == b.Score &&
        string.Equals(a.Label, b.Label, StringComparison.Ordinal) &&
        SameDisplayMessage(a.LabelMessage, b.LabelMessage);

    private static bool SameDisplayMessage(DisplayMessage? a, DisplayMessage? b)
    {
        if (ReferenceEquals(a, b)) return true;
        if (a is null || b is null) return false;
        if (!string.Equals(a.MessageId, b.MessageId, StringComparison.Ordinal)) return false;
        IReadOnlyList<DisplayArgument> left = a.Arguments ?? [];
        IReadOnlyList<DisplayArgument> right = b.Arguments ?? [];
        if (left.Count != right.Count) return false;
        for (int i = 0; i < left.Count; i++)
        {
            if (!string.Equals(left[i].OriginalText, right[i].OriginalText, StringComparison.Ordinal) ||
                !SameDisplayMessage(left[i].Message, right[i].Message))
                return false;
        }
        return true;
    }

    private static int CompareRuleVersions(string left, string right) =>
        ParseRuleVersionOrThrow(left).CompareTo(ParseRuleVersionOrThrow(right));

    private static Version ParseRuleVersionOrThrow(string text)
    {
        if (!TryParseRuleVersion(text, out Version version))
            throw new InvalidDataException("规则版本号格式无效，必须为四段数字格式（例如 2026.11.17.1）。");
        return version;
    }

    internal static bool TryParseRuleVersion(string? text, out Version version)
    {
        version = new Version(0, 0, 0, 0);
        if (string.IsNullOrWhiteSpace(text)) return false;
        string[] parts = text.Split('.');
        if (parts.Length != 4) return false;
        int[] nums = new int[4];
        for (int i = 0; i < 4; i++)
        {
            if (parts[i].Length == 0 || !parts[i].All(char.IsAsciiDigit) ||
                !int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out nums[i]))
                return false;
        }
        version = new Version(nums[0], nums[1], nums[2], nums[3]);
        return true;
    }

    private static bool TryParseAppVersion(string? text, out Version version)
    {
        version = new Version(0, 0, 0);
        if (string.IsNullOrWhiteSpace(text) || text.Length > 64) return false;
        string[] parts = text.Split('.');
        if (parts.Length is not (3 or 4)) return false;
        int[] nums = new int[parts.Length];
        for (int i = 0; i < parts.Length; i++)
        {
            if (parts[i].Length == 0 || !parts[i].All(char.IsAsciiDigit) ||
                !int.TryParse(parts[i], NumberStyles.None, CultureInfo.InvariantCulture, out nums[i]))
                return false;
        }
        version = parts.Length == 3
            ? new Version(nums[0], nums[1], nums[2])
            : new Version(nums[0], nums[1], nums[2], nums[3]);
        return true;
    }

    private static bool IsSafeHttpsUrl(string? url)
    {
        if (string.IsNullOrWhiteSpace(url) || url.Length > 2048 || url.Any(char.IsControl)) return false;
        if (!Uri.TryCreate(url, UriKind.Absolute, out Uri? uri)) return false;
        return uri.Scheme.Equals(Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase) &&
               !string.IsNullOrWhiteSpace(uri.Host) &&
               string.IsNullOrEmpty(uri.UserInfo) &&
               string.IsNullOrEmpty(uri.Fragment);
    }

    private static bool IsValidReleaseNotes(string? notes) =>
        !string.IsNullOrWhiteSpace(notes) &&
        notes.Length <= 32_768 &&
        notes.All(ch => ch is '\r' or '\n' or '\t' || !char.IsControl(ch));

    private static Version ParseEngineVersion(string text)
    {
        string normalized = string.IsNullOrWhiteSpace(text) ? "0.0.0" : text.Split('-')[0];
        return Version.TryParse(normalized, out Version? parsed) ? parsed : new Version(0, 0, 0);
    }

    private static void EnsureProtectedMachineDirectory(string targetDirectory, bool applyProtectedAcl)
    {
        EnsureLocal(targetDirectory);
        string? parent = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(targetDirectory));
        if (!string.IsNullOrEmpty(parent))
        {
            EnsureLocal(parent);
            if (!Directory.Exists(parent))
            {
                if (File.Exists(parent)) throw new IOException("父级路径存在同名文件。");
                Directory.CreateDirectory(parent);
                if (applyProtectedAcl)
                {
                    FileSystemAclExtensions.SetAccessControl(
                        new DirectoryInfo(parent),
                        BuildProtectedRuleDirectorySecurity());
                    MachineStateSecurity.EnsureProtectedPath(parent);
                }
            }
            else if (applyProtectedAcl)
            {
                MachineStateSecurity.EnsureProtectedPath(parent);
            }
        }

        if (File.Exists(targetDirectory))
            throw new IOException("目标规则目录路径被同名文件占用。");

        if (!Directory.Exists(targetDirectory))
        {
            Directory.CreateDirectory(targetDirectory);
            if (applyProtectedAcl)
            {
                FileSystemAclExtensions.SetAccessControl(
                    new DirectoryInfo(targetDirectory),
                    BuildProtectedRuleDirectorySecurity());
                MachineStateSecurity.EnsureProtectedPath(targetDirectory);
            }
        }
        else if (applyProtectedAcl)
        {
            MachineStateSecurity.EnsureProtectedPath(targetDirectory);
            FileSystemAclExtensions.SetAccessControl(
                new DirectoryInfo(targetDirectory),
                BuildProtectedRuleDirectorySecurity());
            MachineStateSecurity.EnsureProtectedPath(targetDirectory);
        }
    }

    private static void WriteActivePackageAtomic(string targetDirectory, byte[] bytes, bool applyProtectedAcl)
    {
        string activePath = Path.Combine(targetDirectory, "active.rules.json");
        EnsureLocal(activePath);
        string temporaryPath = Path.Combine(targetDirectory, Guid.NewGuid().ToString("N") + ".tmp");
        try
        {
            using (FileStream stream = new(temporaryPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                stream.Write(bytes);
                stream.Flush(flushToDisk: true);
            }
            EnsureLocal(activePath);
            File.Move(temporaryPath, activePath, overwrite: true);
            if (applyProtectedAcl) ProtectMachineRuleFile(activePath);
        }
        finally
        {
            if (File.Exists(temporaryPath)) File.Delete(temporaryPath);
        }
    }

    private static void ProtectMachineRuleFile(string activePath)
    {
        EnsureLocal(activePath);
        FileSystemAclExtensions.SetAccessControl(new FileInfo(activePath), BuildProtectedRuleFileSecurity());
        MachineStateSecurity.EnsureProtectedPath(activePath);
    }

    private static RSA PublisherKey()
    {
        using Stream source = typeof(RulePackageManager).Assembly
            .GetManifestResourceStream("SteamSentinel.Core.Rules.rule-signing.cer")
            ?? throw new CryptographicException("未找到内置规则签名公钥证书。");
        using MemoryStream buffer = new();
        source.CopyTo(buffer);
        using X509Certificate2 certificate = X509CertificateLoader.LoadCertificate(buffer.ToArray());
        if (!string.Equals(certificate.Thumbprint, SigningKeyId, StringComparison.Ordinal))
            throw new CryptographicException("内置规则签名信任身份校验不一致。");
        return certificate.GetRSAPublicKey() ?? throw new CryptographicException("内置规则签名公钥不可用。");
    }

    private static byte[] ReadLocalBytes(string path)
    {
        EnsureLocal(path);
        using FileStream stream = new(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        if (stream.Length is 0 or > MaximumPackageBytes)
            throw new InvalidDataException("规则包大小不符合限制。");
        byte[] bytes = new byte[checked((int)stream.Length)];
        stream.ReadExactly(bytes);
        return bytes;
    }

    private static void EnsureLocal(string path)
    {
        if (!ContentDiscovery.IsLocalSafePath(Path.GetFullPath(path)))
            throw new IOException("规则文件必须位于可安全读取的本地目录，不支持网络路径或重解析点。");
    }

    private static void RejectDuplicateProperties(byte[] bytes)
    {
        using JsonDocument document = JsonDocument.Parse(bytes, new JsonDocumentOptions { MaxDepth = 16 });
        Walk(document.RootElement);

        static void Walk(JsonElement element)
        {
            if (element.ValueKind == JsonValueKind.Object)
            {
                HashSet<string> names = new(StringComparer.Ordinal);
                foreach (JsonProperty property in element.EnumerateObject())
                {
                    if (!names.Add(property.Name))
                        throw new InvalidDataException("规则包包含重复 JSON 属性字段。");
                    Walk(property.Value);
                }
            }
            else if (element.ValueKind == JsonValueKind.Array)
            {
                foreach (JsonElement child in element.EnumerateArray()) Walk(child);
            }
        }
    }
}
