using System.Buffers.Binary;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;
using SteamSentinel.Broker;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Remediation;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Rules;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Steam;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// 验证 v0.5.1 官方 Steam 清单增强（package\beta、PE 架构优先级、ActiveCefSubdirectories、副清单索引）
    /// 与可重建/废弃二进制文件（CryptCompanionBinary、LegacyCefBinary）的 64 MiB 捕获、Broker 独立重校验及可信回滚闭环。
    /// </summary>
    internal static async Task TestV051CatalogAndRepairAsync(string root)
    {
        string work = Path.Combine(root, "v051-catalog-repair-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);

        try
        {
            await TestManifestSelectionAndArchitecturePriorityAsync(work);
            await TestSecondaryInstalledAndCompanionPredicatesAsync(work);
            await TestCryptAndLegacyCefRemediationLifecycleAsync(work);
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
            catch
            {
                // 临时测试目录清理失败不影响测试断言结论。
            }
        }
    }

    private static async Task TestManifestSelectionAndArchitecturePriorityAsync(string work)
    {
        string manifestTemplate =
            """
            "win64"
            {
                "version"        "1794536400"
                "ostype"        "win10"
                "resources_all"
                {
                    "file"        "resources_all.zip.1111111111111111111111111111111111111111"
                    "size"        "100"
                    "sha2"        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
                }
            }
            """;

        string win64Manifest = manifestTemplate.Replace("    ", "\t", StringComparison.Ordinal);
        string win32Manifest = win64Manifest.Replace("\"win64\"", "\"win32\"", StringComparison.Ordinal);
        string betaWin64Manifest = win64Manifest.Replace("1794536400", "1794536401", StringComparison.Ordinal);
        string betaWin32Manifest = win32Manifest.Replace("1794536400", "1794536402", StringComparison.Ordinal);

        // 1. package\beta 生效：当存在有效分支名时优先选择 steam_client_<beta>_win64.manifest
        string betaRoot = Path.Combine(work, "beta-x64");
        string betaPkg = Path.Combine(betaRoot, "package");
        Directory.CreateDirectory(betaPkg);
        await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), CreateMinimalPeHeader(0x8664));
        await File.WriteAllTextAsync(Path.Combine(betaPkg, "steam_client_win64.manifest"), win64Manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(betaPkg, "steam_client_win32.manifest"), win32Manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(betaPkg, "steam_client_publicbeta_win64.manifest"), betaWin64Manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(betaPkg, "steam_client_publicbeta_win32.manifest"), betaWin32Manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(betaPkg, "beta"), "  publicbeta\r\n", new UTF8Encoding(false));

        Check("v0.5.1 清单读取 package\\beta 优先选择 steam_client_publicbeta_win64.manifest",
            SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? betaCat) &&
            Path.GetFileName(betaCat.ManifestPath) == "steam_client_publicbeta_win64.manifest" &&
            betaCat.ClientVersion == "1794536401");

        // 2. x86 steam.exe (0x014c) + package\beta -> 优先选择 steam_client_<beta>_win32.manifest
        await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), CreateMinimalPeHeader(0x014C));
        Check("v0.5.1 x86 steam.exe 配合 package\\beta 优先选择 steam_client_publicbeta_win32.manifest",
            SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? betaX86Cat) &&
            Path.GetFileName(betaX86Cat.ManifestPath) == "steam_client_publicbeta_win32.manifest" &&
            betaX86Cat.ClientVersion == "1794536402");

        // 3. 无效或 "none" 的 package\beta 均被安全忽略并按 steam.exe PE Machine 决定 win32/win64 优先级
        foreach (string ignoredBeta in new[] { "", "   \r\n", "none", "NONE\n", "../evil", "bad.branch", "space branch", new string('a', 65) })
        {
            await File.WriteAllTextAsync(Path.Combine(betaPkg, "beta"), ignoredBeta, new UTF8Encoding(false));
            await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), CreateMinimalPeHeader(0x014C));
            bool x86Ok = SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? x86Fallback) &&
                         Path.GetFileName(x86Fallback.ManifestPath) == "steam_client_win32.manifest";

            await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), CreateMinimalPeHeader(0x8664));
            bool x64Ok = SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? x64Fallback) &&
                         Path.GetFileName(x64Fallback.ManifestPath) == "steam_client_win64.manifest";

            string label = ignoredBeta.Length > 20 ? "len65" : ignoredBeta.Replace("\r", "\\r").Replace("\n", "\\n");
            Check($"v0.5.1 忽略无效或none的beta({label})并正确按steam.exe架构择优", x86Ok && x64Ok);
        }

        // 4. 非法 UTF-8 的 package\beta、非 PE / 损坏 e_lfanew / 缺失 steam.exe 均安全回退至 win64 优先
        await File.WriteAllBytesAsync(Path.Combine(betaPkg, "beta"), [0xFF, 0xFE, 0xFD]);
        await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), CreateMinimalPeHeader(0x8664));
        bool invalidUtf8BetaOk = SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? invalidUtf8Cat) &&
                                 Path.GetFileName(invalidUtf8Cat.ManifestPath) == "steam_client_win64.manifest";

        File.Delete(Path.Combine(betaPkg, "beta"));
        await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), "NOT_A_PE_HEADER"u8.ToArray());
        bool nonPeFallbackOk = SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? nonPeCat) &&
                               Path.GetFileName(nonPeCat.ManifestPath) == "steam_client_win64.manifest";

        byte[] badOffsetPe = CreateMinimalPeHeader(0x014C);
        BinaryPrimitives.WriteUInt32LittleEndian(badOffsetPe.AsSpan(60, 4), 0x7FFFFFFFu);
        await File.WriteAllBytesAsync(Path.Combine(betaRoot, "steam.exe"), badOffsetPe);
        bool badOffsetFallbackOk = SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? badOffsetCat) &&
                                   Path.GetFileName(badOffsetCat.ManifestPath) == "steam_client_win64.manifest";

        File.Delete(Path.Combine(betaRoot, "steam.exe"));
        bool missingExeFallbackOk = SteamPackageCatalog.TryLoadForSteamRoot(betaRoot, out SteamPackageCatalog? missingExeCat) &&
                                    Path.GetFileName(missingExeCat.ManifestPath) == "steam_client_win64.manifest";

        Check("v0.5.1 非法UTF8 beta、非PE、损坏偏移与缺失steam.exe安全回退win64优先",
            invalidUtf8BetaOk && nonPeFallbackOk && badOffsetFallbackOk && missingExeFallbackOk);
    }

    private static async Task TestSecondaryInstalledAndCompanionPredicatesAsync(string work)
    {
        string steamRoot = Path.Combine(work, "predicates-steam");
        string pkgDir = Path.Combine(steamRoot, "package");
        string cefActiveDir = Path.Combine(steamRoot, "bin", "cef", "cef.win10x64");
        string cefLegacyDir = Path.Combine(steamRoot, "bin", "cef", "cef.win7x64");
        string cefLegacyNestedDir = Path.Combine(cefLegacyDir, "locales");
        string cefRootDir = Path.Combine(steamRoot, "bin", "cef");
        string binDir = Path.Combine(steamRoot, "bin");
        Directory.CreateDirectory(pkgDir);
        Directory.CreateDirectory(cefActiveDir);
        Directory.CreateDirectory(cefLegacyNestedDir);
        Directory.CreateDirectory(binDir);

        byte[] officialSteamExe = "MZ_OFFICIAL_STEAM_EXE"u8.ToArray();
        byte[] primaryCryptBytes = "PRIMARY_CRYPT_BLOB_12345"u8.ToArray();
        byte[] primaryMd5Bytes = "d41d8cd98f00b204e9800998ecf8427e"u8.ToArray();
        byte[] secondaryCryptBytes = "SECONDARY_CRYPT_BLOB_67890"u8.ToArray();
        byte[] secondaryMd5Bytes = "0cc175b9c0f1b6a831c399e269772661"u8.ToArray();
        byte[] officialActiveLibcef = "MZ_ACTIVE_LIBCEF"u8.ToArray();
        byte[] listedInPrimaryRootDll = "MZ_LISTED_PRIMARY_ROOT_DLL"u8.ToArray();
        byte[] listedInSecondaryRootDll = "MZ_LISTED_SECONDARY_ROOT_DLL"u8.ToArray();
        byte[] listedInSecondaryCefDll = "MZ_LISTED_SECONDARY_CEF_DLL"u8.ToArray();

        string manifest =
            """
            "win64"
            {
            	"version"		"1794536410"
            	"resources_all"
            	{
            		"file"		"resources_all.zip.1111111111111111111111111111111111111111"
            		"size"		"100"
            		"sha2"		"BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
            	}
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win32.manifest"), manifest.Replace("\"win64\"", "\"win32\""), new UTF8Encoding(false));
        await File.WriteAllBytesAsync(Path.Combine(steamRoot, "steam.exe"), CreateMinimalPeHeader(0x8664));

        // 主索引含 active cef 子目录、一个根 DLL、一个直接落在 bin/cef/ 下的文件以及 primaryCrypt.dll 的 .crypt/.md5
        string primaryInstalled = BuildSignedInstalledContent(
            ("bin\\cef\\", -1, 0u),
            ("bin\\cef\\direct.dll", 12, 0x11223344u),
            ("bin\\cef\\cef.win10x64\\", -1, 0u),
            ("bin\\cef\\cef.win10x64\\libcef.dll", officialActiveLibcef.Length, SteamPackageArchive.ComputeCrc32(officialActiveLibcef)),
            ("bin\\cef\\cef.win10x64\\locales\\en-US.pak", 16, 0xAABBCCDDu),
            ("steam.exe", officialSteamExe.Length, SteamPackageArchive.ComputeCrc32(officialSteamExe)),
            ("steam.exe.crypt", primaryCryptBytes.Length, SteamPackageArchive.ComputeCrc32(primaryCryptBytes)),
            ("steam.exe.md5", primaryMd5Bytes.Length, SteamPackageArchive.ComputeCrc32(primaryMd5Bytes)),
            ("listed_primary.dll", listedInPrimaryRootDll.Length, SteamPackageArchive.ComputeCrc32(listedInPrimaryRootDll)),
            ("listed_primary.dll.crypt", primaryCryptBytes.Length, SteamPackageArchive.ComputeCrc32(primaryCryptBytes)),
            ("listed_primary.dll.md5", primaryMd5Bytes.Length, SteamPackageArchive.ComputeCrc32(primaryMd5Bytes)),
            ("companion_primary.dll.crypt", primaryCryptBytes.Length, SteamPackageArchive.ComputeCrc32(primaryCryptBytes)),
            ("companion_primary.dll.md5", primaryMd5Bytes.Length, SteamPackageArchive.ComputeCrc32(primaryMd5Bytes)),
            ("companion_primary.exe.crypt", primaryCryptBytes.Length, SteamPackageArchive.ComputeCrc32(primaryCryptBytes)),
            ("companion_primary.exe.md5", primaryMd5Bytes.Length, SteamPackageArchive.ComputeCrc32(primaryMd5Bytes)),
            ("oversized_companion.dll.crypt", (long)SteamPackageCatalog.MaximumCryptCompanionBytes + 1L, 0x12345678u),
            ("oversized_companion.dll.md5", primaryMd5Bytes.Length, SteamPackageArchive.ComputeCrc32(primaryMd5Bytes)));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.installed"), primaryInstalled, new UTF8Encoding(false));

        // 副索引含历史/跨分支条目（仅副索引可见，绝不混入主索引）
        string secondaryInstalled = BuildSignedInstalledContent(
            ("bin\\cef\\cef.win7\\legacy_only_in_secondary.dll", 32, 0x55667788u),
            ("bin\\cef\\cef.win7x64\\listed_in_secondary.dll", listedInSecondaryCefDll.Length, SteamPackageArchive.ComputeCrc32(listedInSecondaryCefDll)),
            ("listed_secondary.dll", listedInSecondaryRootDll.Length, SteamPackageArchive.ComputeCrc32(listedInSecondaryRootDll)),
            ("companion_secondary.dll.crypt", secondaryCryptBytes.Length, SteamPackageArchive.ComputeCrc32(secondaryCryptBytes)),
            ("companion_secondary.dll.md5", secondaryMd5Bytes.Length, SteamPackageArchive.ComputeCrc32(secondaryMd5Bytes)));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win32.installed"), secondaryInstalled, new UTF8Encoding(false));

        // 被篡改的另一个 .installed 不应污染副索引
        string tamperedSecondary = BuildSignedInstalledContent(("tampered_secondary.dll", 10, 0x01020304u))
            .Replace("tampered_secondary.dll", "forged_secondary.dll", StringComparison.Ordinal);
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_publicbeta_win64.installed"), tamperedSecondary, new UTF8Encoding(false));

        Check("v0.5.1 目录成功加载并提取 ActiveCefSubdirectories 与隔离副索引",
            SteamPackageCatalog.TryLoadForSteamRoot(steamRoot, out SteamPackageCatalog? catalog) &&
            catalog.HasVerifiedInstalledIndex &&
            catalog.ActiveCefSubdirectories.Count == 1 &&
            catalog.ActiveCefSubdirectories.Contains("cef.win10x64") &&
            catalog.ActiveCefSubdirectories.Contains("CEF.WIN10X64") &&
            !catalog.ActiveCefSubdirectories.Contains("cef.win7") &&
            !catalog.ActiveCefSubdirectories.Contains("direct.dll") &&
            !catalog.IsKnownOfficialRelativePath("listed_secondary.dll") &&
            !catalog.TryGetInstalledEntry("listed_secondary.dll", out _) &&
            catalog.TryGetAnyInstalledEntry("listed_primary.dll", out _, out bool primaryFlag1) && primaryFlag1 &&
            catalog.TryGetAnyInstalledEntry("listed_secondary.dll", out _, out bool primaryFlag2) && !primaryFlag2 &&
            !catalog.TryGetAnyInstalledEntry("forged_secondary.dll", out _, out _));

        if (catalog is null) return;

        // 构造顶层伴随二进制正反例夹具
        async Task WriteCompanionPairAsync(string targetPath, byte[] crypt, byte[] md5)
        {
            await File.WriteAllBytesAsync(targetPath, "MZ_REBUILDABLE_COMPANION"u8.ToArray());
            await File.WriteAllBytesAsync(targetPath + ".crypt", crypt);
            await File.WriteAllBytesAsync(targetPath + ".md5", md5);
        }

        string compPrimaryDll = Path.Combine(steamRoot, "companion_primary.dll");
        string compPrimaryExe = Path.Combine(steamRoot, "companion_primary.exe");
        string compSecondaryDll = Path.Combine(steamRoot, "companion_secondary.dll");
        string compMissingCrypt = Path.Combine(steamRoot, "companion_missing_crypt.dll");
        string compBadCrc = Path.Combine(steamRoot, "companion_bad_crc.dll");
        string compListedPrimary = Path.Combine(steamRoot, "listed_primary.dll");
        string compListedSecondary = Path.Combine(steamRoot, "listed_secondary.dll");
        string compInSubdir = Path.Combine(binDir, "companion_primary.dll");
        string compBadExt = Path.Combine(steamRoot, "companion_primary.asi");
        string compOversized = Path.Combine(steamRoot, "oversized_companion.dll");

        await WriteCompanionPairAsync(compPrimaryDll, primaryCryptBytes, primaryMd5Bytes);
        await WriteCompanionPairAsync(compPrimaryExe, primaryCryptBytes, primaryMd5Bytes);
        await WriteCompanionPairAsync(compSecondaryDll, secondaryCryptBytes, secondaryMd5Bytes);
        await File.WriteAllBytesAsync(compMissingCrypt, "MZ"u8.ToArray());
        await File.WriteAllBytesAsync(compMissingCrypt + ".md5", primaryMd5Bytes);
        await WriteCompanionPairAsync(compListedPrimary, primaryCryptBytes, primaryMd5Bytes);
        await WriteCompanionPairAsync(compListedSecondary, secondaryCryptBytes, secondaryMd5Bytes);
        await WriteCompanionPairAsync(compInSubdir, primaryCryptBytes, primaryMd5Bytes);
        await WriteCompanionPairAsync(compBadExt, primaryCryptBytes, primaryMd5Bytes);
        await File.WriteAllBytesAsync(compOversized, "MZ"u8.ToArray());
        await File.WriteAllBytesAsync(compOversized + ".crypt", primaryCryptBytes);
        await File.WriteAllBytesAsync(compOversized + ".md5", primaryMd5Bytes);

        // 对 steam.exe 也放同目录 .crypt/.md5，确保仍绝不放行 steam.exe
        await File.WriteAllBytesAsync(Path.Combine(steamRoot, "steam.exe.crypt"), primaryCryptBytes);
        await File.WriteAllBytesAsync(Path.Combine(steamRoot, "steam.exe.md5"), primaryMd5Bytes);

        // 篡改 CRC 测试：用 companion_primary.dll.crypt 替换掉 1 字节到另一个名字，或先验证通过再测坏 CRC
        string compBadCrcRoot = Path.Combine(work, "bad-crc-companion");
        Directory.CreateDirectory(Path.Combine(compBadCrcRoot, "package"));
        await File.WriteAllTextAsync(Path.Combine(compBadCrcRoot, "package", "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(compBadCrcRoot, "package", "steam_client_win64.installed"), primaryInstalled, new UTF8Encoding(false));
        string badCrcTarget = Path.Combine(compBadCrcRoot, "companion_primary.dll");
        byte[] badCrypt = (byte[])primaryCryptBytes.Clone();
        badCrypt[0] ^= 0xFF;
        await WriteCompanionPairAsync(badCrcTarget, badCrypt, primaryMd5Bytes);
        _ = SteamPackageCatalog.TryLoadForSteamRoot(compBadCrcRoot, out SteamPackageCatalog? badCrcCatalog);
        _ = compBadCrc;

        // 构造无有效主索引清单的目录以验证 HasVerifiedInstalledIndex == false 时返回 false
        string unverifiedRoot = Path.Combine(work, "unverified-catalog");
        Directory.CreateDirectory(Path.Combine(unverifiedRoot, "package"));
        await File.WriteAllTextAsync(Path.Combine(unverifiedRoot, "package", "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));
        _ = SteamPackageCatalog.TryLoadForSteamRoot(unverifiedRoot, out SteamPackageCatalog? unverifiedCatalog);

        Check("v0.5.1 IsVerifiedCryptCompanionBinary 正反例全部准确",
            SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compPrimaryDll, catalog) &&
            SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compPrimaryExe, catalog) &&
            SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compSecondaryDll, catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, Path.Combine(steamRoot, "steam.exe"), catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compMissingCrypt, catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compListedPrimary, catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compListedSecondary, catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compInSubdir, catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compBadExt, catalog) &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(steamRoot, compOversized, catalog) &&
            badCrcCatalog is not null &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(compBadCrcRoot, badCrcTarget, badCrcCatalog) &&
            unverifiedCatalog is not null &&
            !SteamPackageCatalog.IsVerifiedCryptCompanionBinary(unverifiedRoot, compPrimaryDll, unverifiedCatalog));

        // 构造旧版 CEF 目录正反例夹具
        string legacyDll = Path.Combine(cefLegacyDir, "chrome_elf.dll");
        string legacyDrv = Path.Combine(cefLegacyDir, "helper.drv");
        string legacyAsi = Path.Combine(cefLegacyDir, "plugin.asi");
        string legacyExe = Path.Combine(cefLegacyDir, "legacyhelper.exe");
        string legacyListedInSec = Path.Combine(cefLegacyDir, "listed_in_secondary.dll");
        string legacyNested = Path.Combine(cefLegacyNestedDir, "nested.dll");
        string legacyTxt = Path.Combine(cefLegacyDir, "readme.txt");
        string activeUnlisted = Path.Combine(cefActiveDir, "extra_unlisted.dll");
        string cefRootDirect = Path.Combine(cefRootDir, "root_unlisted.dll");

        foreach (string p in new[] { legacyDll, legacyDrv, legacyAsi, legacyExe, legacyListedInSec, legacyNested, legacyTxt, activeUnlisted, cefRootDirect })
        {
            await File.WriteAllBytesAsync(p, "MZ_CEF_FIXTURE"u8.ToArray());
        }

        // 无任何 ActiveCefSubdirectories 时必须保守返回 false
        string noCefRoot = Path.Combine(work, "no-active-cef");
        Directory.CreateDirectory(Path.Combine(noCefRoot, "package"));
        Directory.CreateDirectory(Path.Combine(noCefRoot, "bin", "cef", "cef.win7x64"));
        await File.WriteAllTextAsync(Path.Combine(noCefRoot, "package", "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));
        await File.WriteAllTextAsync(Path.Combine(noCefRoot, "package", "steam_client_win64.installed"),
            BuildSignedInstalledContent(("steam.exe", 10, 0x12345678u)), new UTF8Encoding(false));
        string noCefTarget = Path.Combine(noCefRoot, "bin", "cef", "cef.win7x64", "legacy.dll");
        await File.WriteAllBytesAsync(noCefTarget, "MZ"u8.ToArray());
        _ = SteamPackageCatalog.TryLoadForSteamRoot(noCefRoot, out SteamPackageCatalog? noCefCatalog);

        Check("v0.5.1 IsLegacyCefUnlistedBinary 正反例全部准确",
            SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyDll, catalog) &&
            SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyDrv, catalog) &&
            SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyAsi, catalog) &&
            SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyExe, catalog) &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyListedInSec, catalog) &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyNested, catalog) &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, legacyTxt, catalog) &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, activeUnlisted, catalog) &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(steamRoot, cefRootDirect, catalog) &&
            noCefCatalog is not null &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(noCefRoot, noCefTarget, noCefCatalog) &&
            unverifiedCatalog is not null &&
            !SteamPackageCatalog.IsLegacyCefUnlistedBinary(unverifiedRoot, legacyDll, unverifiedCatalog));
    }

    private static async Task TestCryptAndLegacyCefRemediationLifecycleAsync(string work)
    {
        // 1. 常量与上限一致性检查
        Check("v0.5.1 SteamConfigurationRepair 新常量、64 MiB 上限与移除标记一致",
            SteamConfigurationRepair.CryptCompanionBinary == "SteamCryptCompanionBinary" &&
            SteamConfigurationRepair.LegacyCefBinary == "SteamLegacyCefBinary" &&
            SteamConfigurationRepair.MaximumRemovableBinaryBytes == 64 * 1024 * 1024 &&
            SteamConfigurationRepair.MaximumBytesFor(SteamConfigurationRepair.CryptCompanionBinary) == 64 * 1024 * 1024 &&
            SteamConfigurationRepair.MaximumBytesFor(SteamConfigurationRepair.LegacyCefBinary) == 64 * 1024 * 1024 &&
            SteamConfigurationRepair.IsRemovedOnRepair(SteamConfigurationRepair.CryptCompanionBinary) &&
            SteamConfigurationRepair.IsRemovedOnRepair(SteamConfigurationRepair.LegacyCefBinary));

        string steamRoot = Path.Combine(work, "repair-steam");
        string otherRoot = Path.Combine(work, "repair-other-steam");
        string quarantineRoot = Path.Combine(work, "repair-quarantine");
        string pkgDir = Path.Combine(steamRoot, "package");
        string cefActiveDir = Path.Combine(steamRoot, "bin", "cef", "cef.win10x64");
        string cefLegacyDir = Path.Combine(steamRoot, "bin", "cef", "cef.win7x64");
        Directory.CreateDirectory(pkgDir);
        Directory.CreateDirectory(cefActiveDir);
        Directory.CreateDirectory(cefLegacyDir);
        Directory.CreateDirectory(otherRoot);
        Directory.CreateDirectory(quarantineRoot);

        byte[] cryptBytes = "OFFICIAL_COMPANION_CRYPT_PAYLOAD"u8.ToArray();
        byte[] md5Bytes = "9e107d9d372bb6826bd81d3542a419d6"u8.ToArray();
        byte[] companionTargetBytes = CreateMinimalUnsignedPe(1024, 0x11);
        byte[] legacyCefBytes = CreateMinimalUnsignedPe(1024, 0x22);
        byte[] largeBinaryBytes = CreateMinimalUnsignedPe(33 * 1024 * 1024, 0x5A); // 大于 32 MiB UiFile 上限，证明 64 MiB 通道通畅

        string manifest =
            """
            "win64"
            {
            	"version"		"1794536420"
            	"resources_all"
            	{
            		"file"		"resources_all.zip.1111111111111111111111111111111111111111"
            		"size"		"100"
            		"sha2"		"CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC"
            	}
            }
            """;
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.manifest"), manifest, new UTF8Encoding(false));
        await File.WriteAllBytesAsync(Path.Combine(steamRoot, "steam.exe"), CreateMinimalPeHeader(0x8664));

        string installed = BuildSignedInstalledContent(
            ("bin\\cef\\cef.win10x64\\libcef.dll", 16, 0x11223344u),
            ("tier0_s64.dll.crypt", cryptBytes.Length, SteamPackageArchive.ComputeCrc32(cryptBytes)),
            ("tier0_s64.dll.md5", md5Bytes.Length, SteamPackageArchive.ComputeCrc32(md5Bytes)),
            ("large_companion.dll.crypt", cryptBytes.Length, SteamPackageArchive.ComputeCrc32(cryptBytes)),
            ("large_companion.dll.md5", md5Bytes.Length, SteamPackageArchive.ComputeCrc32(md5Bytes)),
            ("signed_companion.dll.crypt", cryptBytes.Length, SteamPackageArchive.ComputeCrc32(cryptBytes)),
            ("signed_companion.dll.md5", md5Bytes.Length, SteamPackageArchive.ComputeCrc32(md5Bytes)));
        await File.WriteAllTextAsync(Path.Combine(pkgDir, "steam_client_win64.installed"), installed, new UTF8Encoding(false));

        string companionPath = Path.Combine(steamRoot, "tier0_s64.dll");
        await File.WriteAllBytesAsync(companionPath, companionTargetBytes);
        await File.WriteAllBytesAsync(companionPath + ".crypt", cryptBytes);
        await File.WriteAllBytesAsync(companionPath + ".md5", md5Bytes);

        string legacyPath = Path.Combine(cefLegacyDir, "chrome_elf.dll");
        await File.WriteAllBytesAsync(legacyPath, legacyCefBytes);

        string largePath = Path.Combine(steamRoot, "large_companion.dll");
        await File.WriteAllBytesAsync(largePath, largeBinaryBytes);
        await File.WriteAllBytesAsync(largePath + ".crypt", cryptBytes);
        await File.WriteAllBytesAsync(largePath + ".md5", md5Bytes);

        string signedStubPath = Path.Combine(steamRoot, "signed_companion.dll");
        await File.WriteAllBytesAsync(signedStubPath, CreateMinimalUnsignedPe(1024, 0x33));
        await File.WriteAllBytesAsync(signedStubPath + ".crypt", cryptBytes);
        await File.WriteAllBytesAsync(signedStubPath + ".md5", md5Bytes);

        SteamLayout layout = new();
        layout.SteamRoots.Add(steamRoot);

        // 2. IsFileTarget 严格边界校验
        Check("v0.5.1 IsFileTarget 严格校验 CryptCompanionBinary 与 LegacyCefBinary 路径边界",
            SteamConfigurationRepairTarget.IsFileTarget(companionPath, SteamConfigurationRepair.CryptCompanionBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(steamRoot, "steam.exe"), SteamConfigurationRepair.CryptCompanionBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(cefLegacyDir, "tier0_s64.dll"), SteamConfigurationRepair.CryptCompanionBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(steamRoot, "bad.asi"), SteamConfigurationRepair.CryptCompanionBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(otherRoot, "tier0_s64.dll"), SteamConfigurationRepair.CryptCompanionBinary, layout) &&
            SteamConfigurationRepairTarget.IsFileTarget(legacyPath, SteamConfigurationRepair.LegacyCefBinary, layout) &&
            SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(cefLegacyDir, "plugin.asi"), SteamConfigurationRepair.LegacyCefBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(cefLegacyDir, "sub", "nested.dll"), SteamConfigurationRepair.LegacyCefBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(steamRoot, "bin", "cef", "direct.dll"), SteamConfigurationRepair.LegacyCefBinary, layout) &&
            !SteamConfigurationRepairTarget.IsFileTarget(Path.Combine(cefLegacyDir, "readme.txt"), SteamConfigurationRepair.LegacyCefBinary, layout));

        string companionSha = SteamConfigurationRepair.Hash(companionTargetBytes);
        string legacySha = SteamConfigurationRepair.Hash(legacyCefBytes);
        string largeSha = SteamConfigurationRepair.Hash(largeBinaryBytes);

        Finding CreateCompanionFinding(string target, string sha256) => new()
        {
            RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
            Category = FindingCategory.Steam,
            Severity = FindingSeverity.Medium,
            Score = 50,
            Title = "Crypt companion binary",
            Target = target,
            Sha256 = sha256,
            TargetSha256 = sha256,
            ConfigurationKind = SteamConfigurationRepair.CryptCompanionBinary,
            IsKnownMalware = false,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
        };

        Finding CreateLegacyFinding(string target, string sha256) => new()
        {
            RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
            Category = FindingCategory.Steam,
            Severity = FindingSeverity.Medium,
            Score = 45,
            Title = "Legacy CEF binary",
            Target = target,
            Sha256 = sha256,
            TargetSha256 = sha256,
            ConfigurationKind = SteamConfigurationRepair.LegacyCefBinary,
            IsKnownMalware = false,
            CanRemediate = true,
            SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
        };

        Finding companionFinding = CreateCompanionFinding(companionPath, companionSha);
        Finding legacyFinding = CreateLegacyFinding(legacyPath, legacySha);
        Finding largeFinding = CreateCompanionFinding(largePath, largeSha);

        RuleSet rules = new();
        Check("v0.5.1 RemediationEvidencePolicy 允许两种新 ConfigurationKind 进入自动处置",
            RemediationEvidencePolicy.CanRemediate(companionFinding) &&
            RemediationEvidencePolicy.CanRemediate(legacyFinding));

        // 3. RemediationPlanBuilder 与 Broker ValidateSteamConfigurationAction 校验
        RemediationPlanBuilder builder = new(rules, layout);
        RemediationPlan plan = await builder.BuildAsync([companionFinding, legacyFinding], addKnownDomainBlock: false);
        RemediationAction companionAction = plan.Actions.Single(a => a.Target.Equals(companionPath, StringComparison.OrdinalIgnoreCase));
        RemediationAction legacyAction = plan.Actions.Single(a => a.Target.Equals(legacyPath, StringComparison.OrdinalIgnoreCase));
        RemediationAction largeAction = await SteamConfigurationRepairTarget.CaptureAsync(largeFinding, layout);

        BrokerEngine.ValidateSteamConfigurationAction(companionAction, layout);
        BrokerEngine.ValidateSteamConfigurationAction(legacyAction, layout);
        BrokerEngine.ValidateSteamConfigurationAction(largeAction, layout);

        bool forgedChecksPassed =
            ThrowsSync<InvalidOperationException>(() => BrokerEngine.ValidateSteamConfigurationAction(
                CloneActionWith(companionAction, nameof(RemediationAction.RepairedSha256), new string('a', 64)), layout)) &&
            ThrowsSync<InvalidOperationException>(() => BrokerEngine.ValidateSteamConfigurationAction(
                CloneActionWith(companionAction, nameof(RemediationAction.RelatedFilePath), Path.Combine(steamRoot, "steam.exe")), layout)) &&
            ThrowsSync<InvalidOperationException>(() => BrokerEngine.ValidateSteamConfigurationAction(
                CloneActionWith(companionAction, nameof(RemediationAction.ConfigurationSnapshot),
                    JsonSerializer.Serialize(new SteamConfigurationSnapshot(
                        SteamConfigurationRepair.CryptCompanionBinary,
                        SteamExecutable: Path.Combine(steamRoot, "steam.exe")))), layout)) &&
            ThrowsSync<InvalidOperationException>(() => BrokerEngine.ValidateSteamConfigurationAction(
                CloneActionWith(legacyAction, nameof(RemediationAction.ConfigurationSnapshot),
                    JsonSerializer.Serialize(new SteamConfigurationSnapshot(
                        SteamConfigurationRepair.LegacyCefBinary,
                        PackageName: "steam_win64"))), layout));

        Check("v0.5.1 PlanBuilder 捕获正确身份且 Broker ValidateSteamConfigurationAction 拒绝越界/伪造快照",
            plan.Actions.Count == 2 &&
            companionAction.RepairedSha256 is null &&
            legacyAction.RepairedSha256 is null &&
            FileScopeSafety.IsValidIdentity(companionAction.ExpectedFileIdentity) &&
            FileScopeSafety.IsValidIdentity(legacyAction.ExpectedFileIdentity) &&
            forgedChecksPassed);

        // 3b. RemediationBatchPlanner 批量准备兼容验证
        RemediationBatchSession batchSession = await new RemediationBatchPlanner(
            rules, layout, Path.Combine(work, "unused-resident"), LiveAssociationProbeMode.InertEmptyHost)
            .PrepareAsync([companionFinding, legacyFinding], new ScanReport { Findings = [companionFinding, legacyFinding] }, blockDomains: false);
        Check("v0.5.1 RemediationBatchPlanner 正常为两种新类型准备可处置批量计划",
            batchSession.Plans.SelectMany(p => p.Actions).Count() == 2 &&
            batchSession.Targets.Count == 2 &&
            batchSession.Targets.All(t => t.State == RemediationTargetState.Ready));

        // 4. 超过 64 MiB 的文件在 CaptureAsync 阶段即被拒绝
        string overLimitPath = Path.Combine(steamRoot, "over64m.dll");
        await using (FileStream overFs = File.Create(overLimitPath))
        {
            overFs.SetLength(SteamConfigurationRepair.MaximumRemovableBinaryBytes + 1L);
        }
        Finding overLimitFinding = CreateCompanionFinding(overLimitPath, new string('0', 64));
        bool overLimitRejected = await ThrowsBrokerAsync<InvalidDataException>(
            () => SteamConfigurationRepairTarget.CaptureAsync(overLimitFinding, layout));
        Check("v0.5.1 CaptureAsync 拒绝超过 64 MiB 的二进制目标", overLimitRejected);
        File.Delete(overLimitPath);

        // 4b. Broker 独立 fail-closed 资格复核（无特权要求也可在锁定句柄上精确测试：正例、缺失 .crypt、篡改 .md5、已签名拒绝、真实离线签名拒绝）
        bool eligibilityPositiveOk = false;
        using (FileStream compFs = RelatedArtifactReader.Open(companionPath))
        using (FileStream legFs = RelatedArtifactReader.Open(legacyPath))
        {
            BrokerEngine.VerifyRemovableBinaryEligibility(companionPath, compFs.SafeFileHandle, SteamConfigurationRepair.CryptCompanionBinary, layout);
            BrokerEngine.VerifyRemovableBinaryEligibility(legacyPath, legFs.SafeFileHandle, SteamConfigurationRepair.LegacyCefBinary, layout);
            eligibilityPositiveOk = true;
        }

        File.Delete(companionPath + ".crypt");
        bool eligibilityMissingCryptRejected;
        using (FileStream compFs = RelatedArtifactReader.Open(companionPath))
        {
            eligibilityMissingCryptRejected = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(companionPath, compFs.SafeFileHandle, SteamConfigurationRepair.CryptCompanionBinary, layout));
        }
        await File.WriteAllBytesAsync(companionPath + ".crypt", cryptBytes);

        byte[] tamperedMd5 = (byte[])md5Bytes.Clone();
        tamperedMd5[0] ^= 0xFF;
        await File.WriteAllBytesAsync(companionPath + ".md5", tamperedMd5);
        bool eligibilityBadMd5Rejected;
        using (FileStream compFs = RelatedArtifactReader.Open(companionPath))
        {
            eligibilityBadMd5Rejected = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(companionPath, compFs.SafeFileHandle, SteamConfigurationRepair.CryptCompanionBinary, layout));
        }
        await File.WriteAllBytesAsync(companionPath + ".md5", md5Bytes);

        bool eligibilitySignedStubRejected;
        using (FileStream compFs = RelatedArtifactReader.Open(signedStubPath))
        using (FileStream legFs = RelatedArtifactReader.Open(legacyPath))
        {
            bool compRej = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(
                    signedStubPath, compFs.SafeFileHandle, SteamConfigurationRepair.CryptCompanionBinary, layout,
                    (_, _) => new SignatureResult(SignatureStatus.Valid, "Valid fixture signer") { SignerSubject = "CN=Valve Corp." }));
            bool legRej = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(
                    legacyPath, legFs.SafeFileHandle, SteamConfigurationRepair.LegacyCefBinary, layout,
                    (_, _) => new SignatureResult(SignatureStatus.Valid, "Valid fixture signer") { SignerSubject = "CN=Microsoft Corporation" }));
            eligibilitySignedStubRejected = compRej && legRej;
        }

        bool eligibilityRealSignedRejected = true;
        string? realSignedProbeSource = FindRealOfflineSignedPe();
        if (realSignedProbeSource is not null)
        {
            string realSignedCopy = Path.Combine(cefLegacyDir, "real_signed_eligibility_probe.dll");
            File.Copy(realSignedProbeSource, realSignedCopy, overwrite: true);
            using FileStream realFs = RelatedArtifactReader.Open(realSignedCopy);
            eligibilityRealSignedRejected = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(
                    realSignedCopy, realFs.SafeFileHandle, SteamConfigurationRepair.LegacyCefBinary, layout, verifyBinarySignature: null));
        }

        Check("v0.5.1 Broker VerifyRemovableBinaryEligibility 独立重校验正例通过且拒绝缺.crypt、坏.md5与有效签名文件",
            eligibilityPositiveOk &&
            eligibilityMissingCryptRejected &&
            eligibilityBadMd5Rejected &&
            eligibilitySignedStubRejected &&
            eligibilityRealSignedRejected);

        // 4b(a). 独立校验：SignatureStatus.Error 必须按 fail-closed 拒绝两种新类型
        bool errorStatusCompInvoked = false;
        bool errorStatusLegInvoked = false;
        bool errorStatusRejected;
        using (FileStream compFs = RelatedArtifactReader.Open(companionPath))
        using (FileStream legFs = RelatedArtifactReader.Open(legacyPath))
        {
            bool compRej = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(
                    companionPath, compFs.SafeFileHandle, SteamConfigurationRepair.CryptCompanionBinary, layout,
                    (_, _) =>
                    {
                        errorStatusCompInvoked = true;
                        return new SignatureResult(SignatureStatus.Error, "Simulated signature verification error");
                    }));
            bool legRej = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(
                    legacyPath, legFs.SafeFileHandle, SteamConfigurationRepair.LegacyCefBinary, layout,
                    (_, _) =>
                    {
                        errorStatusLegInvoked = true;
                        return new SignatureResult(SignatureStatus.Error, "Simulated signature verification error");
                    }));
            errorStatusRejected = errorStatusCompInvoked && compRej && errorStatusLegInvoked && legRej;
        }
        Check("v0.5.1 Broker VerifyRemovableBinaryEligibility 在 SignatureStatus.Error 时 fail-closed 拒绝两种新类型",
            errorStatusRejected);

        // 4b(b). 独立校验：以与 SecureFileLease 一致的 DELETE+OVERLAPPED+FILE_SHARE_READ 句柄打开真实已签名 PE，VerifyOffline 须返回 Valid 且 Broker 必拦截
        string? leaseStyleSignedSource = FindRealOfflineSignedPe();
        if (leaseStyleSignedSource is not null)
        {
            string leaseStyleCopy = Path.Combine(cefLegacyDir, "real_signed_lease_handle_probe.dll");
            File.Copy(leaseStyleSignedSource, leaseStyleCopy, overwrite: true);
            using SafeFileHandle leaseStyleHandle = V051CreateLeaseStyleFile(
                LocalNativePath.Encode(Path.GetFullPath(leaseStyleCopy)),
                0x80000000u | 0x00010000u | 0x00000080u | 0x00000100u,
                1u,
                IntPtr.Zero,
                3u,
                0x00200000u | 0x08000000u | 0x40000000u,
                IntPtr.Zero);
            if (leaseStyleHandle.IsInvalid)
            {
                throw new System.ComponentModel.Win32Exception(Marshal.GetLastWin32Error());
            }

            SignatureResult leaseHandleSignature = AuthenticodeVerifier.VerifyOffline(leaseStyleCopy, leaseStyleHandle);
            bool leaseHandleRejected = ThrowsSync<InvalidOperationException>(() =>
                BrokerEngine.VerifyRemovableBinaryEligibility(
                    leaseStyleCopy, leaseStyleHandle, SteamConfigurationRepair.LegacyCefBinary, layout, verifyBinarySignature: null));
            Check("v0.5.1 VerifyOffline 与 Broker 在 SecureFileLease 权限句柄(含 DELETE/OVERLAPPED)上识别有效签名并拒绝移除",
                leaseHandleSignature.Status == SignatureStatus.Valid && leaseHandleRejected);
        }
        else
        {
            Check("v0.5.1 VerifyOffline 与 Broker 在 SecureFileLease 权限句柄(含 DELETE/OVERLAPPED)上识别有效签名并拒绝移除",
                false);
        }

        // 5. Broker 执行、自动关停 Steam、回滚及 fail-closed 拒绝（非管理员环境验证自动关停已触发且保持权限拒绝语义）
        V051MockSteamProcessEnvironment procEnv = new();
        string steamExePath = Path.Combine(steamRoot, "steam.exe");
        string unrelatedExePath = Path.Combine(otherRoot, "steam.exe");
        procEnv.RunningProcesses.AddRange(
        [
            new(6101, "steam", steamExePath),
            new(6102, "steamwebhelper", Path.Combine(cefActiveDir, "steamwebhelper.exe")),
            new(6201, "steam", unrelatedExePath)
        ]);
        procEnv.ShutdownAction = _ =>
        {
            procEnv.PollsRemainingBeforeExit = 1;
            return true;
        };
        procEnv.VerifyFunc = p => p.Equals(steamExePath, StringComparison.OrdinalIgnoreCase)
            ? new SignatureResult(SignatureStatus.Valid, "Valve") { IsValveSigner = true, SignerSubject = "CN=Valve" }
            : new SignatureResult(SignatureStatus.Unsigned, "Unsigned");

        BrokerEngine broker = new(
            new V051MemoryTrustStore(),
            new V051FixtureStateSecurity(),
            new SteamProcessController(procEnv),
            layout,
            verifySteamPackageExecutable: null,
            testQuarantineRoot: quarantineRoot);

        using WindowsIdentity identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
        {
            RemediationRunResult nonAdminRun = await broker.ExecuteAsync(plan);
            Check("v0.5.1 非管理员环境 Broker 仍先安全关停目标 Steam 并以权限不足拒绝变更且原文件完好",
                !nonAdminRun.Success &&
                procEnv.ShutdownCalls.Count >= 1 &&
                procEnv.RunningProcesses.All(p => p.Pid != 6101 && p.Pid != 6102) &&
                procEnv.RunningProcesses.Any(p => p.Pid == 6201) &&
                File.Exists(companionPath) &&
                File.Exists(legacyPath));
            return;
        }

        RemediationRunResult execResult = await broker.ExecuteAsync(plan);
        bool afterExecVerified =
            execResult.Success &&
            procEnv.ShutdownCalls.Count >= 1 &&
            procEnv.RunningProcesses.All(p => p.Pid != 6101 && p.Pid != 6102) &&
            procEnv.RunningProcesses.Any(p => p.Pid == 6201) &&
            !File.Exists(companionPath) &&
            !File.Exists(legacyPath) &&
            await SteamConfigurationRepairTarget.IsRepairedAsync(companionAction, layout) &&
            await SteamConfigurationRepairTarget.IsRepairedAsync(legacyAction, layout);

        Check("v0.5.1 Broker 执行自动关停目标 Steam 并安全隔离 CryptCompanionBinary 与 LegacyCefBinary",
            afterExecVerified);

        // 回滚前模拟 Steam 再次启动：Broker 自动关停后精确还原两份文件且幂等
        procEnv.ResetCalls();
        procEnv.RunningProcesses.Add(new(6103, "steam", steamExePath));
        RemediationRunResult rollbackResult = await broker.ExecuteAsync(new RemediationPlan
        {
            Actions =
            [
                new RemediationAction
                {
                    Type = RemediationActionType.RollbackIncident,
                    Target = execResult.IncidentId.ToString("D"),
                    IncidentId = execResult.IncidentId.ToString("D"),
                    DisplayName = "Rollback v0.5.1 repair"
                }
            ]
        });

        Check("v0.5.1 Broker 回滚自动关停目标 Steam 并完整还原两份二进制原件",
            rollbackResult.Success &&
            procEnv.ShutdownCalls.Count >= 1 &&
            File.Exists(companionPath) &&
            File.Exists(legacyPath) &&
            (await File.ReadAllBytesAsync(companionPath)).SequenceEqual(companionTargetBytes) &&
            (await File.ReadAllBytesAsync(legacyPath)).SequenceEqual(legacyCefBytes) &&
            !await SteamConfigurationRepairTarget.IsRepairedAsync(companionAction, layout) &&
            !await SteamConfigurationRepairTarget.IsRepairedAsync(legacyAction, layout));

        // 5b. 33 MiB 大文件（突破 32 MiB UiFile 限制）备份移除与回滚验证
        string largeBackupPath = Path.Combine(work, "large_companion.bak");
        QuarantineRecord largeRecord = await BrokerEngine.QuarantineSteamMarkerAsync(
            largeAction, layout, largeBackupPath, (_, _) => Task.CompletedTask, _ => { }, CancellationToken.None);
        bool largeRemoved = !File.Exists(largePath) && File.Exists(largeBackupPath);
        await BrokerEngine.RestoreSteamMarkerAsync(largeRecord, layout, CancellationToken.None);
        await BrokerEngine.RestoreSteamMarkerAsync(largeRecord, layout, CancellationToken.None); // 幂等复验
        Check("v0.5.1 33 MiB 二进制文件（超过 32 MiB 旧限制）支持安全备份移除与幂等回滚",
            largeRemoved &&
            File.Exists(largePath) &&
            new FileInfo(largePath).Length == largeBinaryBytes.Length &&
            SteamConfigurationRepair.Hash(await File.ReadAllBytesAsync(largePath)) == largeSha);

        // 5c. Broker 拒绝缺少 .crypt 文件（TOCTOU 删除伴随文件后执行）
        RemediationAction toctouAction = await SteamConfigurationRepairTarget.CaptureAsync(companionFinding, layout);
        File.Delete(companionPath + ".crypt");
        bool missingCryptRejected = await ThrowsBrokerAsync<InvalidOperationException>(
            () => BrokerEngine.QuarantineSteamMarkerAsync(
                toctouAction, layout, Path.Combine(work, "missing-crypt.bak"),
                (_, _) => Task.CompletedTask, _ => { }, CancellationToken.None));
        Check("v0.5.1 Broker 独立校验拒绝缺少 .crypt 伴随文件的 CryptCompanionBinary",
            missingCryptRejected && File.Exists(companionPath));
        await File.WriteAllBytesAsync(companionPath + ".crypt", cryptBytes);

        // 5d. Broker 拒绝有效签名文件（离线验签桩返回 Valid，分别覆盖两种新类型；回滚后重捕 legacyFinding 获取最新 NTFS FileId）
        string signedStubSha = SteamConfigurationRepair.Hash(await File.ReadAllBytesAsync(signedStubPath));
        RemediationAction signedCompAction = await SteamConfigurationRepairTarget.CaptureAsync(
            CreateCompanionFinding(signedStubPath, signedStubSha),
            layout);
        bool cryptVerifierInvoked = false;
        bool signedCryptRejected = await ThrowsBrokerAsync<InvalidOperationException>(
            () => BrokerEngine.QuarantineSteamMarkerAsync(
                signedCompAction, layout, Path.Combine(work, "signed-comp.bak"),
                (_, _) => Task.CompletedTask, _ => { }, CancellationToken.None,
                verifyBinarySignature: (_, _) =>
                {
                    cryptVerifierInvoked = true;
                    return new SignatureResult(SignatureStatus.Valid, "Valid fixture signer")
                    {
                        SignerSubject = "CN=Valve Corp."
                    };
                }));

        RemediationAction signedLegacyAction = await SteamConfigurationRepairTarget.CaptureAsync(legacyFinding, layout);
        bool legacyVerifierInvoked = false;
        bool signedLegacyRejected = await ThrowsBrokerAsync<InvalidOperationException>(
            () => BrokerEngine.QuarantineSteamMarkerAsync(
                signedLegacyAction, layout, Path.Combine(work, "signed-legacy.bak"),
                (_, _) => Task.CompletedTask, _ => { }, CancellationToken.None,
                verifyBinarySignature: (_, _) =>
                {
                    legacyVerifierInvoked = true;
                    return new SignatureResult(SignatureStatus.Valid, "Valid fixture signer")
                    {
                        SignerSubject = "CN=Microsoft Corporation"
                    };
                }));

        // 若本机存在可通过真实 AuthenticodeVerifier.VerifyOffline 的系统 PE（如 powershell.exe/explorer.exe），追加真实 WinVerifyTrust 拒绝验证
        bool realSignedRejected = true;
        string? realSignedSource = FindRealOfflineSignedPe();
        if (realSignedSource is not null)
        {
            string realCopyPath = Path.Combine(cefLegacyDir, "real_signed_probe.dll");
            File.Copy(realSignedSource, realCopyPath, overwrite: true);
            string realCopySha = SteamConfigurationRepair.Hash(await File.ReadAllBytesAsync(realCopyPath));
            RemediationAction realSignedAction = await SteamConfigurationRepairTarget.CaptureAsync(
                CreateLegacyFinding(realCopyPath, realCopySha),
                layout);
            realSignedRejected = await ThrowsBrokerAsync<InvalidOperationException>(
                () => BrokerEngine.QuarantineSteamMarkerAsync(
                    realSignedAction, layout, Path.Combine(work, "real-signed.bak"),
                    (_, _) => Task.CompletedTask, _ => { }, CancellationToken.None,
                    verifyBinarySignature: null)) && File.Exists(realCopyPath);
        }

        Check("v0.5.1 Broker 独立验签拦截所有有效签名文件（含真实离线 Authenticode 签名与双新类型）",
            cryptVerifierInvoked && signedCryptRejected &&
            legacyVerifierInvoked && signedLegacyRejected &&
            realSignedRejected &&
            File.Exists(signedStubPath) && File.Exists(legacyPath));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CreateFileW")]
    private static extern SafeFileHandle V051CreateLeaseStyleFile(
        string fileName,
        uint desiredAccess,
        uint shareMode,
        IntPtr securityAttributes,
        uint creationDisposition,
        uint flagsAndAttributes,
        IntPtr templateFile);

    private static string? FindRealOfflineSignedPe()
    {
        string[] candidates =
        [
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "dotnet", "dotnet.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "explorer.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "WindowsPowerShell", "v1.0", "powershell.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "msiexec.exe")
        ];

        foreach (string candidate in candidates)
        {
            if (!File.Exists(candidate)) continue;
            SignatureResult result = AuthenticodeVerifier.VerifyOffline(candidate);
            if (result.Status == SignatureStatus.Valid)
            {
                return candidate;
            }
        }

        return null;
    }

    private static byte[] CreateMinimalUnsignedPe(int totalSize, byte tagByte)
    {
        byte[] pe = new byte[Math.Max(1024, totalSize)];
        pe[0] = (byte)'M';
        pe[1] = (byte)'Z';
        BinaryPrimitives.WriteInt32LittleEndian(pe.AsSpan(0x3C), 0x80);
        "PE\0\0"u8.CopyTo(pe.AsSpan(0x80));
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x84), 0x8664); // AMD64
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x86), 1); // NumberOfSections
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x94), 240); // SizeOfOptionalHeader
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(0x96), 0x2022); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE | DLL
        const int optionalOffset = 0x98;
        BinaryPrimitives.WriteUInt16LittleEndian(pe.AsSpan(optionalOffset), 0x020B); // PE32+
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optionalOffset + 56), 0x2000); // SizeOfImage
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optionalOffset + 60), 0x200); // SizeOfHeaders
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(optionalOffset + 108), 16); // NumberOfRvaAndSizes
        const int sectionOffset = optionalOffset + 240;
        ".text\0\0\0"u8.CopyTo(pe.AsSpan(sectionOffset));
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sectionOffset + 8), 0x200); // VirtualSize
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sectionOffset + 12), 0x1000); // VirtualAddress
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sectionOffset + 16), 0x200); // SizeOfRawData
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sectionOffset + 20), 0x200); // PointerToRawData
        BinaryPrimitives.WriteUInt32LittleEndian(pe.AsSpan(sectionOffset + 36), 0x60000020); // CODE | EXECUTE | READ
        pe[^1] = tagByte;
        return pe;
    }

    private static byte[] CreateMinimalPeHeader(ushort machine)
    {
        byte[] bytes = new byte[256];
        bytes[0] = (byte)'M';
        bytes[1] = (byte)'Z';
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(60, 4), 128u);
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(128, 4), 0x00004550u);
        BinaryPrimitives.WriteUInt16LittleEndian(bytes.AsSpan(132, 2), machine);
        return bytes;
    }

    private static string BuildSignedInstalledContent(params (string RelPath, long Size, uint Crc32)[] entries)
    {
        StringBuilder body = new();
        foreach ((string relPath, long size, uint crc32) in entries)
        {
            body.Append(relPath).Append(',').Append(size).Append(";1794536400;").Append(crc32).Append('\n');
        }

        body.Append("OSVER=20\nVERSION=3\n");
        string bodyLf = body.ToString();
        string sha1 = Convert.ToHexString(SHA1.HashData(Encoding.UTF8.GetBytes(bodyLf)));
        return (bodyLf + $"SHA1={sha1}\n").Replace("\n", "\r\n", StringComparison.Ordinal);
    }

    private static RemediationAction CloneActionWith(RemediationAction source, string propertyName, object? value)
    {
        Dictionary<string, object?> dict = JsonSerializer.Deserialize<Dictionary<string, object?>>(
            JsonSerializer.Serialize(source, JsonFile.Options), JsonFile.Options)!;
        dict[propertyName] = value;
        return JsonSerializer.Deserialize<RemediationAction>(JsonSerializer.Serialize(dict, JsonFile.Options), JsonFile.Options)!;
    }

    private static bool ThrowsSync<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }

    private static async Task<bool> ThrowsBrokerAsync<TException>(Func<Task> action, Func<TException, bool>? predicate = null)
        where TException : Exception
    {
        try
        {
            await action().ConfigureAwait(false);
            return false;
        }
        catch (TException ex) when (predicate is null || predicate(ex))
        {
            return true;
        }
    }

    private sealed class V051MemoryTrustStore : IIncidentTrustStore
    {
        private readonly Dictionary<Guid, IncidentTrustRecord> _records = [];

        public void RegisterPending(QuarantineManifest manifest, string pendingManifestSha256) =>
            _records[manifest.IncidentId] = new IncidentTrustRecord(
                manifest.IncidentId,
                manifest.PlanId,
                manifest.TrustId,
                manifest.RequestedBySid,
                manifest.CreatedAtUtc,
                string.Empty,
                pendingManifestSha256);

        public IncidentTrustRecord GetRequired(Guid incidentId) =>
            _records.TryGetValue(incidentId, out IncidentTrustRecord? value)
                ? value
                : throw new UnauthorizedAccessException("test trust store missing record");

        public void BeginManifestUpdate(Guid incidentId, string nextManifestSha256)
        {
            IncidentTrustRecord current = GetRequired(incidentId);
            _records[incidentId] = current with { PendingManifestSha256 = nextManifestSha256 };
        }

        public void CommitManifestUpdate(Guid incidentId, string manifestSha256)
        {
            IncidentTrustRecord current = GetRequired(incidentId);
            if (!current.AcceptsManifestHash(manifestSha256))
                throw new InvalidOperationException("test trust store hash mismatch");
            _records[incidentId] = current with { ManifestSha256 = manifestSha256, PendingManifestSha256 = null };
        }

        public void Delete(Guid incidentId) => _records.Remove(incidentId);
    }

    private sealed class V051FixtureStateSecurity : IIncidentStateSecurity
    {
        public void EnsureProtectedPath(string path) { }
        public void EnsureProtectedSubtree(string path) { }
    }

    private sealed class V051MockSteamProcessEnvironment : ISteamProcessEnvironment
    {
        public List<SteamProcessCandidate> RunningProcesses { get; } = [];
        public List<string> ShutdownCalls { get; } = [];
        public List<(int Pid, string ExecutablePath)> TerminateCalls { get; } = [];
        public Func<string, bool>? ShutdownAction { get; set; }
        public Func<string, SignatureResult>? VerifyFunc { get; set; }
        public int PollsRemainingBeforeExit { get; set; }

        public IReadOnlyList<SteamProcessCandidate> ListCandidateProcesses()
        {
            if (PollsRemainingBeforeExit > 0)
            {
                PollsRemainingBeforeExit--;
                if (PollsRemainingBeforeExit == 0)
                {
                    HashSet<int> triggeredPids = RunningProcesses
                        .Where(p => ShutdownCalls.Any(call =>
                            Path.GetDirectoryName(call) is { } root &&
                            ContentDiscovery.IsWithin(p.ImagePath ?? string.Empty, root)))
                        .Select(p => p.Pid)
                        .ToHashSet();
                    RunningProcesses.RemoveAll(p => triggeredPids.Contains(p.Pid));
                }
            }

            return RunningProcesses.ToArray();
        }

        public SignatureResult VerifyExecutable(string path) =>
            VerifyFunc is not null
                ? VerifyFunc(path)
                : new SignatureResult(SignatureStatus.Unsigned, "unmocked");

        public bool StartShutdown(string steamExePath)
        {
            ShutdownCalls.Add(steamExePath);
            return ShutdownAction?.Invoke(steamExePath) ?? true;
        }

        public bool TerminateProcess(int pid, string expectedImagePath)
        {
            TerminateCalls.Add((pid, expectedImagePath));
            return RunningProcesses.RemoveAll(p => p.Pid == pid) > 0;
        }

        public Task DelayAsync(TimeSpan delay, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            return Task.CompletedTask;
        }

        public void ResetCalls()
        {
            ShutdownCalls.Clear();
            TerminateCalls.Clear();
            PollsRemainingBeforeExit = 0;
        }
    }
}
