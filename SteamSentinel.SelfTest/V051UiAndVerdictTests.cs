using System.Globalization;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using SteamSentinel.App;
using SteamSentinel.App.Dialogs;
using SteamSentinel.App.Services;
using SteamSentinel.App.ViewModels;
using SteamSentinel.Broker;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Scanning;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    /// <summary>
    /// v0.5.1 双语资源、扩展折叠、处置原因大白话、预览/确认窗 switch、主窗口横幅三分支与普通权限计划任务提示自检。
    /// 全程仅使用内存合成报告与隐藏 WPF 夹具，不触碰真实文件或 Broker 执行。
    /// </summary>
    private static void TestV051UiAndVerdict()
    {
        TestV051LocalizationKeys();
        TestV051PriorityFolding();
        TestV051HandlingAndSelection();
        TestV051BrokerAndPreviewSwitch();
        UiFixtureApplication.RunOnStaApplication(_ =>
        {
            TestV051VerdictBannerAndAdminTasksHintUi();
            TestV051RemediationPreviewSwitchUi();
        });
    }

    private static void TestV051LocalizationKeys()
    {
        string[] plainKeys =
        [
            "V051.Detect.UnlistedBinary.UnavailableTitle",
            "V051.Detect.UnlistedBinary.UntrustedTitle",
            "V051.Detect.UnlistedBinary.CryptCompanionTitle",
            "V051.Detect.UnlistedBinary.CryptCompanionDesc",
            "V051.Detect.UnlistedBinary.LegacyCefTitle",
            "V051.Detect.UnlistedBinary.LegacyCefDesc",
            "V051.Detect.SteamUi.SingleSignalTitle",
            "V051.Detect.Security.FirewallOnlyTitle",
            "V051.Detect.Workshop.EmptyMetadataTitle",
            "V051.Detect.Workshop.EmptyMetadataDesc",
            "V051.Detect.Cert.UnknownRootCaTitle",
            "V051.Detect.Cert.UnknownRootCaDesc",
            "V051.Handling.UnlistedBinary.Reason",
            "V051.Handling.UnlistedBinary.UnavailableReason",
            "V051.Handling.CryptCompanion.Reason",
            "V051.Handling.LegacyCef.Reason",
            "V051.Handling.FirewallOnly.Reason",
            "V051.Handling.UnknownRootCa.Reason",
            "V051.Handling.SteamUiSingleSignal.Reason",
            "V051.Coverage.AdminTasksHint",
            "V051.SteamConfig.CryptCompanionPreviewAction",
            "V051.SteamConfig.LegacyCefPreviewAction"
        ];
        bool HasCjk(string text) => Regex.IsMatch(text, @"[\u4e00-\u9fff]");

        bool allPlainOk = true;
        foreach (string key in plainKeys)
        {
            string zh, en;
            using (DisplayText.UseCulture(DisplayText.Chinese)) zh = DisplayText.Get(key);
            using (DisplayText.UseCulture(DisplayText.English)) en = DisplayText.Get(key);
            if (string.IsNullOrWhiteSpace(zh) || string.IsNullOrWhiteSpace(en) ||
                zh.Contains("Unrecognized display", StringComparison.Ordinal) ||
                en.Contains("Unrecognized display", StringComparison.Ordinal) ||
                HasCjk(en))
            {
                allPlainOk = false;
                break;
            }
        }
        Check("v0.5.1 22 个无参双语资源键在中英文下均有效且英文无中文残留", allPlainOk);

        bool allFormattedOk = true;
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable scope = DisplayText.UseCulture(culture);
            string fw = DisplayText.Format("V051.Detect.Security.FirewallOnlyDesc", "Huorong", "Public, Private");
            string ca = DisplayText.Format("V051.Detect.Cert.UnknownRootCaEvidence", "CN=TestCA", "AABBCC", "CurrentUser/Root");
            string steamFiles = DisplayText.Format("V051.Verdict.ReviewSteamFiles", 3);
            string mixed = DisplayText.Format("V051.Verdict.ReviewMixed", 2);
            if (!fw.Contains("Huorong", StringComparison.Ordinal) || !fw.Contains("Public, Private", StringComparison.Ordinal) ||
                !ca.Contains("CN=TestCA", StringComparison.Ordinal) || !ca.Contains("AABBCC", StringComparison.Ordinal) || !ca.Contains("CurrentUser/Root", StringComparison.Ordinal) ||
                !steamFiles.Contains("3", StringComparison.Ordinal) || !mixed.Contains("2", StringComparison.Ordinal))
            {
                allFormattedOk = false;
                break;
            }
            if (culture.Equals(DisplayText.English) && (HasCjk(fw) || HasCjk(ca) || HasCjk(steamFiles) || HasCjk(mixed)))
            {
                allFormattedOk = false;
                break;
            }
        }
        Check("v0.5.1 4 个带占位符双语资源键在中英文下均正确格式化", allFormattedOk);
    }

    private static void TestV051PriorityFolding()
    {
        const string root = @"C:\SteamSentinel-V051-Inert\";
        Finding lowAsi = new()
        {
            Id = "v051-low-asi",
            RuleId = "CONTENT-EXTENSION-MISMATCH",
            Category = FindingCategory.File,
            Severity = FindingSeverity.Low,
            Score = 15,
            Target = root + "mod.asi",
            DescriptionText = MessageText.Create("Backend.Core.ContentScanner.Containers.AddContainerFileFindings.04",
                ".asi", MessageText.Create("Backend.Core.FileTypeDetector.Label.PortableExecutable.01")),
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding highPe = new()
        {
            Id = "v051-high-pe",
            RuleId = "CONTENT-EXTENSION-MISMATCH",
            Category = FindingCategory.File,
            Severity = FindingSeverity.High,
            Score = 65,
            Target = root + "fake.jpg",
            DescriptionText = MessageText.Create("Backend.Core.ContentScanner.Containers.AddContainerFileFindings.04",
                ".jpg", MessageText.Create("Backend.Core.FileTypeDetector.Label.PortableExecutable.01")),
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding corruptedLow = new()
        {
            Id = "v051-corrupt-low",
            RuleId = "CONTENT-EXTENSION-MISMATCH",
            Category = FindingCategory.File,
            Severity = FindingSeverity.Low,
            Score = 15,
            Target = root + "corrupt.bak",
            DescriptionMessage = new("Invalid", Enumerable.Repeat(new DisplayArgument("x"), 9).ToArray()),
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding emptyWorkshop = new()
        {
            Id = "v051-empty-workshop",
            RuleId = "WORKSHOP-PROJECT-METADATA",
            Category = FindingCategory.WallpaperEngine,
            Severity = FindingSeverity.Information,
            Score = 5,
            Target = root + @"workshop\content\431960\123456",
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding mediumUnlisted = new()
        {
            Id = "v051-unlisted-med",
            RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
            Category = FindingCategory.Steam,
            Severity = FindingSeverity.Medium,
            Score = 45,
            Target = root + @"Steam\legacy.dll",
            SignatureStatusName = "Unavailable",
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        IReadOnlySet<string> mismatchRefs = FindingPriorityPresentation.ReferenceFindingIds(new()
        {
            Findings = [lowAsi, highPe, corruptedLow, emptyWorkshop, mediumUnlisted]
        });
        Check("v0.5.1 Low 级扩展名不符与空工坊目录折叠进参考，High 级/损坏元数据/中危 Steam 未入清单文件留在主表",
            mismatchRefs.Contains(lowAsi.Id) &&
            mismatchRefs.Contains(emptyWorkshop.Id) &&
            !mismatchRefs.Contains(highPe.Id) &&
            !mismatchRefs.Contains(corruptedLow.Id) &&
            !mismatchRefs.Contains(mediumUnlisted.Id));

        Finding unknownRootCa = new()
        {
            Id = "v051-unknown-ca",
            RuleId = "CERTIFICATE-UNKNOWN-ROOT-CA",
            Category = FindingCategory.Certificate,
            Severity = FindingSeverity.Information,
            Score = 5,
            Target = "CN=Inert Unknown Root CA",
            CanRemediate = false,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding loopbackProxy = new()
        {
            Id = "v051-loopback-proxy",
            RuleId = "NETWORK-PROXY-PRESENT",
            Category = FindingCategory.Network,
            Severity = FindingSeverity.Information,
            Score = 5,
            Target = "127.0.0.1:8080",
            SourceKind = TrustProxyCorrelator.SourceKind,
            HandlingReason = FindingHandlingReason.InsufficientEvidence,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding pacProxy = new()
        {
            Id = "v051-pac-proxy",
            RuleId = "NETWORK-PROXY-PRESENT",
            Category = FindingCategory.Network,
            Severity = FindingSeverity.Information,
            Score = 5,
            Target = "http://inert.invalid/proxy.pac",
            SourceKind = TrustProxyCorrelator.SourceKind,
            HandlingReason = FindingHandlingReason.InsufficientEvidence,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Finding certReview = new()
        {
            Id = "v051-cert-review",
            RuleId = "CERTIFICATE-NAME-REVIEW",
            Category = FindingCategory.Certificate,
            Severity = FindingSeverity.Information,
            Score = 5,
            Target = "CN=mitmproxy",
            SourceKind = TrustProxyCorrelator.SourceKind,
            HandlingReason = FindingHandlingReason.InsufficientEvidence,
            SuggestedActions = [SuggestedActionKind.ReviewOnly]
        };
        Check("v0.5.1 未知自签根证书在无代理/无告警时折叠进参考，存在环回代理、PAC 代理或证书告警时保留主表",
            FindingPriorityPresentation.ReferenceFindingIds(new() { Findings = [unknownRootCa] }).Contains(unknownRootCa.Id) &&
            !FindingPriorityPresentation.ReferenceFindingIds(new() { Findings = [unknownRootCa, loopbackProxy] }).Contains(unknownRootCa.Id) &&
            !FindingPriorityPresentation.ReferenceFindingIds(new() { Findings = [unknownRootCa, pacProxy] }).Contains(unknownRootCa.Id) &&
            !FindingPriorityPresentation.ReferenceFindingIds(new() { Findings = [unknownRootCa, certReview] }).Contains(unknownRootCa.Id));

        FindingItemViewModel topNull = new(new() { Target = @"D:\a.exe", ContentPath = null });
        FindingItemViewModel topSame = new(new() { Target = @"D:\a.exe", ContentPath = @"D:\a.exe" });
        FindingItemViewModel shallowArchive = new(new()
        {
            Target = @"D:\a.rar",
            ContentPath = @"D:\a.rar!/DeskMateHost/DeskMateResident.exe"
        });
        FindingItemViewModel deepArchive = new(new()
        {
            Target = @"D:\Downloads\致命公司 .zip",
            ContentPath = @"D:\Downloads\致命公司 .zip!/致命公司/BepInEx/plugins/FlipMods/Mod.dll.old"
        });
        FindingItemViewModel nestedArchive = new(new()
        {
            Target = @"D:\a.zip",
            ContentPath = @"D:\a.zip!/inner.zip!/x/y/z.dll.old"
        });
        Check("v0.5.2 目标列紧凑展示压缩包内部路径且悬停保留完整 ContentPath",
            topNull.TargetDisplay == @"D:\a.exe" && topNull.TargetToolTip == @"D:\a.exe" &&
            topSame.TargetDisplay == @"D:\a.exe" && topSame.TargetToolTip == @"D:\a.exe" &&
            shallowArchive.TargetDisplay == @"D:\a.rar → DeskMateHost/DeskMateResident.exe" &&
            shallowArchive.TargetToolTip == @"D:\a.rar!/DeskMateHost/DeskMateResident.exe" &&
            deepArchive.TargetDisplay == @"D:\Downloads\致命公司 .zip → …/Mod.dll.old" &&
            deepArchive.TargetToolTip == @"D:\Downloads\致命公司 .zip!/致命公司/BepInEx/plugins/FlipMods/Mod.dll.old" &&
            nestedArchive.TargetDisplay == @"D:\a.zip → inner.zip → …/z.dll.old" &&
            nestedArchive.TargetToolTip == @"D:\a.zip!/inner.zip!/x/y/z.dll.old");
    }

    private static void TestV051HandlingAndSelection()
    {
        string sha = new('C', 64);
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable scope = DisplayText.UseCulture(culture);
            string tag = culture.Name;

            Finding cryptCompanion = new()
            {
                Id = "v051-crypt",
                RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
                Category = FindingCategory.Steam,
                Severity = FindingSeverity.Medium,
                Score = 45,
                Target = @"C:\Steam\tier0_old.dll",
                Sha256 = sha,
                TargetSha256 = sha,
                ConfigurationKind = SteamConfigurationRepair.CryptCompanionBinary,
                CanRemediate = true,
                SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
            };
            Finding legacyCef = new()
            {
                Id = "v051-cef",
                RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
                Category = FindingCategory.Steam,
                Severity = FindingSeverity.Medium,
                Score = 45,
                Target = @"C:\Steam\bin\cef\cef.win7\old.dll",
                Sha256 = sha,
                TargetSha256 = sha,
                ConfigurationKind = SteamConfigurationRepair.LegacyCefBinary,
                CanRemediate = true,
                SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
            };
            FindingHandlingInfo cryptInfo = FindingHandlingPresentation.Get(cryptCompanion);
            FindingHandlingInfo cefInfo = FindingHandlingPresentation.Get(legacyCef);
            Check($"v0.5.1({tag}) CryptCompanionBinary 与 LegacyCefBinary 处置原因准确且默认不勾选",
                cryptInfo.Disposition == FindingDisposition.Actionable &&
                cryptInfo.CanSelect &&
                cryptInfo.Reason == DisplayText.Get("V051.Handling.CryptCompanion.Reason") &&
                !FindingItemViewModel.ShouldDefaultSelect(cryptCompanion, false, false, true, null) &&
                !new FindingItemViewModel(cryptCompanion).IsSelected &&
                cefInfo.Disposition == FindingDisposition.Actionable &&
                cefInfo.CanSelect &&
                cefInfo.Reason == DisplayText.Get("V051.Handling.LegacyCef.Reason") &&
                !FindingItemViewModel.ShouldDefaultSelect(legacyCef, false, false, true, null) &&
                !new FindingItemViewModel(legacyCef).IsSelected);

            Finding unlistedUnavailable = new()
            {
                RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
                Category = FindingCategory.Steam,
                Severity = FindingSeverity.Medium,
                Score = 55,
                Target = @"C:\Steam\offline.dll",
                SignatureStatusName = "Unavailable",
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            Finding unlistedError = new()
            {
                RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
                Category = FindingCategory.Steam,
                Severity = FindingSeverity.Medium,
                Score = 55,
                Target = @"C:\Steam\err.dll",
                SignatureStatusName = "error",
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            Finding unlistedUnsigned = new()
            {
                RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
                Category = FindingCategory.Steam,
                Severity = FindingSeverity.High,
                Score = 82,
                Target = @"C:\Steam\unsigned.dll",
                SignatureStatusName = "Unsigned",
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            Check($"v0.5.1({tag}) 未入清单文件按签名状态区分离线验签失败与普通未核验大白话原因",
                FindingHandlingPresentation.Get(unlistedUnavailable).Reason == DisplayText.Get("V051.Handling.UnlistedBinary.UnavailableReason") &&
                FindingHandlingPresentation.Get(unlistedError).Reason == DisplayText.Get("V051.Handling.UnlistedBinary.UnavailableReason") &&
                FindingHandlingPresentation.Get(unlistedUnsigned).Reason == DisplayText.Get("V051.Handling.UnlistedBinary.Reason"));

            Finding fwActionable = new()
            {
                RuleId = "SECURITY-CONTROLS-DISABLED",
                Category = FindingCategory.SecurityControl,
                Severity = FindingSeverity.Medium,
                Score = 45,
                Target = "Windows Security",
                CanRemediate = true,
                SuggestedActions = [SuggestedActionKind.RestoreSecurityControls]
            };
            Finding fwReview = new()
            {
                RuleId = "SECURITY-CONTROLS-DISABLED",
                Category = FindingCategory.SecurityControl,
                Severity = FindingSeverity.Medium,
                Score = 45,
                Target = "Windows Security",
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            Finding caPlain = new()
            {
                RuleId = "CERTIFICATE-UNKNOWN-ROOT-CA",
                Category = FindingCategory.Certificate,
                Severity = FindingSeverity.Information,
                Score = 5,
                Target = "CN=UnknownPlain",
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            Finding caDiag = new()
            {
                RuleId = "CERTIFICATE-UNKNOWN-ROOT-CA",
                Category = FindingCategory.Certificate,
                Severity = FindingSeverity.Information,
                Score = 5,
                Target = "CN=UnknownDiag",
                SourceKind = TrustProxyCorrelator.SourceKind,
                HandlingReason = FindingHandlingReason.InsufficientEvidence,
                CanRemediate = false,
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            };
            Check($"v0.5.1({tag}) 仅防火墙关闭与未知自签根证书（含诊断来源）返回专属大白话原因",
                FindingHandlingPresentation.Get(fwActionable).Reason == DisplayText.Get("V051.Handling.FirewallOnly.Reason") &&
                FindingHandlingPresentation.Get(fwReview).Reason == DisplayText.Get("V051.Handling.FirewallOnly.Reason") &&
                !FindingHandlingPresentation.Get(caPlain).CanSelect &&
                FindingHandlingPresentation.Get(caPlain).Reason == DisplayText.Get("V051.Handling.UnknownRootCa.Reason") &&
                !FindingHandlingPresentation.Get(caDiag).CanSelect &&
                FindingHandlingPresentation.Get(caDiag).Reason == DisplayText.Get("V051.Handling.UnknownRootCa.Reason"));
        }
    }

    private static RemediationPlan CreateV051ConfigRepairPlan() => new()
    {
        Actions =
        [
            new()
            {
                Type = RemediationActionType.RepairSteamConfiguration,
                ConfigurationKind = SteamConfigurationRepair.CryptCompanionBinary,
                Target = @"C:\Steam\tier0_old.dll",
                ExpectedSha256 = new string('D', 64)
            },
            new()
            {
                Type = RemediationActionType.RepairSteamConfiguration,
                ConfigurationKind = SteamConfigurationRepair.LegacyCefBinary,
                Target = @"C:\Steam\bin\cef\cef.win7\old.dll",
                ExpectedSha256 = new string('E', 64)
            }
        ]
    };

    private static void TestV051BrokerAndPreviewSwitch()
    {
        RemediationPlan plan = CreateV051ConfigRepairPlan();
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable scope = DisplayText.UseCulture(culture);
            BrokerConfirmationRow[] rows = BrokerConfirmationWindow.BuildRows(plan, null);
            string invalid = DisplayText.Get("SteamConfig.InvalidTarget");
            string cryptText = DisplayText.Get("V051.SteamConfig.CryptCompanionPreviewAction");
            string cefText = DisplayText.Get("V051.SteamConfig.LegacyCefPreviewAction");
            Check($"v0.5.1({culture.Name}) Broker 确认窗正确展示 CryptCompanionBinary 与 LegacyCefBinary",
                rows.Length == 2 &&
                rows[0].Verification.Contains(cryptText, StringComparison.Ordinal) &&
                !rows[0].Verification.Contains(invalid, StringComparison.Ordinal) &&
                rows[1].Verification.Contains(cefText, StringComparison.Ordinal) &&
                !rows[1].Verification.Contains(invalid, StringComparison.Ordinal));
        }
    }

    private static void TestV051RemediationPreviewSwitchUi()
    {
        RemediationPlan plan = CreateV051ConfigRepairPlan();
        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable scope = DisplayText.UseCulture(culture);
            RemediationPreviewWindow preview = new(plan);
            try
            {
                Check($"v0.5.1({culture.Name}) 修复预览窗正确展示 CryptCompanionBinary 与 LegacyCefBinary",
                    preview.Actions.Count == 2 &&
                    preview.Actions[0].Confidence == DisplayText.Get("V051.SteamConfig.CryptCompanionPreviewAction") &&
                    preview.Actions[1].Confidence == DisplayText.Get("V051.SteamConfig.LegacyCefPreviewAction"));
            }
            finally
            {
                preview.Close();
            }
        }
    }

    private static void TestV051VerdictBannerAndAdminTasksHintUi()
    {
        static ScanReport MakeReport(ScanCoverage coverage, params Finding[] findings) => new()
        {
            Mode = ScanMode.Quick,
            Coverage = coverage,
            StatusSchemaVersion = ScanExecution.SchemaVersion,
            ExecutionState = ScanExecutionState.Completed,
            CompletedAtUtc = DateTimeOffset.UtcNow,
            Findings = findings.ToList()
        };

        foreach (CultureInfo culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable scope = DisplayText.UseCulture(culture);
            foreach ((int width, int height) in new[] { (1148, 780), (784, 460) })
            {
                string tag = $"{culture.Name}/{width}x{height}";
                MainWindow window = new();
                try
                {
                    using UiLayoutHarness layout = new(window, width, height);
                    UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(false, true));
                    TextBlock verdictText = TrustProxyUiText(window, "ScanVerdictText");
                    Border verdictBanner = (Border)window.FindName("ScanVerdictBanner");
                    TextBlock progressItem = TrustProxyUiText(window, "ProgressItemText");

                    // 1. 纯代理/证书/Steam 配置 -> 沿用 Ui.P2C.Verdict.Review
                    ScanReport configOnly = MakeReport(ScanCoverage.Complete,
                        new Finding
                        {
                            Id = "cfg-proxy",
                            RuleId = "NETWORK-PROXY-PRESENT",
                            Category = FindingCategory.Network,
                            Severity = FindingSeverity.Information,
                            Target = "http://inert.invalid/proxy.pac",
                            SourceKind = TrustProxyCorrelator.SourceKind,
                            HandlingReason = FindingHandlingReason.InsufficientEvidence,
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        },
                        new Finding
                        {
                            Id = "cfg-steam",
                            RuleId = "STEAM-CFG-CONTROL-SETTING",
                            Category = FindingCategory.Steam,
                            Severity = FindingSeverity.Medium,
                            Target = @"C:\Steam\steam.cfg",
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        },
                        new Finding
                        {
                            Id = "cfg-marker",
                            RuleId = "STEAM-DEBUG-MARKER",
                            Category = FindingCategory.Steam,
                            Severity = FindingSeverity.Medium,
                            Target = @"C:\Steam\.cef-enable-remote-debugging",
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        },
                        new Finding
                        {
                            Id = "cfg-arg",
                            RuleId = "STEAM-RUN-DEBUG-ARGUMENT",
                            Category = FindingCategory.Steam,
                            Severity = FindingSeverity.Medium,
                            Target = @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\Steam",
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        },
                        new Finding
                        {
                            Id = "cfg-ca",
                            RuleId = "CERTIFICATE-UNKNOWN-ROOT-CA",
                            Category = FindingCategory.Certificate,
                            Severity = FindingSeverity.Information,
                            Target = "CN=UnknownRoot",
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        });
                    SetTrustProxyUiReport(window, configOnly);
                    layout.Refresh();
                    Check($"v0.5.1({tag}) 纯代理/证书/Steam配置待确认沿用原 Review 横幅且完整可见",
                        verdictBanner.Visibility == Visibility.Visible &&
                        layout.IsFullyVisible(verdictBanner) &&
                        verdictText.Text == DisplayText.Format("Ui.P2C.Verdict.Review", 5));

                    // 2. 包含 STEAM-UNLISTED-UNSIGNED-BINARY -> V051.Verdict.ReviewSteamFiles
                    ScanReport steamFiles = MakeReport(ScanCoverage.Complete,
                        new Finding
                        {
                            Id = "sf-bin",
                            RuleId = "STEAM-UNLISTED-UNSIGNED-BINARY",
                            Category = FindingCategory.Steam,
                            Severity = FindingSeverity.Medium,
                            Target = @"C:\Steam\unknown.dll",
                            SignatureStatusName = "Unavailable",
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        },
                        new Finding
                        {
                            Id = "sf-proxy",
                            RuleId = "NETWORK-PROXY-PRESENT",
                            Category = FindingCategory.Network,
                            Severity = FindingSeverity.Information,
                            Target = "http://inert.invalid/proxy.pac",
                            SourceKind = TrustProxyCorrelator.SourceKind,
                            HandlingReason = FindingHandlingReason.InsufficientEvidence,
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        });
                    SetTrustProxyUiReport(window, steamFiles);
                    layout.Refresh();
                    Check($"v0.5.1({tag}) 含 Steam 未入清单文件时显示 ReviewSteamFiles 横幅",
                        verdictBanner.Visibility == Visibility.Visible &&
                        layout.IsFullyVisible(verdictBanner) &&
                        verdictText.Text == DisplayText.Format("V051.Verdict.ReviewSteamFiles", 2));

                    // 3. 混合其他待确认项 -> V051.Verdict.ReviewMixed
                    ScanReport mixed = MakeReport(ScanCoverage.Complete,
                        new Finding
                        {
                            Id = "mix-ws",
                            RuleId = "WORKSHOP-EXECUTABLE-CONTENT",
                            Category = FindingCategory.WallpaperEngine,
                            Severity = FindingSeverity.Medium,
                            Target = @"C:\Steam\workshop\content\431960\1\tool.exe",
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        },
                        new Finding
                        {
                            Id = "mix-fw",
                            RuleId = "SECURITY-CONTROLS-DISABLED",
                            Category = FindingCategory.SecurityControl,
                            Severity = FindingSeverity.Medium,
                            Target = "Windows Security",
                            CanRemediate = false,
                            SuggestedActions = [SuggestedActionKind.ReviewOnly]
                        });
                    SetTrustProxyUiReport(window, mixed);
                    layout.Refresh();
                    Check($"v0.5.1({tag}) 其他混合待确认项显示 ReviewMixed 横幅",
                        verdictBanner.Visibility == Visibility.Visible &&
                        layout.IsFullyVisible(verdictBanner) &&
                        verdictText.Text == DisplayText.Format("V051.Verdict.ReviewMixed", 2));

                    // 4. 普通权限 + SYSTEM-SCAN-PARTIAL(System32\Tasks) -> AdminTasksHint；提权或其他路径不误显
                    ScanReport tasksPartial = MakeReport(ScanCoverage.Partial,
                        new Finding
                        {
                            Id = "cov-tasks",
                            RuleId = "SYSTEM-SCAN-PARTIAL",
                            Category = FindingCategory.Coverage,
                            Severity = FindingSeverity.Medium,
                            Target = @"C:\Windows\System32\Tasks",
                            Description = "Access denied"
                        });
                    SetTrustProxyUiReport(window, tasksPartial);
                    layout.Refresh();
                    bool standardHintOk = progressItem.Text == DisplayText.Get("V051.Coverage.AdminTasksHint") &&
                        (height >= 540 ? progressItem.Visibility == Visibility.Visible : progressItem.Visibility == Visibility.Collapsed);

                    UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(true, true));
                    layout.Refresh();
                    bool elevatedClearedOk = progressItem.Text == DisplayText.Get("FindingPriority.Incomplete");

                    UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(false, true));
                    layout.Refresh();
                    bool reappliedAfterAccessChangeOk = progressItem.Text == DisplayText.Get("V051.Coverage.AdminTasksHint");

                    ScanReport otherPartial = MakeReport(ScanCoverage.Partial,
                        new Finding
                        {
                            Id = "cov-other",
                            RuleId = "SYSTEM-SCAN-PARTIAL",
                            Category = FindingCategory.Coverage,
                            Severity = FindingSeverity.Medium,
                            Target = "Windows Security",
                            Description = "Unavailable"
                        });
                    SetTrustProxyUiReport(window, otherPartial);
                    layout.Refresh();
                    bool otherPartialOk = progressItem.Text == DisplayText.Get("FindingPriority.Incomplete");

                    Check($"v0.5.1({tag}) 普通权限计划任务受限提示在提权状态与非 Tasks 路径下精准切换",
                        standardHintOk && elevatedClearedOk && reappliedAfterAccessChangeOk && otherPartialOk);
                }
                finally
                {
                    CloseSummaryFixture(window);
                }
            }
        }
    }
}
