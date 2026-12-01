using System.IO;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Media;
using SteamSentinel.App;
using SteamSentinel.App.Localization;
using SteamSentinel.App.Services;
using SteamSentinel.App.ViewModels;
using SteamSentinel.Core.Inspection;
using SteamSentinel.Core.Models;
using SteamSentinel.Core.Reporting;
using SteamSentinel.Core.Utilities;

namespace SteamSentinel.SelfTest;

internal static partial class Program
{
    private static int RunFindingPriorityUi(string output)
    {
        AppContext.SetSwitch("Switch.System.Windows.Media.ShouldRenderEvenWhenNoDisplayDevicesAreAvailable", true);
        output = Path.GetFullPath(output);
        Directory.CreateDirectory(output);
        Exception? error = null;
        Thread thread = new(() =>
        {
            SteamSentinel.App.App? app = null;
            try
            {
                RenderOptions.ProcessRenderMode = System.Windows.Interop.RenderMode.SoftwareOnly;
                app = UiFixtureApplication.Create();
                TestFindingPriorityUi(output);
            }
            catch (Exception ex) { error = ex; }
            finally { app?.Shutdown(); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (error is not null) Failures.Add("Finding priority UI fixture error: " + error);
        File.WriteAllText(Path.Combine(output, "finding-priority-ui-results.json"), JsonSerializer.Serialize(new
        {
            passed = _passed,
            failed = Failures.Count,
            failures = Failures,
            skipped = _skipped,
            version = ProductInfo.Version,
            buildIdentity = ProductInfo.BuildIdentity,
            safety = "Hidden UI reports plus static reads of locally generated harmless fixtures; no sample, file, Broker execution or remediation."
        }, new JsonSerializerOptions { WriteIndented = true }));
        foreach (string failure in Failures) Console.WriteLine("FAIL: " + failure);
        Console.WriteLine($"Finding priority UI: passed {_passed}; failed {Failures.Count}");
        return Failures.Count == 0 ? 0 : 1;
    }

    // Run with the existing isolated STA/Application, using only synthetic reports.
    private static void TestFindingPriorityUi(string? output = null)
    {
        using IDisposable subSuite = EnterSubSuite("FindingPriorityUi");
        TestExplicitRootCoverageUi(output);
        TestFindingHandlingCoverageUi(output);
        foreach (var culture in new[] { DisplayText.Chinese, DisplayText.English })
        {
            using IDisposable language = DisplayText.UseCulture(culture);
            foreach ((int width, int height) in new[] { (1148, 780), (784, 460) })
            {
                string label = $"Finding priority {culture.Name}/{width}x{height}";
                MainWindow window = new();
                try
                {
                    using UiLayoutHarness layout = new(window, width, height);
                    ScanReport report = CreateFindingPriorityUiReport();
                    string original = JsonSerializer.Serialize(report, JsonFile.Options);
                    SetTrustProxyUiReport(window, report);
                    UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(false, true));
                    DataGrid priority = (DataGrid)window.FindName("FindingsGrid");
                    DataGrid reference = (DataGrid)window.FindName("ReferenceFindingsGrid");
                    Expander referenceGroup = (Expander)window.FindName("ReferenceFindingsExpander");
                    TextBlock detailScore = TrustProxyUiText(window, "DetailScoreText");
                    layout.Refresh();
                    string formatOnlyTitle = TrustProxyUiText(window, "HeaderStatusText").Text;
                    Check(label + " groups all 216 format findings without dropping the original evidence",
                        window.Findings.Count == 216 && priority.Items.Count == 0 && reference.Items.Count == 216 &&
                        !referenceGroup.IsExpanded && referenceGroup.Visibility == Visibility.Visible &&
                        original == JsonSerializer.Serialize(report, JsonFile.Options));
                    Check(label + " gives a compact reference-only summary without explanatory boilerplate",
                        formatOnlyTitle == DisplayText.Get("FindingPriority.ReferenceOnly") &&
                        formatOnlyTitle.Contains(culture.Name == "zh-Hans" ? "参考" : "reference", StringComparison.OrdinalIgnoreCase) &&
                        string.IsNullOrWhiteSpace(TrustProxyUiText(window, "HeaderDetailText").Text) &&
                        TrustProxyUiText(window, "FindingCountText").Text.Contains("216", StringComparison.Ordinal) &&
                        TrustProxyUiText(window, "ScanVerdictText").Text == DisplayText.Get("Ui.P2C.Verdict.Clean") &&
                        TrustProxyUiText(window, "PriorityFindingsEmptyText").Text == DisplayText.Get("FindingPriority.Empty"));
                    Check(label + " hides empty detail and routine explanation panels for completed reference-only results",
                        ((FrameworkElement)window.FindName("FindingDetailCard")).Visibility == Visibility.Collapsed &&
                        ((FrameworkElement)window.FindName("RemediationAvailabilityPanel")).Visibility == Visibility.Collapsed &&
                        string.IsNullOrWhiteSpace(TrustProxyUiText(window, "ProgressItemText").Text));
                    Check(label + " removes numeric scores from both result tables",
                        !HasFindingScoreColumn(priority) && !HasFindingScoreColumn(reference));
                    Check(label + " keeps the group header and main actions reachable",
                        layout.IsFullyVisible(referenceGroup) &&
                        layout.IsFullyVisible(TrustProxyUiButton(window, "SelectAllButton")) &&
                        layout.IsFullyVisible(TrustProxyUiButton(window, "RemediateButton")));
                    if (output is not null) layout.Save($"priority-collapsed-{culture.Name}-{width}x{height}", output);

                    referenceGroup.IsExpanded = true;
                    reference.SelectedIndex = 0;
                    layout.Refresh();
                    CheckBox? collapsedModeRefCheck = reference.ItemContainerGenerator.ContainerFromIndex(0) is DataGridRow firstRefRow
                        ? UiLayoutHarness.Descendants<CheckBox>(reference.Columns[0].GetCellContent(firstRefRow)).FirstOrDefault()
                        : null;
                    Check(label + " expands the first reference row and shows its score in details",
                        reference.ItemContainerGenerator.ContainerFromIndex(0) is DataGridRow first && layout.IsFullyVisible(first) &&
                        collapsedModeRefCheck is { Visibility: Visibility.Collapsed, IsEnabled: false } &&
                        detailScore.Text.Contains("40", StringComparison.Ordinal) && priority.SelectedItem is null &&
                        ((FrameworkElement)window.FindName("RemediationAvailabilityPanel")).Visibility == Visibility.Collapsed &&
                        TrustProxyUiButton(window, "ReviewFindingButton").IsEnabled);
                    if (output is not null) layout.Save($"priority-expanded-{culture.Name}-{width}x{height}", output);
                    reference.SelectedIndex = reference.Items.Count - 1;
                    reference.ScrollIntoView(reference.SelectedItem);
                    layout.Refresh();
                    Check(label + " can reach the last of 216 reference rows",
                        reference.ItemContainerGenerator.ContainerFromIndex(215) is DataGridRow last && layout.IsFullyVisible(last) &&
                        reference.SelectedItem is FindingItemViewModel { Finding.Id: "format-215" });
                    TabControl resultTabs = (TabControl)window.FindName("ResultTabs");
                    resultTabs.SelectedIndex = 1;
                    layout.Refresh();
                    Check(label + " does not carry the selected finding score into coverage details", string.IsNullOrWhiteSpace(detailScore.Text));
                    resultTabs.SelectedIndex = 0;
                    layout.Refresh();
                    Check(label + " restores the selected finding score on returning to results", detailScore.Text.Contains("40", StringComparison.Ordinal));
                    referenceGroup.IsExpanded = false;

                    ScanReport mixed = CreateFindingPriorityUiReport();
                    mixed.Findings.Add(new Finding
                    {
                        Id = "strong-on-first",
                        RuleId = "INERT-KNOWN-PRIORITY",
                        Category = FindingCategory.File,
                        Severity = FindingSeverity.Critical,
                        Score = 100,
                        IsKnownMalware = true,
                        CanRemediate = true,
                        Target = mixed.Findings[0].Target,
                        Sha256 = new string('B', 64),
                        Title = "Inert known malware finding",
                        SuggestedActions = [SuggestedActionKind.QuarantineFile]
                    });
                    SetTrustProxyUiReport(window, mixed);
                    layout.Refresh();
                    Check(label + " promotes the matching file and its format evidence without hiding the strong result",
                        priority.Items.Count == 2 && reference.Items.Count == 215 && window.Findings.Count == 217 &&
                        priority.Items[0] is FindingItemViewModel { Finding.Id: "strong-on-first" } &&
                        priority.Items.Cast<FindingItemViewModel>().Any(item => item.Finding.Id == "format-0") &&
                        !referenceGroup.IsExpanded && TrustProxyUiText(window, "HeaderStatusText").Text != formatOnlyTitle);
                    Check(label + " keeps a priority row visible with the collapsed reference group",
                        priority.ItemContainerGenerator.ContainerFromIndex(0) is DataGridRow priorityRow && layout.IsFullyVisible(priorityRow));
                    if (output is not null) layout.Save($"priority-mixed-{culture.Name}-{width}x{height}", output);
                    ((ComboBox)window.FindName("RemediationModeComboBox")).SelectedIndex = 1;
                    layout.Refresh();
                    Button selectAll = TrustProxyUiButton(window, "SelectAllButton");
                    typeof(MainWindow).GetMethod("SelectAll_Click", TrustProxyUiPrivate)!.Invoke(window, [selectAll, new RoutedEventArgs()]);
                    Check(label + " select-all excludes collapsed references even in aggressive mode",
                        window.Findings.Any(item => item.IsSelected) &&
                        reference.Items.Cast<FindingItemViewModel>().All(item => !item.IsSelected));
                    referenceGroup.IsExpanded = true;
                    layout.Refresh();
                    FindingItemViewModel? referenceChoice = reference.Items.Cast<FindingItemViewModel>().FirstOrDefault(item => item.CanSelect);
                    if (referenceChoice is not null)
                    {
                        reference.SelectedItem = referenceChoice;
                        referenceChoice.IsSelected = true;
                    }
                    referenceGroup.IsExpanded = false;
                    layout.Refresh();
                    Check(label + " collapsing the reference group clears an explicitly selected risk and its detail selection",
                        referenceChoice is not null && !referenceChoice.IsSelected && reference.SelectedItem is null &&
                        reference.Items.Cast<FindingItemViewModel>().All(item => !item.IsSelected));
                    referenceGroup.IsExpanded = true;
                    if (referenceChoice is not null) referenceChoice.IsSelected = true;
                    ((ComboBox)window.FindName("RemediationModeComboBox")).SelectedIndex = 0;
                    layout.Refresh();
                    Check(label + " mode changes preserve the expanded view while clearing all remediation checkboxes",
                        referenceGroup.IsExpanded && window.Findings.All(item => !item.IsSelected));

                    ScanReport incomplete = CreateFindingPriorityUiReport();
                    incomplete.Coverage = ScanCoverage.Partial;
                    SetTrustProxyUiReport(window, incomplete);
                    layout.Refresh();
                    Check(label + " keeps incomplete coverage distinct from the completed format-only result",
                        TrustProxyUiText(window, "HeaderStatusText").Text != formatOnlyTitle &&
                        ((TabItem)window.FindName("CoverageTab")).Header?.ToString() == DisplayText.Get("Ui.xaml.PopulateFindings.04") &&
                        reference.Items.Count == 216);
                    foreach (bool cancelled in new[] { false, true })
                    {
                        ScanReport interrupted = CreateFindingPriorityUiReport();
                        typeof(MainWindow).GetMethod("PreserveScanFailure", TrustProxyUiPrivate)!.Invoke(window,
                            [interrupted, ScanMode.Custom, Array.Empty<string>(), new IOException("Inert priority UI interruption"), cancelled]);
                        layout.Refresh();
                        Check(label + $" {(cancelled ? "cancellation" : "failure")} is not replaced by a format-only conclusion",
                            TrustProxyUiText(window, "HeaderStatusText").Text == DisplayText.Get(cancelled
                                ? "Ui.xaml.PreserveScanFailure.01" : "Ui.xaml.PreserveScanFailure.02") &&
                            GetTrustProxyUiReport(window).Coverage == ScanCoverage.Partial && reference.Items.Count == 216 &&
                            TrustProxyUiButton(window, "ExportButton").IsEnabled);
                    }
                }
                finally { CloseSummaryFixture(window); }
            }
        }
    }

    private static bool HasFindingScoreColumn(DataGrid grid) => grid.Columns.OfType<DataGridBoundColumn>()
        .Any(column => column.Binding is Binding { Path.Path: "Score" });

    private static ScanReport CreateFindingPriorityUiReport()
    {
        ScanReport report = new()
        {
            Mode = ScanMode.Custom,
            Coverage = ScanCoverage.Complete,
            StatusSchemaVersion = 1,
            ExecutionState = ScanExecutionState.Completed,
            CompletedAtUtc = DateTimeOffset.UtcNow,
            Containers = new() { Complete = true }
        };
        string directory = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        for (int i = 0; i < 216; i++)
        {
            string path = Path.Combine(directory, $"inert-format-{i:D3}.dat");
            report.Findings.Add(new Finding
            {
                Id = "format-" + i,
                RuleId = "CONTENT-EXTENSION-MISMATCH",
                Category = FindingCategory.Archive,
                Severity = FindingSeverity.Medium,
                Score = 40,
                Target = path,
                ContentPath = path,
                Sha256 = new string('A', 64),
                Title = "Inert file format finding",
                SuggestedActions = [SuggestedActionKind.ReviewOnly]
            });
            report.Containers.Nodes.Add(new ContainerScanNode
            {
                Kind = ContainerNodeKind.File,
                Format = "Zip",
                DisplayPath = path,
                OriginalTarget = path,
                Recognition = ContainerStageStatus.Complete,
                Integrity = ContainerStageStatus.Complete,
                ContentCheck = ContainerStageStatus.Complete,
                Overall = ContainerStageStatus.Complete
            });
        }
        return report;
    }

    private static void TestFindingHandlingCoverageUi(string? output = null)
    {
        string downloads = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads");
        string archivePath = Path.Combine(downloads, "inert-sample-20261201.rar");
        string hostPath = Path.Combine(downloads, "inert-deskmate-resident.exe");
        string steamUiPath = Path.Combine(downloads, "Steam", "steamui", "sp.js");
        string blockedArchive = Path.Combine(AppContext.BaseDirectory, "inert-blocked-sample.rar");
        string hashA = new('A', 64);
        string hashB = new('B', 64);

        var previousCulture = DisplayText.ApplicationCulture;
        using (DisplayText.UseApplicationCulture())
        {
            try
            {
                DisplayText.SetApplicationCulture(DisplayText.Chinese);
                MainWindow window = new();
                try
                {
                    using UiLayoutHarness layout = new(window, 1148, 780);
                    ScanReport archiveReport = new()
                    {
                        Mode = ScanMode.Custom,
                        Coverage = ScanCoverage.Complete,
                        StatusSchemaVersion = ScanExecution.SchemaVersion,
                        ExecutionState = ScanExecutionState.Completed,
                        CompletedAtUtc = DateTimeOffset.UtcNow,
                        Findings =
                        [
                            new()
                            {
                                Id = "rar-resident",
                                RuleId = "STEAMALERT-RESIDENT-20261201",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.Critical,
                                Score = 100,
                                Title = "DeskMateHost 假红信驻留宿主",
                                Target = archivePath,
                                ContentPath = archivePath + "!/DeskMateHost/DeskMateResident.exe",
                                Sha256 = hashA,
                                TargetSha256 = hashB,
                                IsKnownMalware = true,
                                CanRemediate = true,
                                SuggestedActions = [SuggestedActionKind.QuarantineFile]
                            },
                            new()
                            {
                                Id = "rar-watchdog",
                                RuleId = "STEAMALERT-WATCHDOG-20261201",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.Critical,
                                Score = 100,
                                Title = "DeskMateHost PowerShell 守护脚本",
                                Target = archivePath,
                                ContentPath = archivePath + "!/DeskMateHost/watchdog.ps1",
                                Sha256 = new string('C', 64),
                                TargetSha256 = hashB,
                                IsKnownMalware = true,
                                CanRemediate = true,
                                SuggestedActions = [SuggestedActionKind.QuarantineFile]
                            },
                            new()
                            {
                                Id = "rar-embedded",
                                RuleId = SteamAlertEmbeddedEvidence.RuleId,
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.Critical,
                                Score = 100,
                                Title = "宿主入口加载已知恶意 SteamAlert 内嵌载荷",
                                Target = archivePath,
                                ContentPath = archivePath + "!/DeskMateHost/DeskMateResident.exe",
                                Sha256 = hashA,
                                TargetSha256 = hashB,
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            },
                            new()
                            {
                                Id = "rar-managed",
                                RuleId = "MANAGED-STEAM-CEF-HOST",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.High,
                                Score = 90,
                                Title = "内嵌组件包含 Steam 调试自启和脚本求值线索",
                                Target = archivePath,
                                ContentPath = archivePath + "!/DeskMateHost/DeskMateResident.exe",
                                Sha256 = hashA,
                                TargetSha256 = hashB,
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            },
                            new()
                            {
                                Id = "rar-strings-high",
                                RuleId = "CONTENT-SUSPICIOUS-STRINGS",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.High,
                                Score = 80,
                                Title = "内容命中 Steam 假红信家族特征",
                                Target = archivePath,
                                ContentPath = archivePath + "!/SteamAlertDemo/support_alert.html",
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            },
                            new()
                            {
                                Id = "rar-strings-info",
                                RuleId = "CONTENT-SUSPICIOUS-STRINGS",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.Information,
                                Score = 40,
                                Title = "说明或日志中引用了风险特征",
                                Target = archivePath,
                                ContentPath = archivePath + "!/SteamAlertDemo/runtime.log",
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            }
                        ]
                    };

                    string originalJson = JsonSerializer.Serialize(archiveReport, JsonFile.Options);
                    SetTrustProxyUiReport(window, archiveReport);
                    UiPreview.ApplyAccessState(window, InstallationSecurityStatus.Protected, new(false, true));
                    layout.Refresh();

                    DataGrid grid = (DataGrid)window.FindName("FindingsGrid");
                    FindingItemViewModel[] rows = window.PriorityFindings.ToArray();
                    FindingItemViewModel[] companions = rows.Skip(2).ToArray();
                    DataGridRow? companionRow = grid.ItemContainerGenerator.ContainerFromIndex(2) as DataGridRow;
                    TextBlock? companionLabelBlock = companionRow is null ? null
                        : UiLayoutHarness.Descendants<TextBlock>(grid.Columns[5].GetCellContent(companionRow)).FirstOrDefault();
                    FindingHandlingCounts counts = FindingHandlingPresentation.Count(window.PriorityFindings.Select(item => item.Handling));
                    Check("处置展示UI：压缩包6行叠加前2项可勾选后4项显示随压缩包一并处理且灰蓝着色不改统计与原报告",
                        rows.Length == 6 &&
                        rows[0].CanSelect && rows[1].CanSelect &&
                        companions.All(item => !item.CanSelect &&
                            item.TargetCoverage == FindingTargetCoverageKind.QuarantinedWithArchive &&
                            item.IsCoveredByActionableTarget &&
                            item.HandlingLabel == DisplayText.Get("FindingHandling.CoveredArchive.Label") &&
                            item.HandlingReasonSummary == DisplayText.Get("FindingHandling.CoveredArchive.Reason") &&
                            item.HandlingReason.Contains(item.Handling.Reason, StringComparison.Ordinal)) &&
                        companionLabelBlock is not null &&
                        UiLayoutHarness.BrushColor(companionLabelBlock.Foreground) == Color.FromRgb(0x47, 0x55, 0x69) &&
                        counts.SelectableCount == 2 && counts.NeedsReview == 3 && counts.Informational == 1 &&
                        originalJson == JsonSerializer.Serialize(archiveReport, JsonFile.Options));
                    if (output is not null) layout.Save("finding-handling-archive-covered-zh", output);

                    Localizer.Instance.ApplyLanguage(DisplayText.English);
                    layout.Refresh();
                    Check("处置展示UI：语言热切换后同目标覆盖标签与摘要即时切换为英文",
                        companions.All(item =>
                            item.HandlingLabel == DisplayText.Get("FindingHandling.CoveredArchive.Label") &&
                            item.HandlingReasonSummary == DisplayText.Get("FindingHandling.CoveredArchive.Reason")));

                    Localizer.Instance.ApplyLanguage(DisplayText.Chinese);
                    layout.Refresh();
                    Check("处置展示UI：语言热切换回中文即时恢复同目标覆盖文案",
                        companions.All(item =>
                            item.HandlingLabel == DisplayText.Get("FindingHandling.CoveredArchive.Label") &&
                            item.HandlingReasonSummary == DisplayText.Get("FindingHandling.CoveredArchive.Reason")));

                    // 落盘同文件多规则叠加 & Steam UI 同文件修复排序与覆盖
                    ScanReport mixedTargetReport = new()
                    {
                        Mode = ScanMode.Full,
                        Coverage = ScanCoverage.Complete,
                        StatusSchemaVersion = ScanExecution.SchemaVersion,
                        ExecutionState = ScanExecutionState.Completed,
                        CompletedAtUtc = DateTimeOffset.UtcNow,
                        Findings =
                        [
                            new()
                            {
                                Id = "vpet-ui-chain",
                                RuleId = "VPET-STEAM-UI-CHAIN",
                                Category = FindingCategory.Steam,
                                Severity = FindingSeverity.High,
                                Score = 90,
                                Title = "VPet 假红信 Steam UI 篡改链",
                                Target = steamUiPath,
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            },
                            new()
                            {
                                Id = "steam-ui-restore",
                                RuleId = "STEAM-UI-SEMANTIC-TAMPERING",
                                Category = FindingCategory.Steam,
                                Severity = FindingSeverity.High,
                                Score = 85,
                                Title = "Steam 界面文件已被异常修改",
                                Target = steamUiPath,
                                Sha256 = hashA,
                                TargetSha256 = hashA,
                                ConfigurationKind = SteamConfigurationRepair.PackageRestore,
                                CanRemediate = true,
                                SuggestedActions = [SuggestedActionKind.RepairSteamConfiguration]
                            },
                            new()
                            {
                                Id = "disk-host-known",
                                RuleId = "STEAMALERT-RESIDENT-20261201",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.Critical,
                                Score = 100,
                                Title = "DeskMateHost 假红信驻留宿主",
                                Target = hostPath,
                                ContentPath = hostPath,
                                Sha256 = hashA,
                                TargetSha256 = hashA,
                                IsKnownMalware = true,
                                CanRemediate = true,
                                SuggestedActions = [SuggestedActionKind.QuarantineFile]
                            },
                            new()
                            {
                                Id = "disk-host-managed",
                                RuleId = "MANAGED-STEAM-CEF-HOST",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.High,
                                Score = 90,
                                Title = "内嵌组件包含 Steam 调试自启和脚本求值线索",
                                Target = hostPath,
                                ContentPath = hostPath,
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            }
                        ]
                    };
                    SetTrustProxyUiReport(window, mixedTargetReport);
                    layout.Refresh();
                    FindingItemViewModel[] mixedRows = window.PriorityFindings.ToArray();
                    int uiRepairIndex = Array.FindIndex(mixedRows, item => item.Finding.Id == "steam-ui-restore");
                    int uiChainIndex = Array.FindIndex(mixedRows, item => item.Finding.Id == "vpet-ui-chain");
                    FindingItemViewModel diskManagedVm = mixedRows.Single(item => item.Finding.Id == "disk-host-managed");
                    FindingItemViewModel uiChainVm = mixedRows[uiChainIndex];
                    Check("处置展示UI：可勾选项置顶排序且落盘同文件与Steam修复伴随项分别显示对应联动状态",
                        uiRepairIndex >= 0 && uiChainIndex >= 0 && uiRepairIndex < uiChainIndex &&
                        mixedRows[0].CanSelect && mixedRows[1].CanSelect &&
                        diskManagedVm.TargetCoverage == FindingTargetCoverageKind.QuarantinedWithFile &&
                        diskManagedVm.HandlingLabel == DisplayText.Get("FindingHandling.CoveredFile.Label") &&
                        uiChainVm.TargetCoverage == FindingTargetCoverageKind.RepairedWithFile &&
                        uiChainVm.HandlingLabel == DisplayText.Get("FindingHandling.CoveredRepair.Label"));

                    // 受保护目录阻断时不可误标随同处理
                    ScanReport blockedReport = new()
                    {
                        Mode = ScanMode.Custom,
                        Coverage = ScanCoverage.Complete,
                        StatusSchemaVersion = ScanExecution.SchemaVersion,
                        ExecutionState = ScanExecutionState.Completed,
                        CompletedAtUtc = DateTimeOffset.UtcNow,
                        Findings =
                        [
                            new()
                            {
                                Id = "blocked-known",
                                RuleId = "STEAMALERT-RESIDENT-20261201",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.Critical,
                                Score = 100,
                                Target = blockedArchive,
                                ContentPath = blockedArchive + "!/DeskMateResident.exe",
                                Sha256 = hashA,
                                TargetSha256 = hashB,
                                IsKnownMalware = true,
                                CanRemediate = true,
                                SuggestedActions = [SuggestedActionKind.QuarantineFile]
                            },
                            new()
                            {
                                Id = "blocked-strings",
                                RuleId = "CONTENT-SUSPICIOUS-STRINGS",
                                Category = FindingCategory.File,
                                Severity = FindingSeverity.High,
                                Score = 80,
                                Target = blockedArchive,
                                ContentPath = blockedArchive + "!/support_alert.html",
                                CanRemediate = false,
                                SuggestedActions = [SuggestedActionKind.ReviewOnly]
                            }
                        ]
                    };
                    SetTrustProxyUiReport(window, blockedReport);
                    layout.Refresh();
                    FindingItemViewModel blockedCompanionVm = window.PriorityFindings.Single(item => item.Finding.Id == "blocked-strings");
                    Check("处置展示UI：受保护路径外层被阻断时伴随项不显示随同处理",
                        !window.PriorityFindings.Single(item => item.Finding.Id == "blocked-known").CanSelect &&
                        blockedCompanionVm.TargetCoverage == FindingTargetCoverageKind.None &&
                        blockedCompanionVm.HandlingLabel == DisplayText.Get("FindingHandling.Get.13"));
                }
                finally { CloseSummaryFixture(window); }
            }
            finally
            {
                DisplayText.SetApplicationCulture(previousCulture);
            }
        }
    }
}
