using SteamSentinel.Core.Reporting;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
using SteamSentinel.App.Dialogs;

namespace SteamSentinel.App;

public partial class MainWindow
{
    private bool? _compactLayout;
    private OptionalLayoutInputs? _optionalLayoutInputs;
    private double _optionalHeightBudget;

    private readonly record struct OptionalLayoutInputs(double Width, double Height, double Scale, double Minimum,
        ScrollViewer Panel, int ResultTab, double RowHeight, double ActionsHeight,
        double InstallationHeight, double SummaryHeight, double FooterHeight, double ExtraHeight);

    private void ScanPage_SizeChanged(object sender, SizeChangedEventArgs e)
    {
        if (FindingDetailCard is null || FindingDetailScroll is null) return;
        // Base the breakpoint on the stable viewport, not the page whose height
        // changes when the header and optional panels are compacted.
        bool compact = WindowLayout.ActualHeight < 680;
        bool shortViewport = WindowLayout.ActualHeight < 540;
        // Keep the eligibility counts alongside the stage on constrained viewports.
        // The detailed progress instruction remains available in the header and its tooltip.
        bool condensedSummary = shortViewport || compact && ActivityPanel.Visibility == Visibility.Visible;
        ProgressStageText.MaxWidth = condensedSummary ? 100 : 460;
        ProgressItemText.Visibility = condensedSummary ? Visibility.Collapsed : Visibility.Visible;
        Grid.SetRow(FindingHandlingSummaryText, condensedSummary ? 1 : 2);
        Grid.SetColumnSpan(FindingHandlingSummaryText, condensedSummary ? 1 : 2);
        FindingHandlingSummaryText.Margin = condensedSummary ? new Thickness(110, 0, 0, 0) : new Thickness(0, 4, 0, 0);
        FindingHandlingSummaryText.VerticalAlignment = VerticalAlignment.Center;
        TrustProxyPage.Margin = new Thickness(shortViewport ? 4 : 8);
        TrustProxyScopeText.Margin = shortViewport ? new Thickness(0, 3, 0, 3) : new Thickness(0, 5, 0, 6);
        RelatedComponentsPage.Margin = new Thickness(shortViewport ? 4 : 8);
        RelatedComponentsScopeText.Margin = shortViewport ? new Thickness(0, 3, 0, 3) : new Thickness(0, 5, 0, 6);
        ContainerPage.Margin = new Thickness(shortViewport ? 4 : 8);
        ContainerActionsBar.Margin = shortViewport ? new Thickness(0, 3, 0, 2) : new Thickness(0, 5, 0, 4);
        // On very short windows, operations and expanded panels take priority over branding.
        UpdateCompactHeader();
        MainTabs.Margin = new Thickness(0);
        ScanPage.Margin = shortViewport ? new Thickness(6, 2, 6, 2) : new Thickness(14, 10, 14, 10);
        ScanControlsCard.Padding = shortViewport ? new Thickness(8, 2, 8, 2) : new Thickness(14, 9, 14, 9);
        ScanOptionsContainer.Margin = new Thickness(0, shortViewport ? 2 : 5, 0, 0);
        InstallationControls.Margin = new Thickness(0);
        InstallationDividerBorder.Margin = shortViewport ? new Thickness(0, 2, 0, 0) : new Thickness(0, 6, 0, 0);
        InstallationDividerBorder.Padding = shortViewport ? new Thickness(0, 2, 0, 0) : new Thickness(0, 5, 0, 0);
        // The mode selector makes this line slightly taller than plain summary text.
        // Reuse its outer spacing on short viewports so a full result row still fits.
        ScanProgressSummary.Margin = new Thickness(0, shortViewport ? 0 : 7, 0, shortViewport ? 1 : 6);
        if (ScanStatusHeader is not null)
        {
            ScanStatusHeader.Padding = shortViewport ? new Thickness(8, 4, 8, 4) : new Thickness(11, 7, 11, 7);
            ScanStatusHeader.Margin = shortViewport ? new Thickness(0, 0, 0, 2) : new Thickness(0, 0, 0, 5);
        }
        ScanVerdictBanner.Margin = shortViewport ? new Thickness(0, 1, 0, 0) : new Thickness(0, 5, 0, 0);
        ScanVerdictBanner.Padding = shortViewport ? new Thickness(6, 1, 6, 1) : new Thickness(10, 6, 10, 6);
        ScanVerdictText.FontSize = shortViewport ? 11 : 12;
        FindingDetailCard.Margin = new Thickness(0, shortViewport ? 1 : 7, 0, 0);
        SelectionActionsBar.Margin = new Thickness(0, shortViewport ? 2 : 7, 0, 0);
        RemediationAvailabilityPanel.Margin = shortViewport ? new Thickness(0, 2, 0, 0) : new Thickness(0, 3, 0, 0);
        RemediationAvailabilityPanel.Padding = shortViewport ? new Thickness(6, 2, 6, 2) : new Thickness(8, 4, 8, 4);
        if (SteamRecoveryActionsBar is not null)
            SteamRecoveryActionsBar.Margin = new Thickness(0, shortViewport ? 2 : 4, 0, 0);
        if (AppUpdateBanner is not null)
        {
            AppUpdateBanner.Padding = shortViewport ? new Thickness(10, 2, 10, 2) : new Thickness(12, 4, 12, 4);
            if (AppUpdateNotesText is not null)
                AppUpdateNotesText.Visibility = shortViewport ? Visibility.Collapsed : Visibility.Visible;
        }
        if (BatchResultsLayout is not null)
            BatchResultsLayout.Margin = shortViewport ? new Thickness(6, 1, 6, 1) : new Thickness(10, 6, 10, 6);
        if (BatchSummaryText is not null)
            BatchSummaryText.Margin = shortViewport ? new Thickness(0) : new Thickness(0, 0, 0, 2);
        if (BatchFollowUpText is not null)
        {
            BatchFollowUpText.MaxHeight = shortViewport ? 16 : 18;
            BatchFollowUpText.Margin = shortViewport ? new Thickness(0, 0, 0, 1) : new Thickness(0, 0, 0, 4);
        }
        if (BatchOutcomeBanner is not null)
        {
            BatchOutcomeBanner.Margin = shortViewport ? new Thickness(0, 0, 0, 2) : new Thickness(0, 0, 0, 4);
            BatchOutcomeBanner.Padding = shortViewport ? new Thickness(6, 1, 6, 1) : new Thickness(10, 5, 10, 5);
        }
        if (AccountStopLossCard is not null)
        {
            AccountStopLossCard.Margin = new Thickness(0, shortViewport ? 1 : 5, 0, 0);
            AccountStopLossCard.Padding = shortViewport ? new Thickness(6, 0, 6, 1) : new Thickness(8, 4, 8, 4);
            if (AccountStopLossHeaderText is not null)
                AccountStopLossHeaderText.FontSize = shortViewport ? 11.5 : 12;
            if (AccountStopLossScroll is not null)
                AccountStopLossScroll.Margin = shortViewport ? new Thickness(2, 1, 2, 0) : new Thickness(4, 4, 4, 2);
            foreach (CheckBox? stepBox in new[] { StopLossStep1CheckBox, StopLossStep2CheckBox, StopLossStep3CheckBox, StopLossStep4CheckBox })
            {
                if (stepBox is null) continue;
                stepBox.Margin = shortViewport
                    ? new Thickness(0, 0, 0, 1)
                    : stepBox == StopLossStep1CheckBox ? new Thickness(0, 2, 0, 3)
                    : stepBox == StopLossStep4CheckBox ? new Thickness(0, 0, 0, 1)
                    : new Thickness(0, 0, 0, 3);
                if (stepBox.Content is StackPanel stepPanel)
                {
                    foreach (TextBlock detail in stepPanel.Children.OfType<TextBlock>().Where(tb => Equals(tb.Tag, "StopLossActionDetail")))
                    {
                        detail.Visibility = shortViewport ? Visibility.Collapsed : Visibility.Visible;
                    }
                }
            }
        }
        // Collapse optional evidence on entering a short viewport, not on every
        // layout pass. The user may still open it without hiding the action bar.
        if (_compactLayout != compact)
        {
            _compactLayout = compact;
            if (compact)
            {
                FindingDetailCard.IsExpanded = false;
                if (AccountStopLossCard is not null) AccountStopLossCard.IsExpanded = false;
            }
            ElevationHintText.Visibility = compact ? Visibility.Collapsed : Visibility.Visible;
            UpdateActivityDetailVisibility();
        }
    }

    private void ScanPage_LayoutUpdated(object? sender, EventArgs e)
    {
        if (_windowClosed || ScanPage is null || ResultTabs is null) return;
        UpdateCompactHeader();
        if (MainTabs.SelectedIndex != 0 ||
            ScanPage.ActualHeight <= 0 || PresentationSource.FromVisual(ScanPage) is null) return;
        ScrollViewer? optional = ResultTabs.SelectedIndex == 2
            ? (AccountStopLossCard is { IsExpanded: true, Visibility: Visibility.Visible } ? AccountStopLossScroll : null)
            : (ScanOptionsExpander.IsExpanded ? ScanOptionsScroll
                : FindingDetailCard.IsExpanded && FindingDetailCard.Visibility == Visibility.Visible ? FindingDetailScroll : null);
        if (optional is null) { _optionalLayoutInputs = null; return; }
        if (!ScanPage.IsMeasureValid || !ScanPage.IsArrangeValid) return;
        DataGrid? grid = ResultTabs.SelectedIndex == 0 && ReferenceFindingsExpander.IsExpanded && PriorityFindings.Count == 0
            ? ReferenceFindingsGrid : FindScanVisual<DataGrid>(ResultTabs);
        ScrollContentPresenter? viewport = grid is null ? null : FindScanVisual<ScrollContentPresenter>(grid);
        if (grid is null || viewport is null) return;

        bool compact = WindowLayout.ActualHeight < 680;
        double preferred = optional == ScanOptionsScroll ? (compact ? 90 : 126)
            : optional == AccountStopLossScroll ? (WindowLayout.ActualHeight < 540 ? 58 : compact ? 84 : 150)
            : WindowLayout.ActualHeight < 540 ? 30 : compact ? 48 : 126;
        DataGridRow? row = FindScanVisual<DataGridRow>(grid);
        // Keep a complete summary row. Exceptionally long batch reasons are already
        // pixel-scrollable; they must not consume the entire optional-panel budget.
        double rowHeight = Math.Max(grid.MinRowHeight, row?.ActualHeight ?? 0);
        if (grid == BatchResultsGrid) rowHeight = Math.Min(rowHeight, grid.FontSize * 4);
        double scale = VisualTreeHelper.GetDpi(ScanPage).DpiScaleY;
        // 扫描选项滚动区至少需容纳一整行可见交互控件；已从界面下线的 RemediationModeComboBox 不参与最小高度计算。
        double stopLossStepHeight = new CheckBox?[]
            {
                StopLossStep1CheckBox,
                StopLossStep2CheckBox,
                StopLossStep3CheckBox,
                StopLossStep4CheckBox
            }
            .Where(cb => cb is { Visibility: Visibility.Visible })
            .Select(cb => cb!.DesiredSize.Height)
            .DefaultIfEmpty(0)
            .Max();
        double minimum = optional == ScanOptionsScroll
            ? new Control[] { WorkshopScopeComboBox, DownloadLocationsCheckBox, ExecutionHistoryCheckBox,
                ArchiveCheckBox, AmsiCheckBox, DeepSignatureCheckBox, DomainBlockCheckBox,
                ShowAdvancedTabsCheckBox }
                .Max(control => control.DesiredSize.Height)
            : optional == AccountStopLossScroll
                ? Math.Max(AccountStopLossScroll.FontSize * 1.8, Math.Min(Math.Max(stopLossStepHeight + 2, 24), 38))
                : FindingDetailScroll.FontSize * 1.5;
        minimum = Math.Ceiling(minimum * scale) / scale + 1 / scale;
        preferred = Math.Max(preferred, minimum);

        // A new size, DPI or fixed-content measurement starts one allocation round.
        // Do not include either optional.ActualHeight or the result viewport in this
        // key: both change as a consequence of the allocation itself.
        double extraHeight = (AppUpdateBanner?.ActualHeight ?? 0) +
            (ResultTabs.SelectedIndex == 2 ? (BatchOutcomeBanner?.ActualHeight ?? 0) : 0);
        OptionalLayoutInputs inputs = new(ScanPage.ActualWidth, ScanPage.ActualHeight, scale, minimum,
            optional, ResultTabs.SelectedIndex, rowHeight, ScanActionsBar.ActualHeight,
            InstallationControls.ActualHeight, ScanProgressSummary.ActualHeight, SelectionActionsBar.ActualHeight,
            extraHeight);
        if (_optionalLayoutInputs != inputs)
        {
            _optionalLayoutInputs = inputs;
            _optionalHeightBudget = preferred;
        }
        // The measured viewport already excludes tab/header/border heights and reflects
        // wrapped buttons, progress and language. Return the optional panel's current
        // space to the budget, reserve a row plus one physical pixel, then allocate it.
        double available = optional.ActualHeight + viewport.ActualHeight - rowHeight - 1 / scale;
        double flooredAvailable = Math.Floor(available * scale + 1e-6) / scale;
        double minStopLoss = Math.Floor(AccountStopLossScroll.FontSize * 1.6 * scale + 1e-6) / scale;
        double effectiveMinimum = optional == AccountStopLossScroll
            ? Math.Min(minimum, Math.Max(minStopLoss, flooredAvailable))
            : minimum;
        // Rounded measure/arrange passes can return a pixel more than the previous
        // pass. Never give it back within the same round, which otherwise can keep
        // LayoutUpdated/UpdateLayout oscillating at fractional DPI.
        double height = Math.Min(_optionalHeightBudget,
            Math.Max(effectiveMinimum, Math.Floor(Math.Min(preferred, available) * scale + 1e-6) / scale));
        _optionalHeightBudget = height;
        double previous = optional == ScanOptionsScroll ? optional.MaxHeight : optional.Height;
        // Quantize to pixels and avoid invalidating an already stable layout.
        if (Math.Abs(previous - height) * scale < 0.5) return;
        if (optional == ScanOptionsScroll) optional.MaxHeight = height;
        else optional.Height = height;
    }

    private static T? FindScanVisual<T>(DependencyObject parent) where T : DependencyObject
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(parent, i);
            if (child is T match) return match;
            if (FindScanVisual<T>(child) is { } descendant) return descendant;
        }
        return null;
    }

    private void ScanOptions_Expanded(object sender, RoutedEventArgs e)
    {
        if (FindingDetailCard is not null) FindingDetailCard.IsExpanded = false;
        if (AccountStopLossCard is not null && WindowLayout.ActualHeight < 680) AccountStopLossCard.IsExpanded = false;
    }

    private void UpdateCompactHeader()
    {
        if (ScanStatusHeader is null || ScanOptionsExpander is null || FindingDetailCard is null || MainTabs is null) return;
        bool onBatchExtras = ResultTabs?.SelectedIndex == 2 &&
            (BatchOutcomeBanner?.Visibility == Visibility.Visible || AccountStopLossCard?.Visibility == Visibility.Visible);
        bool hasAppBannerConflict = AppUpdateBanner?.Visibility == Visibility.Visible &&
            (Findings?.Count > 0 || ResultTabs?.SelectedIndex == 2);
        bool needsRoom = MainTabs.SelectedIndex == 0 && (ActivityPanel.Visibility == Visibility.Visible ||
            ReferenceFindings?.Count > 0 || ScanOptionsExpander.IsExpanded ||
            FindingDetailCard.Visibility == Visibility.Visible && FindingDetailCard.IsExpanded ||
            onBatchExtras || hasAppBannerConflict);
        bool compactShort = WindowLayout.ActualHeight is > 0 and < 540 && needsRoom;
        ScanStatusHeader.Visibility = compactShort ? Visibility.Collapsed : Visibility.Visible;
        if (ScanVerdictBanner is not null)
        {
            bool onFindingsTab = MainTabs.SelectedIndex == 0 && (ResultTabs is null || ResultTabs.SelectedIndex == 0);
            bool showVerdict = _hasScanVerdict && onFindingsTab &&
                ActivityPanel.Visibility != Visibility.Visible && !compactShort;
            ScanVerdictBanner.Visibility = showVerdict ? Visibility.Visible : Visibility.Collapsed;
        }
        UpdateScanStageOverlayVisibility();
    }

    private void FindingsAreaHost_SizeChanged(object sender, SizeChangedEventArgs e) => UpdateScanStageOverlayVisibility();

    private void WindowLayout_SizeChanged(object sender, SizeChangedEventArgs e) => UpdateCompactHeader();

    private void FindingDetails_Expanded(object sender, RoutedEventArgs e)
    {
        if (ScanOptionsExpander is not null) ScanOptionsExpander.IsExpanded = false;
    }

    private void FollowUpDetails_Click(object sender, RoutedEventArgs e) =>
        new TextDetailsWindow(DisplayText.Get("Ui.Layout.FollowUpDetails_Click.01"), BatchSummaryText.Text + "\n\n" + BatchFollowUpText.Text)
        { Owner = this }.ShowDialog();
}
