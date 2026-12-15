using System.Collections.ObjectModel;
using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Documents;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using CleanSweep.App.ViewModels;
using CleanSweep.App.Views;
using CleanSweep.Core.Startup;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CleanSweep.App.Tests;

public sealed class StartupActionTests
{
    [Theory]
    [InlineData(740)]
    [InlineData(1000)]
    public void Disable_is_visible_without_recommendations_and_busy_state_blocks_it(int width) => WpfTestHost.Run(() =>
    {
        var row = Row(true);
        var requests = new List<bool>();
        row.ToggleRequested += (_, enabled) => requests.Add(enabled);
        var model = new Preview(row);
        var page = new StartupPage { DataContext = model };
        Layout(page, width);
        var button = Assert.Single(Descendants(page).OfType<Button>(), b => Equals(b.Content, "禁用"));
        Assert.True(button.IsEnabled);
        var point = button.TransformToAncestor(page).Transform(new Point());
        Assert.True(point.X >= 0 && point.X + button.ActualWidth <= width);
        Assert.True(point.Y >= 0 && point.Y + button.ActualHeight <= 600);
        var list = Assert.Single(Descendants(page).OfType<ListView>());
        Assert.Equal(ScrollBarVisibility.Auto, ScrollViewer.GetHorizontalScrollBarVisibility(list));
        var container = (ListViewItem)list.ItemContainerGenerator.ContainerFromItem(row);
        var enabledBackground = container.Background;
        var disableBackground = button.Background;
        container.IsSelected = true;
        Layout(page, width);
        Assert.Equal(enabledBackground, container.Background);
        Save(page, width);

        Assert.Same(row.ToggleCommand, button.Command);
        Assert.True(button.Command.CanExecute(button.CommandParameter));
        button.Command.Execute(button.CommandParameter);
        Layout(page, width);
        Assert.Equal(new[] { false }, requests);
        Assert.Equal("启用", button.Content);
        Assert.NotEqual(enabledBackground, container.Background);
        Assert.NotEqual(disableBackground, button.Background);
        Assert.Contains(Descendants(page).OfType<TextBlock>(), b => b.Text == "已禁用");
        // Existing operation failure/cancel path restores the display without another request.
        row.SetEnabledSilently(true);
        Layout(page, width);
        Assert.Equal("禁用", button.Content);
        Assert.Equal(enabledBackground, container.Background);
        Assert.Equal(disableBackground, button.Background);
        Assert.Single(requests);
        model.IsBusy = true;
        Layout(page, width);
        Assert.False(button.IsEnabled);
        model.IsBusy = false;
        Layout(page, width);
        Assert.True(button.IsEnabled);
    });

    [Fact]
    public void Restricted_row_keeps_a_visible_disabled_action() => WpfTestHost.Run(() =>
    {
        var row = Row(true, canToggle: false);
        var page = new StartupPage { DataContext = new Preview(row) };
        Layout(page, 740);
        var button = Assert.Single(Descendants(page).OfType<Button>(), b => Equals(b.Content, "禁用"));
        Assert.False(button.IsEnabled);
        Assert.Equal(Visibility.Visible, button.Visibility);
        Assert.Equal("受策略限制", button.ToolTip);
        Assert.True(ToolTipService.GetShowOnDisabled(button));
        row.ToggleCommand.Execute(null);
        Assert.True(row.Enabled);
    });

    [Fact]
    public void Service_action_describes_start_type_and_uses_existing_request_path()
    {
        var row = Row(true, kind: StartupKind.Service);
        var requests = new List<bool>();
        row.ToggleRequested += (_, enabled) => requests.Add(enabled);
        Assert.Equal("改为手动", row.ToggleText);
        row.ToggleCommand.Execute(null);
        Assert.Equal("设为自动", row.ToggleText);
        Assert.Equal(new[] { false }, requests);
        row.SetEnabledSilently(true);
        Assert.Equal("改为手动", row.ToggleText);
        Assert.Single(requests);
    }

    [Fact]
    public void Header_clicks_sort_the_list_and_a_third_click_restores_groups() => WpfTestHost.Run(() =>
    {
        var model = new StartupViewModel();
        model.Rows.Add(Row(true, name: "zeta", suggestion: StartupSuggestion.Keep));
        model.Rows.Add(Row(true, name: "alpha", suggestion: StartupSuggestion.RecommendDisable));
        model.Rows.Add(Row(true, name: "mid", kind: StartupKind.Service));
        model.Rows.Add(Row(false, name: "beta", kind: StartupKind.Service, suggestion: StartupSuggestion.RecommendDisable));
        var page = new StartupPage { DataContext = model };
        Layout(page, 1000);
        var list = Assert.Single(Descendants(page).OfType<ListView>());

        // 默认：按类型分组，组内按名称
        Assert.Equal(new[] { "alpha", "zeta", "beta", "mid" }, Shown(list));
        Assert.True(HasGroupHeader(page));

        var header = Assert.Single(Descendants(page).OfType<Button>(), b => AutomationProperties.GetName(b) == "按建议排序");
        Assert.Same(model.SortCommand, header.Command);
        Assert.Equal("SuggestionOrder", header.CommandParameter);
        Assert.Equal("", Arrow(header));

        header.Command.Execute(header.CommandParameter);
        Layout(page, 1000);
        // 建议禁用在前，同建议内按名称；排序时取消分组，顺序才是全局的
        Assert.Equal(new[] { "alpha", "beta", "mid", "zeta" }, Shown(list));
        Assert.False(HasGroupHeader(page));
        Assert.Equal("▲", Arrow(header));
        Assert.True(model.HasSort);
        Assert.Contains("建议禁用在前", model.SortHint);

        header.Command.Execute(header.CommandParameter);
        Layout(page, 1000);
        Assert.Equal(new[] { "zeta", "mid", "alpha", "beta" }, Shown(list));
        Assert.Equal("▼", Arrow(header));
        Assert.Contains("保留在前", model.SortHint);

        header.Command.Execute(header.CommandParameter);
        Layout(page, 1000);
        Assert.Equal(new[] { "alpha", "zeta", "beta", "mid" }, Shown(list));
        Assert.Equal("", Arrow(header));
        Assert.False(model.HasSort);
        Assert.True(HasGroupHeader(page));
    });

    [Fact]
    public void Every_sortable_column_orders_rows_as_described() => WpfTestHost.Run(() =>
    {
        var model = new StartupViewModel();
        model.Rows.Add(Row(true, name: "b", publisher: "Zeta", signature: SignatureState.SignedMicrosoft,
            impact: StartupImpact.High, suggestion: StartupSuggestion.Keep));
        model.Rows.Add(Row(false, name: "a", kind: StartupKind.Service, publisher: "Alpha", signature: SignatureState.Unsigned,
            suggestion: StartupSuggestion.RecommendDisable, scope: StartupScope.AllUsers));
        model.Rows.Add(Row(true, name: "c", kind: StartupKind.Service, signature: SignatureState.Invalid, impact: StartupImpact.Low));
        var page = new StartupPage { DataContext = model };
        Layout(page, 1000);
        var list = Assert.Single(Descendants(page).OfType<ListView>());

        foreach (var (title, expected) in new (string, string[])[]
        {
            ("状态", ["a", "b", "c"]),
            ("名称", ["a", "b", "c"]),
            ("签名", ["b", "a", "c"]),
            ("启动影响", ["b", "c", "a"]),
            ("建议", ["a", "c", "b"]),
            ("范围", ["b", "c", "a"]),
        })
        {
            var header = Assert.Single(Descendants(page).OfType<Button>(), b => AutomationProperties.GetName(b) == "按" + title + "排序");
            header.Command.Execute(header.CommandParameter);
            Layout(page, 1000);
            Assert.Equal(expected, Shown(list));
            Assert.Equal("▲", Arrow(header));
            Assert.Contains(title, model.SortHint);
        }
    });

    private static string[] Shown(ListView list) => list.Items.Cast<StartupRow>().Select(r => r.Name).ToArray();

    /// <summary>表头按钮里第二个文本块是排序箭头。</summary>
    private static string Arrow(Button header) => Descendants(header).OfType<TextBlock>().Last().Text;

    private static bool HasGroupHeader(DependencyObject page) =>
        Descendants(page).OfType<TextBlock>().Any(t => t.Inlines.OfType<Run>().Any(r => r.Text == "注册表启动项"));

    private static StartupRow Row(bool enabled, bool canToggle = true, StartupKind kind = StartupKind.RegistryRun,
        string name = "示例启动项", StartupSuggestion suggestion = StartupSuggestion.CanDisable, string? publisher = null,
        SignatureState signature = SignatureState.Unknown, StartupImpact impact = StartupImpact.NotMeasured,
        StartupScope scope = StartupScope.CurrentUser) => new(new StartupItem
    {
        Id = "preview-" + name, Kind = kind, Scope = scope, Name = name, Publisher = publisher, Signature = signature, Impact = impact,
        Location = "测试数据，不访问系统", Handle = new StartupHandle(), Enabled = enabled,
        CanToggle = canToggle, Note = canToggle ? null : "受策略限制", Suggestion = suggestion
    });

    public sealed class Preview : ObservableObject
    {
        private bool _isBusy;
        public Preview(StartupRow row)
        {
            Rows.Add(row);
            Rows.Add(Row(false));
            Rows.Add(Row(false, kind: StartupKind.Service));
            View = CollectionViewSource.GetDefaultView(Rows);
            View.GroupDescriptions.Add(new PropertyGroupDescription(nameof(StartupRow.KindText)));
        }
        public bool IsBusy { get => _isBusy; set => SetProperty(ref _isBusy, value); }
        public ObservableCollection<StartupRow> Rows { get; } = new();
        public System.ComponentModel.ICollectionView View { get; }
        public ObservableCollection<BootBar> Boots { get; } = new();
        public string BootSummary => "最近一次开机 23.4 秒";
        public string Summary => "3 项，其中 1 项已启用";
        public string Status => "微软自带的服务与计划任务默认隐藏。";
        public int RecommendCount => 0;
        public bool ShowMicrosoft { get; set; }
        public IRelayCommand RefreshCommand { get; } = new RelayCommand(() => { });
        public IRelayCommand DisableRecommendedCommand { get; } = new RelayCommand(() => { });
        public IRelayCommand OpenLocationCommand { get; } = new RelayCommand(() => { });
        public IRelayCommand DelayCommand { get; } = new RelayCommand(() => { });
        public IRelayCommand DeleteCommand { get; } = new RelayCommand(() => { });
        private readonly StartupViewModel _sorting = new();
        public string? SortColumn => _sorting.SortColumn;
        public bool SortAscending => _sorting.SortAscending;
        public bool HasSort => _sorting.HasSort;
        public string SortHint => _sorting.SortHint;
        public IRelayCommand<string?> SortCommand => _sorting.SortCommand;
    }

    private static void Layout(FrameworkElement page, int width)
    {
        page.Measure(new Size(width, 600));
        page.Arrange(new Rect(0, 0, width, 600));
        page.UpdateLayout();
        WpfTestHost.Drain();
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject root)
    {
        for (var i = 0; i < VisualTreeHelper.GetChildrenCount(root); i++)
        {
            var child = VisualTreeHelper.GetChild(root, i);
            yield return child;
            foreach (var descendant in Descendants(child)) yield return descendant;
        }
    }

    private static void Save(FrameworkElement page, int width)
    {
        var directory = Environment.GetEnvironmentVariable("CLEANSWEEP_UI_ARTIFACTS");
        if (string.IsNullOrEmpty(directory)) return;
        Directory.CreateDirectory(directory);
        var bitmap = new RenderTargetBitmap(width, 600, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(page);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using var output = File.Create(Path.Combine(directory, $"startup-{width}.png"));
        encoder.Save(output);
    }
}
