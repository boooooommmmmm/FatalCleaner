using System.Collections.ObjectModel;
using System.Diagnostics;
using CleanSweep.App.Helpers;
using CleanSweep.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CleanSweep.App.ViewModels;

public sealed partial class ScanItemViewModel : ObservableObject
{
    public ScanItem Item { get; }
    private readonly Func<ScanItem, ItemExplanation.Text>? _explain;
    private ItemExplanation.Text? _explanation;

    [ObservableProperty]
    private bool _isSelected;

    /// <summary>"详情"展开：依据 / 影响 / 恢复方式。</summary>
    [ObservableProperty]
    private bool _isDetailOpen;

    /// <summary>筛选后的可见性；隐藏项保留勾选状态，但不进入本次清理。</summary>
    [ObservableProperty]
    private bool _isVisible = true;

    public event EventHandler? SelectionChanged;

    public ScanItemViewModel(ScanItem item) : this(item, canSelect: true, elevationHint: "") { }

    /// <param name="canSelect">当前权限下能否执行（不能时复选框禁用、默认不勾选）。</param>
    /// <param name="elevationHint">权限说明（"由提权服务执行" / "需要管理员权限…"），空表示不需要说明。</param>
    /// <param name="explain">生成"依据 / 影响 / 恢复方式"说明；null 时用不带隔离区目录的默认说明。</param>
    public ScanItemViewModel(ScanItem item, bool canSelect, string elevationHint, Func<ScanItem, ItemExplanation.Text>? explain = null)
    {
        Item = item;
        CanSelect = canSelect;
        ElevationHint = elevationHint;
        _explain = explain;
        _isSelected = item.DefaultSelected && canSelect;
    }

    /// <summary>当前权限下能否执行。</summary>
    public bool CanSelect { get; }

    public string ElevationHint { get; }
    public bool HasElevationHint => ElevationHint.Length > 0;

    public string Name => Item.DisplayName;
    public RiskLevel Risk => Item.Risk;

    /// <summary>本次清理后的结果；null 表示还没清理过，显示扫描时的大小。</summary>
    [ObservableProperty]
    [NotifyPropertyChangedFor(nameof(SizeBytes), nameof(SizeText), nameof(Detail), nameof(HasCleanNote), nameof(CleanNoteText), nameof(CleanNoteDetail))]
    private CleanRowResult? _cleanResult;

    /// <summary>清理后有明确剩余量的结果；没处理过、没处理或无法确定剩余（提权服务）时为 null。</summary>
    private CleanRowResult? Applied => CleanResult is { Processed: true, RemainingBytes: not null } r ? r : null;

    /// <summary>这一行的大小或文件数变化（清理后更新为剩余量），分组汇总据此刷新。</summary>
    public event EventHandler? SizeChanged;

    /// <summary>显示的占用：清理后为实际剩余，否则为扫描时的大小。</summary>
    public long SizeBytes => Applied?.RemainingBytes ?? Item.SizeBytes;
    public string SizeText => Item.Kind == ItemKind.Command ? "大小未知" : Item.IsRegistryLike ? "—" : Format.Bytes(SizeBytes);
    /// <summary>说明文字；与名称相同、或名称只是"说明 + 括号后缀"（通配目录段展开的条目）时不重复显示。</summary>
    public string Description => Item.Description.Length == 0 || Item.DisplayName.StartsWith(Item.Description, StringComparison.Ordinal) ? "" : Item.Description;

    public bool HasDescription => Description.Length > 0;

    public string Detail => Item.Kind switch
    {
        ItemKind.FileSet => $"{Applied?.RemainingCount ?? Item.FileCount} 个文件 · {Item.Path}",
        ItemKind.Directory => $"整个目录 · {Item.Path}",
        ItemKind.RecycleBin => "系统回收站（不经过隔离区，不可恢复）",
        ItemKind.Command => $"{Item.Command} {Item.CommandArgs}",
        ItemKind.RegistryValue => $"注册表值 · {Item.Path}",
        ItemKind.RegistryKey => $"注册表键 · {Item.Path}",
        ItemKind.Service => $"服务 · {Item.ServiceName}",
        ItemKind.ScheduledTask => $"计划任务 · {Item.TaskPath}",
        _ => "",
    };

    /// <summary>清理后没能清完：黄色提醒，说明本次已清理多少、还剩多少、为什么。</summary>
    public bool HasCleanNote => CleanNoteText.Length > 0;

    public string CleanNoteText
    {
        get
        {
            var r = CleanResult;
            if (r is null || !r.Processed || r.Complete) return "";
            if (r.RemainingBytes is not { } remaining) return r.Reasons ?? "本次未能清理";
            string text;
            if (Item.Kind == ItemKind.FileSet && r.RemainingCount > 0)
                text = r.CleanedBytes > 0
                    ? $"本次已清理 {Format.Bytes(r.CleanedBytes)}，剩余 {Format.Bytes(remaining)}（{r.RemainingCount} 个文件）未能清理"
                    : $"本次未能清理，剩余 {Format.Bytes(remaining)}（{r.RemainingCount} 个文件）";
            else if (Item.IsRegistryLike || Item.Kind == ItemKind.Command)
                text = "本次未能清理";
            else
                text = r.CleanedBytes > 0
                    ? $"本次已清理 {Format.Bytes(r.CleanedBytes)}，剩余 {Format.Bytes(remaining)} 未能清理"
                    : $"本次未能清理，剩余 {Format.Bytes(remaining)}";
            if (r.Reasons is { Length: > 0 }) text += "：" + r.Reasons;
            return r.Cancelled ? text + "（清理已取消）" : text;
        }
    }

    /// <summary>没能清理的原因（悬停提示）。</summary>
    public string CleanNoteDetail => CleanResult?.Reasons ?? "";

    /// <summary>应用本次清理结果：把显示的占用更新为剩余量，并附上提醒。</summary>
    public void ApplyCleanResult(CleanRowResult result)
    {
        var sizeBefore = SizeBytes;
        var detailBefore = Detail;
        CleanResult = result;
        if (SizeBytes != sizeBefore || Detail != detailBefore) SizeChanged?.Invoke(this, EventArgs.Empty);
    }

    public bool CanOpenLocation => Item.Path is not null && !Item.IsRegistryLike;

    private ItemExplanation.Text Explanation => _explanation ??= _explain?.Invoke(Item) ?? ItemExplanation.For(Item, 30);

    public string Basis => Explanation.Basis;
    public string Effect => Explanation.Effect;
    public string Recovery => Explanation.Recovery;
    public string? Preconditions => Explanation.Preconditions;

    /// <summary>结果筛选：名称、说明、路径任一包含关键字（不分大小写）。</summary>
    public bool MatchesFilter(string? keyword)
    {
        if (string.IsNullOrWhiteSpace(keyword)) return true;
        var k = keyword.Trim();
        return Name.Contains(k, StringComparison.OrdinalIgnoreCase)
               || Description.Contains(k, StringComparison.OrdinalIgnoreCase)
               || Detail.Contains(k, StringComparison.OrdinalIgnoreCase);
    }

    partial void OnIsSelectedChanged(bool value) => SelectionChanged?.Invoke(this, EventArgs.Empty);

    [RelayCommand]
    private void ToggleDetail() => IsDetailOpen = !IsDetailOpen;

    [RelayCommand]
    private void OpenLocation()
    {
        var path = Item.Path;
        if (path is null) return;
        try
        {
            if (Directory.Exists(path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{path}\"") { UseShellExecute = true });
            else if (File.Exists(path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{path}\"") { UseShellExecute = true });
        }
        catch
        {
            // 打开资源管理器失败不影响主流程
        }
    }
}

public sealed partial class ScanGroupViewModel : ObservableObject
{
    public string Name { get; }
    public ObservableCollection<ScanItemViewModel> Items { get; } = new();

    [ObservableProperty]
    private bool _isExpanded = true;

    /// <summary>结果筛选后组内还有可见项。</summary>
    [ObservableProperty]
    private bool _isVisible = true;

    public event EventHandler? SelectionChanged;

    private bool _suppress;
    private readonly Dictionary<ScanItemViewModel, int> _scanOrder = new();

    public ScanGroupViewModel(string name, IEnumerable<ScanItemViewModel> items)
    {
        Name = name;
        foreach (var i in items)
        {
            _scanOrder[i] = _scanOrder.Count;
            i.SelectionChanged += OnItemSelectionChanged;
            i.SizeChanged += OnItemSizeChanged;
            Items.Add(i);
        }
    }

    public long TotalBytes => Items.Sum(i => i.SizeBytes);
    public IEnumerable<ScanItemViewModel> SelectedVisibleItems => Items.Where(i => i.IsVisible && i.IsSelected && i.CanSelect);
    public long SelectedBytes => SelectedVisibleItems.Sum(i => i.SizeBytes);
    public int SelectedCount => SelectedVisibleItems.Count();
    public string TotalText => Format.Bytes(TotalBytes);
    public string SelectedText => $"已选 {SelectedCount}/{Items.Count(i => i.IsVisible)} 个显示项 · {Format.Bytes(SelectedBytes)}";

    public int CountByRisk(RiskLevel risk) => Items.Count(i => i.Risk == risk);

    private bool? _expandedBeforeFilter;

    /// <summary>
    /// 应用结果筛选：逐项设置可见性；筛选命中时把组展开让结果直接可见，清除筛选后恢复用户原来的折叠状态。
    /// </summary>
    public void ApplyFilter(string? keyword, CleanRiskFilter risk = CleanRiskFilter.All)
    {
        var filtering = !string.IsNullOrWhiteSpace(keyword) || risk != CleanRiskFilter.All;
        var any = false;
        foreach (var i in Items)
        {
            i.IsVisible = i.MatchesFilter(keyword) && risk.Matches(i.Risk);
            any |= i.IsVisible;
        }
        IsVisible = any;
        if (filtering)
        {
            _expandedBeforeFilter ??= IsExpanded;
            if (any) IsExpanded = true;
        }
        else if (_expandedBeforeFilter is { } saved)
        {
            IsExpanded = saved;
            _expandedBeforeFilter = null;
        }
        RaiseSelectionChanged();
    }

    /// <summary>保留条目对象和勾选状态；相同排序值按扫描顺序排列。</summary>
    public void SortItems(CleanSortOrder order)
    {
        int Original(ScanItemViewModel item) => _scanOrder.GetValueOrDefault(item, int.MaxValue);
        var sorted = order switch
        {
            CleanSortOrder.SizeDescending => Items.OrderByDescending(i => i.SizeBytes).ThenBy(Original),
            CleanSortOrder.NameAscending => Items.OrderBy(i => i.Name, StringComparer.CurrentCultureIgnoreCase).ThenBy(Original),
            CleanSortOrder.RiskAscending => Items.OrderBy(i => i.Risk).ThenBy(Original),
            _ => Items.OrderBy(Original),
        };
        var rows = sorted.ToArray();
        if (Items.SequenceEqual(rows)) return;
        // 重排集合，不重新创建行，避免丢失勾选和展开的详情。
        Items.Clear();
        foreach (var row in rows) Items.Add(row);
    }

    /// <summary>三态只作用于当前可见且可选的条目，隐藏项保持原勾选状态。</summary>
    public bool? IsChecked
    {
        get
        {
            var selectable = Items.Count(i => i.IsVisible && i.CanSelect);
            if (selectable == 0) return false;
            var n = SelectedCount;
            return n == 0 ? false : n == selectable ? true : null;
        }
        set
        {
            if (value is null) return;
            _suppress = true;
            foreach (var i in Items.Where(i => i.IsVisible)) i.IsSelected = value.Value && i.CanSelect;
            _suppress = false;
            RaiseSelectionChanged();
        }
    }

    public void Remove(ScanItemViewModel item)
    {
        item.SelectionChanged -= OnItemSelectionChanged;
        item.SizeChanged -= OnItemSizeChanged;
        Items.Remove(item);
        _scanOrder.Remove(item);
        IsVisible = Items.Any(i => i.IsVisible);
        RaiseSelectionChanged();
    }

    public void SelectSafeOnly()
    {
        _suppress = true;
        try
        {
            foreach (var i in Items.Where(i => i.IsVisible))
                i.IsSelected = i.Risk == RiskLevel.Safe && i.CanSelect;
        }
        finally { _suppress = false; }
        RaiseSelectionChanged();
    }

    private void OnItemSelectionChanged(object? sender, EventArgs e)
    {
        if (_suppress) return;
        RaiseSelectionChanged();
    }

    private void OnItemSizeChanged(object? sender, EventArgs e) => RaiseSelectionChanged();

    private void RaiseSelectionChanged()
    {
        OnPropertyChanged(nameof(IsChecked));
        OnPropertyChanged(nameof(SelectedBytes));
        OnPropertyChanged(nameof(SelectedCount));
        OnPropertyChanged(nameof(SelectedText));
        OnPropertyChanged(nameof(TotalText));
        SelectionChanged?.Invoke(this, EventArgs.Empty);
    }
}
