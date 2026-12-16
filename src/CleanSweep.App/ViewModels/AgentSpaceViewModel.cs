using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.Text;
using System.Windows;
using CleanSweep.App.Helpers;
using CleanSweep.App.Services;
using CleanSweep.Core.Agents;
using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Model;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace CleanSweep.App.ViewModels;

/// <summary>一个工具数据目录里的一个部分：展示占用；可清理的部分能勾选，也能打开所在位置。</summary>
public sealed partial class AgentSpacePartRow : ObservableObject
{
    public AgentSpacePartRow(AgentSpacePart part, string toolName)
    {
        Part = part;
        ToolName = toolName;
    }

    public AgentSpacePart Part { get; }
    public string ToolName { get; }
    public string Label => Part.Label;
    public string SizeText => Format.Bytes(Part.SizeBytes);
    public string Path => Part.Path;
    public string Detail => $"{Part.FileCount:N0} 个文件" + (Part.NewestWriteUtc is { } t ? $" · 最近写入 {t.ToLocalTime():yyyy-MM-dd}" : "");
    public string? Hint => Part.Hint;
    public bool HasHint => !string.IsNullOrEmpty(Part.Hint);

    /// <summary>这一项属于可清理范围（缓存、日志、会话记录）。</summary>
    public bool IsCleanable => Part.CleanMode != AgentCleanMode.None;

    /// <summary>这一项位于受保护的开发依赖或运行环境目录：PathGuard 拒绝移入隔离区，只展示占用。</summary>
    public bool IsProtected => Part.Protected;

    /// <summary>行内"清理"是否可用。</summary>
    public bool CanClean => !Part.Protected;

    /// <summary>现在能否勾选：会话记录要先在清理设置里选保留天数。</summary>
    public bool CanSelect => !Part.Protected && IsCleanable && Part.CleanableBytes is not null;

    public string CleanableText => Part.CleanMode switch
    {
        _ when Part.Protected => "受保护：开发依赖或运行环境，不提供清理（清理可能导致构建或程序失效）",
        AgentCleanMode.WholeDirectory => "可清理：整目录移入隔离区",
        AgentCleanMode.SessionLogs when Part.CleanableBytes is { } bytes => $"可清理 {Format.Bytes(bytes)}（{Part.CleanableFiles ?? 0:N0} 个过期会话文件）",
        AgentCleanMode.SessionLogs => "未设保留天数：单独清理会清空整个目录；选择保留天数后可勾选批量清理",
        _ => "可单独清理（本程序无法确认能否重新生成）",
    };

    public long SelectedBytes => Part.CleanableBytes ?? 0;

    [ObservableProperty]
    private bool _isSelected;

    [RelayCommand]
    private void OpenLocation()
    {
        try
        {
            if (Directory.Exists(Path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"\"{Path}\"") { UseShellExecute = true });
            else if (File.Exists(Path))
                Process.Start(new ProcessStartInfo("explorer.exe", $"/select,\"{Path}\"") { UseShellExecute = true });
        }
        catch
        {
            // 打开资源管理器失败不影响统计结果
        }
    }
}

/// <summary>一个 AI agent / harness 工具的占用汇总。</summary>
public sealed partial class AgentSpaceToolRow : ObservableObject
{
    public AgentSpaceToolRow(AgentSpaceTool tool)
    {
        Name = tool.Name;
        SizeText = Format.Bytes(tool.SizeBytes);
        Detail = $"{tool.Parts.Count} 项 · {tool.FileCount:N0} 个文件" + (tool.NewestWriteUtc is { } t ? $" · 最近写入 {t.ToLocalTime():yyyy-MM-dd}" : "");
        foreach (var part in tool.Parts) Parts.Add(new AgentSpacePartRow(part, tool.Name));
    }

    public string Name { get; }
    public string SizeText { get; }
    public string Detail { get; }
    public ObservableCollection<AgentSpacePartRow> Parts { get; } = new();

    [ObservableProperty]
    private bool _isExpanded = true;
}

public sealed record AgentRetentionOption(int Days, string Label);

/// <summary>
/// "AI agent / harness 清理"页：统计各工具数据目录的占用。
/// 缓存、日志和用户设定保留天数后的过期会话记录可以直接勾选清理，内容先移入隔离区；
/// 其余项目可以逐行单独清理（确认后移入隔离区）。
/// </summary>
public sealed partial class AgentSpaceViewModel : ObservableObject
{
    private readonly Func<IProgress<AgentSpaceProgress>, CancellationToken, Task<IReadOnlyList<AgentSpaceTool>>> _scan;
    private readonly Func<IReadOnlyList<(string ToolName, AgentSpacePart Part)>, CancellationToken, Task<IReadOnlyList<ScanItem>>> _buildItems;
    private readonly Func<IReadOnlyList<ScanItem>, IProgress<CleanProgress>?, CancellationToken, Task<CleanReport>> _clean;
    private readonly Func<string, bool> _confirm;
    private readonly AppSettings? _settings;
    private bool _retentionChangedWhileBusy;
    private bool _cleaning;
    private int QuarantineRetentionDays => _settings?.RetentionDays ?? 30;

    public ObservableCollection<AgentSpaceToolRow> Tools { get; } = new();

    public IReadOnlyList<AgentRetentionOption> RetentionOptions { get; } =
    [
        new(0, "不按时间清理"), new(30, "保留 30 天"), new(90, "保留 90 天"), new(180, "保留 180 天"), new(365, "保留 1 年"),
    ];

    [ObservableProperty]
    private int _sessionRetentionDays;

    [ObservableProperty]
    [NotifyCanExecuteChangedFor(nameof(RefreshCommand), nameof(CleanSelectedCommand))]
    private bool _isBusy;

    [ObservableProperty]
    private string _status = "点击“刷新”统计 AI agent / harness 相关目录的占用。";

    [ObservableProperty]
    private string _summary = "";

    [ObservableProperty]
    private string _selectedText = "未选择任何项目";

    [ObservableProperty]
    private string? _lastResult;

    [ObservableProperty]
    private bool _hasScanned;

    public AgentSpaceViewModel(AppServices s) : this(
        (progress, ct) => Task.Run(() => AgentSpaceScanner.Scan(s.Env, progress, ct, s.Settings.AgentSessionRetentionDays, s.Guard), ct),
        (selection, ct) => Task.Run(() => AgentSpaceScanner.BuildCleanItems(s.Guard, selection, s.Settings.AgentSessionRetentionDays, ct), ct),
        (items, progress, ct) => s.Engine.CleanAsync(items, progress, ct),
        msg => MessageBox.Show(msg, "AI agent / harness 清理", MessageBoxButton.OKCancel, MessageBoxImage.Warning) == MessageBoxResult.OK,
        s.Settings)
    { }

    internal AgentSpaceViewModel(Func<IProgress<AgentSpaceProgress>, CancellationToken, Task<IReadOnlyList<AgentSpaceTool>>> scan,
        Func<IReadOnlyList<(string ToolName, AgentSpacePart Part)>, CancellationToken, Task<IReadOnlyList<ScanItem>>>? buildItems = null,
        Func<IReadOnlyList<ScanItem>, IProgress<CleanProgress>?, CancellationToken, Task<CleanReport>>? clean = null,
        Func<string, bool>? confirm = null, AppSettings? settings = null)
    {
        _scan = scan;
        _buildItems = buildItems ?? ((_, _) => Task.FromResult<IReadOnlyList<ScanItem>>([]));
        _clean = clean ?? ((_, _, _) => Task.FromResult(new CleanReport()));
        _confirm = confirm ?? (_ => true);
        _settings = settings;
        _sessionRetentionDays = settings?.AgentSessionRetentionDays ?? 0;
    }

    private bool NotBusy => !IsBusy;

    partial void OnSessionRetentionDaysChanged(int value)
    {
        if (_settings is not null)
        {
            _settings.AgentSessionRetentionDays = value;
            _settings.Save();
        }
        if (!HasScanned) return;
        // 统计或清理进行中改了保留天数：当前显示的可清理量已过期，结束后自动重新统计
        if (IsBusy) _retentionChangedWhileBusy = true;
        else _ = RefreshCommand.ExecuteAsync(null);
    }

    [RelayCommand(IncludeCancelCommand = true, CanExecute = nameof(NotBusy))]
    private async Task RefreshAsync(CancellationToken ct) { await ScanCoreAsync(ct); }

    private async Task<bool> ScanCoreAsync(CancellationToken ct)
    {
        IsBusy = true;
        Status = "正在统计…";
        var progress = new Progress<AgentSpaceProgress>(p =>
        {
            if (IsBusy) Status = $"正在统计… {p.ToolName}（已发现 {Format.Bytes(p.BytesFound)}）";
        });
        try
        {
            ReplaceTools(await _scan(progress, ct));
            HasScanned = true;
            Summary = Tools.Count == 0
                ? "没有发现 AI agent / harness 相关目录。"
                : $"{Tools.Count} 个工具，共 {Format.Bytes(Tools.Sum(t => t.Parts.Sum(p => p.Part.SizeBytes)))}。";
            Status = "统计完成。可清理的项目默认不勾选；清理内容会先移入隔离区。";
            return true;
        }
        catch (OperationCanceledException)
        {
            Status = "统计已取消。";
            return false;
        }
        catch (Exception ex)
        {
            Status = $"统计失败：{ex.Message}";
            return false;
        }
        finally
        {
            IsBusy = false;
            if (_retentionChangedWhileBusy && !_cleaning)
            {
                _retentionChangedWhileBusy = false;
                _ = RefreshCommand.ExecuteAsync(null);
            }
        }
    }

    private void ReplaceTools(IReadOnlyList<AgentSpaceTool> tools)
    {
        foreach (var row in Tools.SelectMany(t => t.Parts)) row.PropertyChanged -= OnRowChanged;
        Tools.Clear();
        foreach (var tool in tools)
        {
            var row = new AgentSpaceToolRow(tool);
            foreach (var part in row.Parts) part.PropertyChanged += OnRowChanged;
            Tools.Add(row);
        }
        UpdateSelection();
    }

    private void OnRowChanged(object? sender, PropertyChangedEventArgs e)
    {
        if (e.PropertyName == nameof(AgentSpacePartRow.IsSelected)) UpdateSelection();
    }

    private void UpdateSelection()
    {
        var selected = Tools.SelectMany(t => t.Parts).Where(p => p.IsSelected).ToList();
        SelectedText = selected.Count == 0
            ? "未选择任何项目"
            : $"已选择 {selected.Count} 项，可清理 {Format.Bytes(selected.Sum(p => p.SelectedBytes))}";
        CleanSelectedCommand.NotifyCanExecuteChanged();
    }

    private bool CanCleanSelected => !IsBusy && Tools.SelectMany(t => t.Parts).Any(p => p.IsSelected);

    /// <summary>行内的红色"清理"：只清这一项，点击后弹确认框。</summary>
    [RelayCommand]
    private async Task CleanRowAsync(AgentSpacePartRow? row)
    {
        if (row is null || row.Part.Protected) return;
        await CleanPartsAsync([row]);
    }

    [RelayCommand(CanExecute = nameof(CanCleanSelected))]
    private Task CleanSelectedAsync() => CleanPartsAsync(Tools.SelectMany(t => t.Parts).Where(p => p.IsSelected).ToList());

    private async Task CleanPartsAsync(IReadOnlyList<AgentSpacePartRow> rows)
    {
        if (rows.Count == 0 || IsBusy) return;
        var selection = rows.Select(p => (p.ToolName, p.Part)).ToList();

        IsBusy = true;
        _cleaning = true;
        Status = "正在准备清理…";
        try
        {
            var items = await _buildItems(selection, CancellationToken.None);
            if (items.Count == 0)
            {
                Status = "所选项目没有可清理的内容（目录已空，或没有超过保留天数的会话记录）。";
                return;
            }

            if (!_confirm(BuildConfirmMessage(rows, items)))
            {
                Status = "已取消清理。";
                return;
            }

            Status = "正在清理…";
            var progress = new Progress<CleanProgress>(p =>
            {
                if (IsBusy) Status = $"正在清理… {p.Done}/{p.Total}，已处理 {Format.Bytes(p.ProcessedBytes)}";
            });
            var report = await _clean(items, progress, CancellationToken.None);
            LastResult = Describe(report);
            var rescanned = await ScanCoreAsync(CancellationToken.None);
            const string stale = "重新统计失败，列表可能不是最新的，请点“刷新”。";
            Status = report.Aborted
                ? (report.RecordsUnsaved
                    ? (report.AbortedAtCommit
                        ? $"清理完成，但保存清理记录失败（{report.AbortReason}）；隔离区列表要到下次启动才完整。"
                        : $"清理中断（{report.AbortReason}），保存清理记录也失败了；隔离区列表要到下次启动才完整。")
                    : $"清理中断：{report.AbortReason}。") + (rescanned ? "已重新统计。" : stale)
                : rescanned ? "清理完成，已重新统计。" : "清理完成，但" + stale;
        }
        catch (Exception ex)
        {
            Status = $"清理失败：{ex.Message}";
        }
        finally
        {
            _cleaning = false;
            IsBusy = false;
            if (_retentionChangedWhileBusy)
            {
                _retentionChangedWhileBusy = false;
                _ = RefreshCommand.ExecuteAsync(null);
            }
        }
    }

    private string BuildConfirmMessage(IReadOnlyList<AgentSpacePartRow> rows, IReadOnlyList<ScanItem> items)
    {
        var total = items.Sum(i => i.SizeBytes);
        var files = items.Sum(i => i.Kind == ItemKind.FileSet ? i.Files.Count : i.DirectoryFileCount);
        var lines = new List<string>();
        if (rows.Count == 1)
        {
            lines.Add($"将清理“{rows[0].ToolName} · {rows[0].Label}”，约 {Format.Bytes(total)}（{files:N0} 个文件）。");
            lines.Add("");
            lines.Add($"路径：{rows[0].Path}" + (rows[0].Part.Paths is { Count: > 1 } paths ? $"（这一行共 {paths.Count} 处，全部清理）" : ""));
        }
        else
        {
            lines.Add($"将清理 {rows.Count} 项，约 {Format.Bytes(total)}（{files:N0} 个文件）。");
        }
        lines.Add("");
        lines.Add($"内容会先移入隔离区，默认保留 {QuarantineRetentionDays} 天，超过容量上限可能提前淘汰，未永久删除前可在隔离区恢复。");
        foreach (var warning in rows.Select(r => Warning(r, SessionRetentionDays)).Distinct()) lines.Add(warning);
        lines.Add("");
        lines.Add("正在使用的文件会跳过，不会强行删除。");
        return string.Join("\n", lines);
    }

    private static string Warning(AgentSpacePartRow row, int sessionRetentionDays) => row.Part.CleanMode switch
    {
        _ when row.Part.Hint?.StartsWith("虚拟磁盘", StringComparison.Ordinal) == true =>
            "注意：这是虚拟磁盘，移动后 Docker Desktop / WSL 可能找不到数据；请优先用 Docker Desktop 或 wsl 命令清理。",
        AgentCleanMode.SessionLogs when row.Part.CleanableBytes is not null =>
            $"注意：只清理超过 {sessionRetentionDays} 天的 *.jsonl 会话文件；清理后在对应软件里无法找回。",
        AgentCleanMode.SessionLogs =>
            "注意：会话记录未设置保留天数，本次会清理该目录下的全部会话记录，清理后无法在对应软件里找回。",
        AgentCleanMode.WholeDirectory => $"提示：{row.Part.Hint ?? "可重新生成"}。",
        _ => "注意：本程序无法确认这项内容能否重新生成，清理后对应软件可能需要重新登录、重新安装扩展或重新配置。",
    };

    private static string Describe(CleanReport report)
    {
        var text = $"已清理 {report.FilesQuarantined} 个文件、{report.DirectoriesQuarantined} 个目录，共 {Format.Bytes(report.QuarantinedBytes)}，" +
                   "已移入隔离区（到期或永久删除后才释放磁盘空间）。";
        if (report.InUse > 0) text += $" {report.InUse} 个文件正在被其他程序使用，这次跳过。";
        if (report.Skipped > 0) text += $" 跳过 {report.Skipped} 个已变化、无法确认是否存在或被安全排除的文件。";
        if (report.AlreadyAbsent > 0) text += $" {report.AlreadyAbsent} 个已不存在，无需清理。";
        if (report.Failures.Count > 0) text += $" {report.Failures.Count} 项失败：{report.Failures[0].Reason}";
        if (report.Aborted) text += report.AbortedAtCommit ? $" 清理已完成，但{report.AbortReason}。" : $" 清理中断：{report.AbortReason}。";
        if (report.RecordsUnsaved && !report.AbortedAtCommit) text += " 保存清理记录也失败了，隔离区列表要到下次启动才完整。";
        return text;
    }
}
