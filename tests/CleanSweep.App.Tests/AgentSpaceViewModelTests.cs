using System.IO;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using CleanSweep.App.Services;
using CleanSweep.App.ViewModels;
using CleanSweep.App.Views;
using CleanSweep.Core.Agents;
using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Model;

namespace CleanSweep.App.Tests;

/// <summary>"AI agent / harness 清理"页：统计占用；勾选或行内"清理"都要先确认，清理后重新统计。</summary>
public sealed class AgentSpaceViewModelTests
{
    private static AgentSpacePart Part(string label, AgentCleanMode mode, long size, long? cleanable = null, int? cleanableFiles = null) =>
        new(label, @"C:\x\" + label, size, 3, DateTime.UtcNow, null, mode, cleanable, cleanableFiles);

    private static AgentSpaceTool Tool(string id, string name, params AgentSpacePart[] parts) =>
        new(id, name, parts, parts.Sum(p => p.SizeBytes), parts.Sum(p => p.FileCount), DateTime.UtcNow);

    private static ScanItem CacheItem() => new()
    {
        Id = "agent-space|x", ModuleId = "agent-space", Group = "Codex", DisplayName = "运行时缓存",
        Kind = ItemKind.Directory, Path = @"C:\x\cache", SizeBytes = 2048,
    };

    [Fact]
    public async Task Refresh_lists_tools_with_totals_and_part_details()
    {
        var vm = new AgentSpaceViewModel((_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>(
            [Tool("codex", "Codex", Part("会话记录", AgentCleanMode.SessionLogs, 2048, 2048, 3)),
             Tool("claude-code", "Claude Code", Part("插件", AgentCleanMode.None, 1024))]));
        Assert.False(vm.HasScanned);

        await vm.RefreshCommand.ExecuteAsync(null);

        Assert.True(vm.HasScanned);
        Assert.Equal(2, vm.Tools.Count);
        Assert.Equal("Codex", vm.Tools[0].Name);
        Assert.Equal("2 KB", vm.Tools[0].SizeText);
        Assert.Contains("3 个文件", vm.Tools[0].Detail);
        var part = Assert.Single(vm.Tools[0].Parts);
        Assert.Equal("会话记录", part.Label);
        Assert.Equal("2 KB", part.SizeText);
        Assert.True(part.CanSelect);
        Assert.Contains("过期会话", part.CleanableText);
        Assert.Contains("2 个工具", vm.Summary);
        Assert.Contains("3 KB", vm.Summary);
        Assert.Contains("隔离区", vm.Status);
    }

    [Fact]
    public async Task Only_cleanable_parts_can_be_selected()
    {
        var vm = new AgentSpaceViewModel((_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>(
            [Tool("codex", "Codex",
                Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3),
                Part("生成的图片", AgentCleanMode.None, 1024),
                Part("会话记录", AgentCleanMode.SessionLogs, 4096))]));
        await vm.RefreshCommand.ExecuteAsync(null);

        var parts = vm.Tools[0].Parts;
        Assert.True(parts[0].CanSelect);
        Assert.False(parts[1].CanSelect);
        Assert.False(parts[1].IsCleanable);
        Assert.False(parts[2].CanSelect);
        Assert.True(parts[2].IsCleanable);
        Assert.Contains("保留天数", parts[2].CleanableText);
        Assert.Equal("未选择任何项目", vm.SelectedText);
        Assert.False(vm.CleanSelectedCommand.CanExecute(null));

        parts[0].IsSelected = true;

        Assert.Contains("已选择 1 项", vm.SelectedText);
        Assert.Contains("2 KB", vm.SelectedText);
        Assert.True(vm.CleanSelectedCommand.CanExecute(null));
    }

    [Fact]
    public async Task Cleaning_selected_parts_confirms_then_cleans_and_rescans()
    {
        int scans = 0, builds = 0, cleans = 0;
        var messages = new List<string>();
        var item = CacheItem();
        var report = new CleanReport { QuarantinedBytes = 2048, FilesQuarantined = 3 };
        var vm = new AgentSpaceViewModel(
            (_, _) =>
            {
                scans++;
                return Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("codex", "Codex", Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3))]);
            },
            (selection, _) =>
            {
                builds++;
                Assert.Equal("Codex", Assert.Single(selection).ToolName);
                return Task.FromResult<IReadOnlyList<ScanItem>>([item]);
            },
            (items, _, _) =>
            {
                cleans++;
                Assert.Same(item, Assert.Single(items));
                return Task.FromResult(report);
            },
            msg => { messages.Add(msg); return true; });
        await vm.RefreshCommand.ExecuteAsync(null);
        vm.Tools[0].Parts[0].IsSelected = true;

        await vm.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Equal(1, builds);
        Assert.Equal(1, cleans);
        Assert.Equal(2, scans);
        var msg = Assert.Single(messages);
        Assert.Contains("2 KB", msg);
        Assert.Contains("隔离区", msg);
        Assert.Contains("2 KB", vm.LastResult);
        Assert.Contains("3 个文件", vm.LastResult);
        Assert.False(vm.Tools[0].Parts[0].IsSelected);
    }

    [Fact]
    public async Task Row_clean_button_cleans_one_part_after_confirmation()
    {
        int builds = 0, cleans = 0;
        var messages = new List<string>();
        var vm = new AgentSpaceViewModel(
            (_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("codex", "Codex", Part("生成的图片", AgentCleanMode.None, 1024))]),
            (_, _) => { builds++; return Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]); },
            (_, _, _) => { cleans++; return Task.FromResult(new CleanReport { QuarantinedBytes = 1024, DirectoriesQuarantined = 1 }); },
            msg => { messages.Add(msg); return true; });
        await vm.RefreshCommand.ExecuteAsync(null);
        var row = vm.Tools[0].Parts[0];
        Assert.False(row.CanSelect);

        await vm.CleanRowCommand.ExecuteAsync(row);

        Assert.Equal(1, builds);
        Assert.Equal(1, cleans);
        var msg = Assert.Single(messages);
        Assert.Contains("Codex · 生成的图片", msg);
        Assert.Contains(@"C:\x\生成的图片", msg);
        Assert.Contains("无法确认", msg);
        Assert.Contains("1 KB", vm.LastResult);
    }

    [Fact]
    public async Task Cancelling_the_confirmation_does_not_clean()
    {
        int cleans = 0;
        var vm = new AgentSpaceViewModel(
            (_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("codex", "Codex", Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3))]),
            (_, _) => Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]),
            (_, _, _) => { cleans++; return Task.FromResult(new CleanReport()); },
            _ => false);
        await vm.RefreshCommand.ExecuteAsync(null);
        vm.Tools[0].Parts[0].IsSelected = true;

        await vm.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Equal(0, cleans);
        Assert.Contains("已取消", vm.Status);
        Assert.Null(vm.LastResult);
    }

    [Fact]
    public async Task Choosing_a_retention_period_saves_it_rescans_and_unlocks_session_logs()
    {
        var settings = new AppSettings();
        var vm = new AgentSpaceViewModel(
            (_, _) =>
            {
                var retention = settings.AgentSessionRetentionDays;
                return Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("claude-code", "Claude Code",
                    Part("会话记录", AgentCleanMode.SessionLogs, 4096, retention > 0 ? 3072 : null, retention > 0 ? 2 : null))]);
            },
            settings: settings);
        await vm.RefreshCommand.ExecuteAsync(null);
        Assert.False(vm.Tools[0].Parts[0].CanSelect);

        vm.SessionRetentionDays = 90;

        Assert.Equal(90, settings.AgentSessionRetentionDays);
        Assert.True(vm.Tools[0].Parts[0].CanSelect);
        Assert.Contains("3 KB", vm.Tools[0].Parts[0].CleanableText);
    }

    [Fact]
    public async Task Failed_scan_reports_the_error_and_keeps_the_page_usable()
    {
        var vm = new AgentSpaceViewModel((_, _) => throw new IOException("scan failed"));

        await vm.RefreshCommand.ExecuteAsync(null);

        Assert.Contains("scan failed", vm.Status);
        Assert.False(vm.HasScanned);
        Assert.True(vm.RefreshCommand.CanExecute(null));
    }

    [Fact]
    public void Real_page_shows_a_clean_button_for_every_part()
    {
        WpfTestHost.Run(() =>
        {
            var vm = new AgentSpaceViewModel((_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>(
                [Tool("codex", "Codex",
                    Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3),
                    Part("生成的图片", AgentCleanMode.None, 1024))]));
            vm.RefreshCommand.Execute(null);
            var page = new AgentSpacePage { DataContext = vm };
            page.Measure(new Size(1200, 900));
            page.Arrange(new Rect(0, 0, 1200, 900));
            page.UpdateLayout();
            WpfTestHost.Drain();

            var cleanButtons = Descendants(page).OfType<Button>().Where(b => Equals(b.Content, "清理")).ToList();
            Assert.Equal(2, cleanButtons.Count);
            Assert.All(cleanButtons, b => Assert.Same(vm.CleanRowCommand, b.Command));
            Assert.All(cleanButtons, b => Assert.Same(Application.Current.FindResource("Brush.Danger"), b.Foreground));
            Assert.Contains(Descendants(page).OfType<ComboBox>(), c => AutomationProperties.GetName(c) == "会话记录保留");
        });
    }

    [Fact]
    public async Task Aborted_clean_is_reported_as_interrupted_and_rescans()
    {
        int scans = 0;
        var report = new CleanReport { QuarantinedBytes = 2048, FilesQuarantined = 3, Aborted = true, AbortReason = "database is locked" };
        var vm = new AgentSpaceViewModel(
            (_, _) =>
            {
                scans++;
                return Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("codex", "Codex", Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3))]);
            },
            (_, _) => Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]),
            (_, _, _) => Task.FromResult(report));
        await vm.RefreshCommand.ExecuteAsync(null);
        vm.Tools[0].Parts[0].IsSelected = true;

        await vm.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Equal(2, scans);
        Assert.Contains("清理中断", vm.Status);
        Assert.Contains("database is locked", vm.Status);
        Assert.Contains("已重新统计", vm.Status);
        Assert.Contains("清理中断", vm.LastResult);
    }

    [Fact]
    public async Task Failed_rescan_after_cleaning_is_not_reported_as_rescanned()
    {
        int scans = 0;
        var vm = new AgentSpaceViewModel(
            (_, _) =>
            {
                if (++scans > 1) throw new IOException("scan failed");
                return Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("codex", "Codex", Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3))]);
            },
            (_, _) => Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]),
            (_, _, _) => Task.FromResult(new CleanReport { QuarantinedBytes = 2048, FilesQuarantined = 3 }));
        await vm.RefreshCommand.ExecuteAsync(null);
        vm.Tools[0].Parts[0].IsSelected = true;

        await vm.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Equal(2, scans);
        Assert.Contains("清理完成", vm.Status);
        Assert.Contains("重新统计失败", vm.Status);
        Assert.DoesNotContain("已重新统计", vm.Status);
    }

    [Fact]
    public async Task Protected_parts_are_shown_but_cannot_be_cleaned()
    {
        int builds = 0;
        var protectedPart = new AgentSpacePart("Playwright 浏览器", @"C:\x\ms-playwright", 4096, 3, DateTime.UtcNow, "Windows 默认位置",
            AgentCleanMode.None, Protected: true);
        var vm = new AgentSpaceViewModel(
            (_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("browser-automation", "浏览器自动化缓存", protectedPart)]),
            (_, _) => { builds++; return Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]); });
        await vm.RefreshCommand.ExecuteAsync(null);
        var row = vm.Tools[0].Parts[0];

        Assert.True(row.IsProtected);
        Assert.False(row.CanClean);
        Assert.False(row.CanSelect);
        Assert.Contains("受保护", row.CleanableText);

        await vm.CleanRowCommand.ExecuteAsync(row);

        Assert.Equal(0, builds);
    }

    [Fact]
    public void Real_page_disables_the_clean_button_for_protected_parts()
    {
        WpfTestHost.Run(() =>
        {
            var protectedPart = new AgentSpacePart("Playwright 浏览器", @"C:\x\ms-playwright", 4096, 3, DateTime.UtcNow, "Windows 默认位置",
                AgentCleanMode.None, Protected: true);
            var vm = new AgentSpaceViewModel((_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>(
                [Tool("browser-automation", "浏览器自动化缓存", protectedPart, Part("Puppeteer 浏览器", AgentCleanMode.WholeDirectory, 1024, 1024, 3))]));
            vm.RefreshCommand.Execute(null);
            var page = new AgentSpacePage { DataContext = vm };
            page.Measure(new Size(1200, 900));
            page.Arrange(new Rect(0, 0, 1200, 900));
            page.UpdateLayout();
            WpfTestHost.Drain();

            var cleanButtons = Descendants(page).OfType<Button>().Where(b => Equals(b.Content, "清理")).ToList();
            Assert.Equal(2, cleanButtons.Count);
            Assert.Equal(new[] { false, true }, cleanButtons.Select(b => b.IsEnabled));
        });
    }

    [Fact]
    public async Task Result_text_separates_skipped_from_absent_files()
    {
        var report = new CleanReport { QuarantinedBytes = 1024, FilesQuarantined = 1, Skipped = 2, AlreadyAbsent = 3 };
        var vm = new AgentSpaceViewModel(
            (_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("codex", "Codex", Part("运行时缓存", AgentCleanMode.WholeDirectory, 2048, 2048, 3))]),
            (_, _) => Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]),
            (_, _, _) => Task.FromResult(report));
        await vm.RefreshCommand.ExecuteAsync(null);
        vm.Tools[0].Parts[0].IsSelected = true;

        await vm.CleanSelectedCommand.ExecuteAsync(null);

        Assert.Contains("跳过 2 个", vm.LastResult);
        Assert.Contains("3 个已不存在", vm.LastResult);
    }

    [Fact]
    public async Task Changing_retention_while_busy_rescans_afterwards()
    {
        int scans = 0;
        var gate = new TaskCompletionSource();
        var settings = new AppSettings();
        var vm = new AgentSpaceViewModel(async (_, _) =>
        {
            scans++;
            if (scans == 2) await gate.Task;
            var retention = settings.AgentSessionRetentionDays;
            return (IReadOnlyList<AgentSpaceTool>)[Tool("claude-code", "Claude Code",
                Part("会话记录", AgentCleanMode.SessionLogs, 4096, retention > 0 ? 3072 : null, retention > 0 ? 2 : null))];
        }, settings: settings);
        await vm.RefreshCommand.ExecuteAsync(null);
        Assert.Equal(1, scans);

        var running = vm.RefreshCommand.ExecuteAsync(null);
        vm.SessionRetentionDays = 30;

        Assert.Equal(30, settings.AgentSessionRetentionDays);
        Assert.Equal(2, scans);
        gate.SetResult();
        await running;

        // 统计结束后按新的保留天数重新统计
        Assert.Equal(3, scans);
        Assert.True(vm.Tools[0].Parts[0].CanSelect);
    }

    [Fact]
    public async Task Session_confirmation_names_the_retention_period()
    {
        var messages = new List<string>();
        var settings = new AppSettings { AgentSessionRetentionDays = 90 };
        var vm = new AgentSpaceViewModel(
            (_, _) => Task.FromResult<IReadOnlyList<AgentSpaceTool>>([Tool("claude-code", "Claude Code", Part("会话记录", AgentCleanMode.SessionLogs, 4096, 3072, 2))]),
            (_, _) => Task.FromResult<IReadOnlyList<ScanItem>>([CacheItem()]),
            (_, _, _) => Task.FromResult(new CleanReport()),
            msg => { messages.Add(msg); return false; },
            settings);
        await vm.RefreshCommand.ExecuteAsync(null);

        await vm.CleanRowCommand.ExecuteAsync(vm.Tools[0].Parts[0]);

        Assert.Contains("超过 90 天", Assert.Single(messages));
    }

    [Fact]
    public void Only_offered_retention_periods_survive_settings_normalization()
    {
        foreach (var days in new[] { 0, 30, 90, 180, 365 })
        {
            var kept = new AppSettings { AgentSessionRetentionDays = days };
            kept.Normalize();
            Assert.Equal(days, kept.AgentSessionRetentionDays);
        }
        foreach (var days in new[] { -5, 60, 5000 })
        {
            var reset = new AppSettings { AgentSessionRetentionDays = days };
            reset.Normalize();
            Assert.Equal(0, reset.AgentSessionRetentionDays);
        }
    }

    private static IEnumerable<DependencyObject> Descendants(DependencyObject parent)
    {
        for (int i = 0; i < VisualTreeHelper.GetChildrenCount(parent); i++)
        {
            var child = VisualTreeHelper.GetChild(parent, i);
            yield return child;
            foreach (var nested in Descendants(child)) yield return nested;
        }
    }
}
