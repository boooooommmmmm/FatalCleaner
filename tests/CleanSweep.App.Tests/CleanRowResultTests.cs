using CleanSweep.App.ViewModels;
using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Model;

namespace CleanSweep.App.Tests;

/// <summary>清理后保留的行：显示实际剩余占用，并用黄色提醒说明已清理多少、还剩多少。</summary>
public sealed class CleanRowResultTests
{
    private static ScanItem FileSet(string id, long size, int files) => new()
    {
        Id = id, ModuleId = "test", Group = "test", DisplayName = id, Kind = ItemKind.FileSet,
        Path = @"C:\cache\" + id, SizeBytes = size,
        Files = Enumerable.Range(0, files).Select(i => new FileEntry($@"C:\cache\{id}\f{i}.tmp", size / files, DateTime.UtcNow)).ToArray(),
    };

    [Fact]
    public void Kept_row_shows_remaining_size_and_a_warning_with_what_was_cleaned()
    {
        var row = new ScanItemViewModel(FileSet("temp", 12_000_000_000, 93301));
        Assert.Equal(12_000_000_000, row.SizeBytes);
        Assert.False(row.HasCleanNote);

        row.ApplyCleanResult(new CleanRowResult(true, false, 12_000_000_000 - 15, 15, 3, "无法打开源对象：Access is denied ×3", false));

        Assert.Equal(15, row.SizeBytes);
        Assert.Equal("15 B", row.SizeText);
        Assert.StartsWith("3 个文件", row.Detail);
        Assert.True(row.HasCleanNote);
        Assert.Contains("本次已清理", row.CleanNoteText);
        Assert.Contains("剩余 15 B", row.CleanNoteText);
        Assert.Contains("3 个文件", row.CleanNoteText);
        Assert.Contains("Access is denied", row.CleanNoteText);
        Assert.Equal("无法打开源对象：Access is denied ×3", row.CleanNoteDetail);
    }

    [Fact]
    public void Unprocessed_completed_and_service_rows_behave_as_designed()
    {
        var untouched = new ScanItemViewModel(FileSet("a", 500, 5));
        untouched.ApplyCleanResult(CleanRowResult.NotProcessed);
        Assert.Equal(500, untouched.SizeBytes);
        Assert.StartsWith("5 个文件", untouched.Detail);
        Assert.False(untouched.HasCleanNote);

        var done = new ScanItemViewModel(FileSet("b", 500, 5));
        done.ApplyCleanResult(new CleanRowResult(true, true, 500, 0, 0, null, false));
        Assert.Equal(0, done.SizeBytes);
        Assert.False(done.HasCleanNote);

        // 提权服务只返回逐项成败：保留扫描时的大小，提醒重新扫描
        var service = new ScanItemViewModel(FileSet("c", 500, 5));
        service.ApplyCleanResult(CleanRowResult.ServiceIncomplete);
        Assert.Equal(500, service.SizeBytes);
        Assert.True(service.HasCleanNote);
        Assert.Contains("重新扫描", service.CleanNoteText);

        var cancelled = new ScanItemViewModel(FileSet("d", 500, 5));
        cancelled.ApplyCleanResult(new CleanRowResult(true, false, 200, 300, 3, null, true));
        Assert.Equal(300, cancelled.SizeBytes);
        Assert.Contains("清理已取消", cancelled.CleanNoteText);
    }

    [Fact]
    public void Group_totals_refresh_when_a_row_reports_its_remaining_size()
    {
        var kept = new ScanItemViewModel(FileSet("kept", 800, 8));
        var other = new ScanItemViewModel(FileSet("other", 200, 2));
        var group = new ScanGroupViewModel("test", [kept, other]);
        var changes = new List<string?>();
        group.PropertyChanged += (_, e) => changes.Add(e.PropertyName);

        kept.ApplyCleanResult(new CleanRowResult(true, false, 700, 100, 1, "正在被其他程序使用，这次跳过", false));

        Assert.Equal(300, group.TotalBytes);
        Assert.Contains(nameof(ScanGroupViewModel.TotalText), changes);
        Assert.Contains(nameof(ScanGroupViewModel.SelectedText), changes);
    }

    [Fact]
    public void Page_removes_completed_rows_and_keeps_incomplete_rows_with_remaining_size()
    {
        var done = new ScanItemViewModel(FileSet("done", 400, 4));
        var kept = new ScanItemViewModel(FileSet("kept", 900, 9)) { IsSelected = true };
        var untouched = new ScanItemViewModel(FileSet("untouched", 100, 1)) { IsSelected = true };
        var page = new CleanPageViewModel(null!, "test", "", () => []);
        page.Groups.Add(new ScanGroupViewModel("test", [done, kept, untouched]));

        page.ApplyCleanResults([done, kept, untouched], new Dictionary<ScanItemViewModel, CleanRowResult>
        {
            [done] = new(true, true, 400, 0, 0, null, false),
            [kept] = new(true, false, 850, 50, 2, "正在被其他程序使用，这次跳过 ×2", false),
            [untouched] = CleanRowResult.NotProcessed,
        });

        var rows = Assert.Single(page.Groups).Items;
        Assert.Equal(2, rows.Count);
        Assert.DoesNotContain(done, rows);
        Assert.Equal(50, kept.SizeBytes);
        Assert.True(kept.HasCleanNote);
        Assert.False(kept.IsSelected);
        Assert.Equal(100, untouched.SizeBytes);
        Assert.False(untouched.HasCleanNote);
        Assert.False(untouched.IsSelected);
    }

    [Fact]
    public void Kept_row_with_nothing_cleaned_does_not_claim_a_cleanup()
    {
        var row = new ScanItemViewModel(FileSet("temp", 900, 9));
        row.ApplyCleanResult(new CleanRowResult(true, false, 0, 900, 9, "前置动作失败", false));

        Assert.Equal(900, row.SizeBytes);
        Assert.StartsWith("本次未能清理", row.CleanNoteText);
        Assert.DoesNotContain("已清理 0", row.CleanNoteText);
        Assert.Contains("前置动作失败", row.CleanNoteText);
    }

    [Fact]
    public void Service_rows_are_untouched_when_the_service_never_ran()
    {
        var vm = new ScanItemViewModel(FileSet("svc", 500, 5));
        var report = new CleanReport();
        var none = new Dictionary<string, string>();

        // 本地清理被取消时提权服务不会执行：这些行按"未处理"保留，不能说成"由提权服务处理，未完全清理"
        Assert.Same(CleanRowResult.NotProcessed,
            CleanPageViewModel.RowResult(vm, report, [vm], serviceAttempted: false, new Dictionary<string, bool>(), none));
        Assert.Same(CleanRowResult.ServiceDone,
            CleanPageViewModel.RowResult(vm, report, [vm], serviceAttempted: true, new Dictionary<string, bool> { ["svc"] = true }, none));
        Assert.Same(CleanRowResult.ServiceIncomplete,
            CleanPageViewModel.RowResult(vm, report, [vm], serviceAttempted: true, new Dictionary<string, bool>(), none));
    }
}
