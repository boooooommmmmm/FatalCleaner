using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Model;
using CleanSweep.Core.Storage;

namespace CleanSweep.Core.Tests;

/// <summary>逐项结果里的字节数：本次已清理多少、还剩多少；已不存在的文件不再让条目留在列表里。</summary>
public sealed class CleanOutcomeBytesTests : IDisposable
{
    private readonly TestEnv _t = new();
    private readonly CleanSweepDb _db = CleanSweepDb.InMemory();
    private readonly CleanEngine _engine;

    public CleanOutcomeBytesTests()
    {
        _engine = new CleanEngine(_t.Guard, new Quarantine(_db, null, _ => Path.Combine(_t.Root, "Q")),
            new OperationLog(_db), new NullPreActionRunner());
    }

    public void Dispose()
    {
        _db.Dispose();
        _t.Dispose();
    }

    private static FileEntry Snapshot(string path)
    {
        var fi = new FileInfo(path);
        return new FileEntry(fi.FullName, fi.Length, fi.LastWriteTimeUtc);
    }

    private static ScanItem FileSet(string root, params FileEntry[] files) => new()
    {
        Id = "i1", ModuleId = "test", Group = "g", DisplayName = "set", Kind = ItemKind.FileSet,
        Path = root, Files = files, SizeBytes = files.Sum(f => f.Size),
    };

    private string CacheRoot() => Path.Combine(_t.Vars["LocalAppData"], "App", "Cache");

    [Fact]
    public async Task Partial_clean_reports_cleaned_and_remaining_bytes_for_the_item()
    {
        var root = CacheRoot();
        var ok = _t.File(Path.Combine(root, "ok.bin"), "aaaa");
        var locked = _t.File(Path.Combine(root, "locked.bin"), "bbbbbb");
        var changed = _t.File(Path.Combine(root, "changed.bin"), "cc");
        var snap = new[] { Snapshot(ok), Snapshot(locked), Snapshot(changed) };
        using var lockHandle = File.Open(locked, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
        File.WriteAllText(changed, "ccccc");
        File.SetLastWriteTimeUtc(changed, snap[2].LastWriteUtc.AddMinutes(1));

        var report = await _engine.CleanAsync(new[] { FileSet(root, snap) }, null, default);

        var outcome = report.Outcomes["i1"];
        Assert.Equal(1, outcome.Succeeded);
        Assert.Equal(4, outcome.CleanedBytes);
        // 占用中的文件按扫描大小计，扫描后变化的文件按当前大小计
        Assert.Equal(11, outcome.RemainingBytes);
        Assert.Equal(2, outcome.RemainingCount);
        Assert.False(outcome.Complete);
        Assert.Contains("i1", report.IncompleteItemIds);
        Assert.False(File.Exists(ok));
        Assert.True(File.Exists(locked));
        Assert.True(File.Exists(changed));
    }

    [Fact]
    public async Task Files_that_no_longer_exist_do_not_keep_the_item_incomplete()
    {
        var root = CacheRoot();
        var gone = _t.File(Path.Combine(root, "gone.bin"), "gone");
        var snap = Snapshot(gone);
        File.Delete(gone);

        var report = await _engine.CleanAsync(new[] { FileSet(root, snap) }, null, default);

        var outcome = report.Outcomes["i1"];
        Assert.Equal(1, outcome.AlreadyAbsent);
        Assert.Equal(0, outcome.Skipped);
        Assert.Equal(0, outcome.RemainingBytes);
        Assert.Equal(0, outcome.RemainingCount);
        Assert.True(outcome.Complete);
        Assert.False(outcome.Untouched);
        Assert.DoesNotContain("i1", report.IncompleteItemIds);
        Assert.Equal(1, report.Skipped);
        Assert.Equal(1, report.AlreadyAbsent);
    }

    [Fact]
    public async Task Item_with_absent_and_locked_files_keeps_only_the_remaining_bytes()
    {
        var root = CacheRoot();
        var gone = _t.File(Path.Combine(root, "gone.bin"), "gone");
        var locked = _t.File(Path.Combine(root, "locked.bin"), "bbbbbb");
        var snap = new[] { Snapshot(gone), Snapshot(locked) };
        File.Delete(gone);
        using var lockHandle = File.Open(locked, FileMode.Open, FileAccess.ReadWrite, FileShare.None);

        var report = await _engine.CleanAsync(new[] { FileSet(root, snap) }, null, default);

        var outcome = report.Outcomes["i1"];
        Assert.Equal(1, outcome.AlreadyAbsent);
        Assert.Equal(1, outcome.Skipped);
        Assert.Equal(0, outcome.CleanedBytes);
        Assert.Equal(6, outcome.RemainingBytes);
        Assert.Equal(1, outcome.RemainingCount);
        Assert.False(outcome.Complete);
    }

    [Fact]
    public async Task File_on_an_unavailable_volume_is_kept_not_treated_as_absent()
    {
        var drive = "ZYXWVUTSRQPONMLKJIHGFEDCBA".First(c => !Directory.Exists(c + ":\\")).ToString();
        var path = drive + @":\cache\gone.bin";
        var item = new ScanItem { Id = "v", ModuleId = "test", Group = "g", DisplayName = "vol", Kind = ItemKind.FileSet,
            Path = drive + @":\cache", Files = [new(path, 10, DateTime.UtcNow)], SizeBytes = 10 };

        var report = await _engine.CleanAsync(new[] { item }, null, default);

        var outcome = report.Outcomes["v"];
        var detail = Assert.Single(report.SkippedDetails);
        Assert.Equal(CleanIssueKind.Changed, detail.Kind);
        Assert.Contains("卷", detail.Reason);
        Assert.Equal(0, outcome.AlreadyAbsent);
        Assert.Equal(10, outcome.RemainingBytes);
        Assert.False(outcome.Complete);
    }

    [Fact]
    public async Task Cancellation_counts_unprocessed_files_as_remaining()
    {
        var root = CacheRoot();
        var a = _t.File(Path.Combine(root, "a.bin"), "aa");
        var b = _t.File(Path.Combine(root, "b.bin"), "b");
        using var cancel = new CancellationTokenSource();
        var progress = new InlineProgress(p => { if (p.Done == 0) cancel.Cancel(); });

        var error = await Assert.ThrowsAsync<CleanCancelledException>(() =>
            _engine.CleanAsync(new[] { FileSet(root, Snapshot(a), Snapshot(b)) }, progress, cancel.Token));

        var outcome = error.Report.Outcomes["i1"];
        Assert.True(outcome.Untouched);
        Assert.Equal(3, outcome.RemainingBytes);
        Assert.Equal(2, outcome.RemainingCount);
        Assert.True(File.Exists(a));
        Assert.True(File.Exists(b));
    }

    [Fact]
    public void Item_with_files_left_after_cancellation_is_not_complete()
    {
        // 取消发生在条目处理中途：已有成功项，但还有文件没处理，条目不能算完成
        Assert.False(new ItemOutcome { Succeeded = 2, RemainingBytes = 300, RemainingCount = 3 }.Complete);
        Assert.True(new ItemOutcome { Succeeded = 2, AlreadyAbsent = 1, CleanedBytes = 200 }.Complete);
    }

    private sealed class InlineProgress(Action<CleanProgress> report) : IProgress<CleanProgress>
    {
        public void Report(CleanProgress value) => report(value);
    }
}
