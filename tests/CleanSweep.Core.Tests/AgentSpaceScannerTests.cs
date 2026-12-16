using CleanSweep.Core.Agents;
using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Model;
using CleanSweep.Core.Storage;

namespace CleanSweep.Core.Tests;

/// <summary>AI agent / harness 扫描：统计各工具数据目录的逻辑大小；每一项都能生成清理条目，交给清理引擎执行。</summary>
public sealed class AgentSpaceScannerTests : IDisposable
{
    private readonly TestEnv _env = new();

    public void Dispose() => _env.Dispose();

    private string Profile => _env.Vars["UserProfile"];
    private string AppData => _env.Vars["AppData"];
    private string Local => _env.Vars["LocalAppData"];

    private static AgentSpaceTool Tool(IReadOnlyList<AgentSpaceTool> tools, string id) => tools.Single(t => t.Id == id);
    private static AgentSpacePart Part(AgentSpaceTool tool, string label) => tool.Parts.Single(p => p.Label == label);

    [Fact]
    public void Reports_each_part_size_and_sorts_tools_by_size()
    {
        _env.File(Path.Combine(Profile, ".claude", "projects", "a.jsonl"), new string('x', 100));
        _env.File(Path.Combine(Profile, ".claude", "file-history", "f"), new string('x', 30));
        _env.File(Path.Combine(Profile, ".claude", "settings.json"), "{}");
        _env.File(Path.Combine(Profile, ".codex", "sessions", "s.jsonl"), new string('x', 500));

        var tools = AgentSpaceScanner.Scan(_env.Env, null, default);

        Assert.Equal("codex", tools[0].Id);
        var claude = Tool(tools, "claude-code");
        Assert.Equal(132, claude.SizeBytes);
        Assert.Equal(3, claude.FileCount);
        var sessions = Part(claude, "会话记录");
        Assert.Equal(100, sessions.SizeBytes);
        Assert.Equal(1, sessions.FileCount);
        Assert.Equal(Path.Combine(Profile, ".claude", "projects"), sessions.Path);
        Assert.Contains("历史会话", sessions.Hint!);
        Assert.NotNull(sessions.NewestWriteUtc);
        Assert.Equal(30, Part(claude, "文件修改历史").SizeBytes);
        Assert.Equal(2, Part(claude, "其他").SizeBytes);
        Assert.Equal(500, Tool(tools, "codex").SizeBytes);
    }

    [Fact]
    public void Only_agent_extensions_and_data_count_for_vs_code()
    {
        _env.File(Path.Combine(Profile, ".vscode", "extensions", "openai.chatgpt-1.2.3-win32", "bin", "a.bin"), new string('x', 40));
        _env.File(Path.Combine(Profile, ".vscode", "extensions", "ms-dotnettools.csharp-1.0", "b.bin"), new string('x', 90));
        _env.File(Path.Combine(AppData, "Code", "User", "globalStorage", "github.copilot-chat", "c.db"), new string('x', 20));
        _env.File(Path.Combine(AppData, "Code", "WebStorage", "d.bin"), new string('x', 70));

        var vscode = Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "vscode");

        Assert.Equal(60, vscode.SizeBytes);
        Assert.Equal(2, vscode.Parts.Count);
        Assert.Equal(40, Part(vscode, "扩展 · ChatGPT 扩展").SizeBytes);
        Assert.Equal(20, Part(vscode, "AppData · Copilot Chat 数据").SizeBytes);
        Assert.DoesNotContain(vscode.Parts, p => p.Label.Contains("其他"));
    }

    [Fact]
    public void Junction_targets_are_not_counted_and_missing_tools_are_omitted()
    {
        var outside = _env.Dir("Outside");
        _env.File(Path.Combine(outside, "big.bin"), new string('x', 1000));
        var root = _env.Dir(Path.Combine(Profile, ".continue", "index"));
        _env.File(Path.Combine(root, "small.bin"), new string('x', 10));
        if (!TestEnv.TryCreateJunction(Path.Combine(root, "link"), outside)) return;

        var tools = AgentSpaceScanner.Scan(_env.Env, null, default);

        Assert.Equal(10, Tool(tools, "continue").SizeBytes);
        Assert.DoesNotContain(tools, t => t.Id == "aider");
        Assert.DoesNotContain(tools, t => t.Id == "cursor");
    }

    [Fact]
    public void Wildcard_root_matches_package_directories_by_prefix()
    {
        _env.File(Path.Combine(Local, "Packages", "OpenAI.Codex_2p2nqsd0c76g0", "LocalCache", "a.bin"), new string('x', 64));
        _env.File(Path.Combine(Local, "Packages", "Other.App_123", "b.bin"), new string('x', 64));

        var codex = Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "codex");

        Assert.Equal(64, codex.SizeBytes);
        Assert.Equal("桌面应用数据", Assert.Single(codex.Parts).Label);
    }

    [Fact]
    public void Windows_default_playwright_location_is_listed_but_protected()
    {
        var windows = Path.Combine(Local, "ms-playwright");
        _env.File(Path.Combine(windows, "chromium-1187", "chrome-win", "chrome.exe"), new string('x', 300));
        _env.File(Path.Combine(Profile, ".cache", "ms-playwright", "chromium-1187", "chrome.exe"), new string('x', 50));

        var parts = Tool(AgentSpaceScanner.Scan(_env.Env, null, default, guard: _env.Guard), "browser-automation").Parts;

        // Windows 默认位置：PathGuard 按已安装的运行环境保护，只展示占用
        var standard = parts.Single(p => p.Label == "Playwright 浏览器");
        Assert.Equal(windows, standard.Path);
        Assert.Equal(300, standard.SizeBytes);
        Assert.Equal(AgentCleanMode.None, standard.CleanMode);
        Assert.True(standard.Protected);
        Assert.Empty(AgentSpaceScanner.BuildCleanItems(_env.Guard, [("浏览器自动化缓存", standard)], 0, default));

        // 用户自己指定的位置（~/.cache）不受保护，仍可清理
        var custom = parts.Single(p => p.Label == "Playwright 浏览器（自定义位置）");
        Assert.False(custom.Protected);
        Assert.Equal(AgentCleanMode.WholeDirectory, custom.CleanMode);
        Assert.Single(AgentSpaceScanner.BuildCleanItems(_env.Guard, [("浏览器自动化缓存", custom)], 0, default));
    }

    [Fact]
    public void Cancellation_stops_the_scan()
    {
        Assert.Throws<OperationCanceledException>(() => AgentSpaceScanner.Scan(_env.Env, null, new CancellationToken(true)));
    }

    [Fact]
    public void Session_logs_are_cleanable_only_beyond_the_retention_period()
    {
        var old = _env.File(Path.Combine(Profile, ".claude", "projects", "old.jsonl"), new string('x', 100));
        var fresh = _env.File(Path.Combine(Profile, ".claude", "projects", "fresh.jsonl"), new string('x', 50));
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-200));
        File.SetLastWriteTimeUtc(fresh, DateTime.UtcNow.AddDays(-1));

        var without = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "claude-code"), "会话记录");
        Assert.Equal(AgentCleanMode.SessionLogs, without.CleanMode);
        Assert.Null(without.CleanableBytes);
        Assert.Equal(150, without.SizeBytes);

        var with = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default, sessionRetentionDays: 90), "claude-code"), "会话记录");
        Assert.Equal(100, with.CleanableBytes);
        Assert.Equal(1, with.CleanableFiles);
    }

    [Fact]
    public async Task Clean_items_cover_whole_caches_and_aged_sessions_and_restore_from_quarantine()
    {
        var cache = Path.Combine(Profile, ".cache", "codex-runtimes");
        _env.File(Path.Combine(cache, "rt", "a.bin"), new string('x', 40));
        var old = _env.File(Path.Combine(Profile, ".codex", "sessions", "2025", "old.jsonl"), new string('x', 100));
        var fresh = _env.File(Path.Combine(Profile, ".codex", "sessions", "2026", "fresh.jsonl"), new string('x', 50));
        File.SetLastWriteTimeUtc(old, DateTime.UtcNow.AddDays(-200));
        File.SetLastWriteTimeUtc(fresh, DateTime.UtcNow.AddDays(-1));
        var codex = Tool(AgentSpaceScanner.Scan(_env.Env, null, default, sessionRetentionDays: 90), "codex");

        var items = AgentSpaceScanner.BuildCleanItems(_env.Guard,
            [("Codex", Part(codex, "运行时缓存")), ("Codex", Part(codex, "用户目录 · 会话记录"))], 90, default);

        Assert.Equal(2, items.Count);
        var dirItem = items.Single(i => i.Kind == ItemKind.Directory);
        Assert.Equal(40, dirItem.SizeBytes);
        Assert.NotNull(dirItem.DirectoryFingerprint);
        var sessionItem = items.Single(i => i.Kind == ItemKind.FileSet);
        Assert.Equal(100, sessionItem.SizeBytes);
        Assert.Equal(old, Assert.Single(sessionItem.Files).Path);

        using var db = CleanSweepDb.InMemory();
        var quarantine = new Quarantine(db, null, _ => Path.Combine(_env.Root, "Q"));
        var engine = new CleanEngine(_env.Guard, quarantine, new OperationLog(db), new NullPreActionRunner());
        var report = await engine.CleanAsync(items, null, default);

        Assert.Empty(report.Failures);
        Assert.Equal(140, report.QuarantinedBytes);
        Assert.False(Directory.Exists(cache));
        Assert.False(File.Exists(old));
        Assert.True(File.Exists(fresh));

        foreach (var entry in quarantine.ListActive()) quarantine.Restore(entry.Id);
        Assert.True(File.Exists(Path.Combine(cache, "rt", "a.bin")));
        Assert.True(File.Exists(old));
    }

    [Fact]
    public void Session_logs_without_a_retention_period_clean_the_whole_directory()
    {
        _env.File(Path.Combine(Profile, ".claude", "projects", "old.jsonl"), new string('x', 10));
        var part = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "claude-code"), "会话记录");

        var item = Assert.Single(AgentSpaceScanner.BuildCleanItems(_env.Guard, [("Claude Code", part)], 0, default));

        Assert.Equal(ItemKind.Directory, item.Kind);
        Assert.Equal(10, item.SizeBytes);
    }

    [Fact]
    public void Display_only_parts_are_cleanable_as_whole_items()
    {
        _env.File(Path.Combine(Profile, ".codex", "generated_images", "a.png"), new string('x', 10));
        var part = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "codex"), "用户目录 · 生成的图片");
        Assert.Equal(AgentCleanMode.None, part.CleanMode);

        var item = Assert.Single(AgentSpaceScanner.BuildCleanItems(_env.Guard, [("Codex", part)], 90, default));

        Assert.Equal(ItemKind.Directory, item.Kind);
        Assert.Equal(10, item.SizeBytes);
    }

    [Fact]
    public void Single_file_parts_are_cleaned_as_files()
    {
        var file = _env.File(Path.Combine(Profile, ".claude", "history.jsonl"), new string('x', 12));
        var part = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "claude-code"), "命令历史");

        var item = Assert.Single(AgentSpaceScanner.BuildCleanItems(_env.Guard, [("Claude Code", part)], 0, default));

        Assert.Equal(ItemKind.FileSet, item.Kind);
        Assert.Equal(file, Assert.Single(item.Files).Path);
        Assert.Equal(12, item.SizeBytes);
    }

    [Fact]
    public void Other_part_covers_only_unknown_children()
    {
        _env.File(Path.Combine(Profile, ".claude", "projects", "a.jsonl"), new string('x', 100));
        _env.File(Path.Combine(Profile, ".claude", "settings.json"), "{}");
        _env.File(Path.Combine(Profile, ".claude", "mystery", "x.bin"), new string('x', 50));
        var other = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "claude-code"), "其他");

        var items = AgentSpaceScanner.BuildCleanItems(_env.Guard, [("Claude Code", other)], 0, default);

        Assert.Equal(2, items.Count);
        Assert.DoesNotContain(items, i => i.Path!.Contains("projects"));
        Assert.Contains(items, i => i.Kind == ItemKind.FileSet && i.Files[0].Path.EndsWith("settings.json"));
        Assert.Contains(items, i => i.Kind == ItemKind.Directory && i.Path!.EndsWith("mystery"));
    }

    [Fact]
    public void Other_part_names_its_largest_child()
    {
        _env.File(Path.Combine(Profile, ".claude", "projects", "a.jsonl"), new string('x', 100));
        _env.File(Path.Combine(Profile, ".claude", "settings.json"), "{}");
        _env.File(Path.Combine(Profile, ".claude", "mystery", "deep", "x.bin"), new string('x', 5000));
        _env.File(Path.Combine(Profile, ".claude", "small", "y.bin"), new string('x', 50));
        var other = Part(Tool(AgentSpaceScanner.Scan(_env.Env, null, default), "claude-code"), "其他");

        Assert.Equal(5052, other.SizeBytes);
        Assert.Contains("mystery", other.Hint!);
        Assert.Contains("4.9 KB", other.Hint!);
        Assert.Equal(3, other.Paths!.Count);
    }

    [Fact]
    public void Nested_part_parents_are_not_treated_as_other()
    {
        var root = _env.Dir(Path.Combine(Profile, "Custom"));
        _env.File(Path.Combine(root, "User", "globalStorage", "x", "a.bin"), new string('x', 10));
        _env.File(Path.Combine(root, "User", "other", "b.bin"), new string('x', 20));
        _env.File(Path.Combine(root, "top", "c.bin"), new string('x', 30));
        var spec = new AgentSpaceScanner.RootSpec("UserProfile", "Custom", "根", [new(@"User\globalStorage\x", "已知")]);

        var parts = AgentSpaceScanner.MeasureRoot(root, spec, prefixLabels: false, sessionRetentionDays: 0, default);

        Assert.Equal(2, parts.Count);
        Assert.Equal(10, parts.Single(p => p.Label == "已知").SizeBytes);
        var other = parts.Single(p => p.Label == "其他");
        Assert.Equal(30, other.SizeBytes);
        Assert.Equal(new[] { Path.Combine(root, "top") }, other.Paths!);
    }

    [Fact]
    public void Wildcard_part_lists_every_matched_directory()
    {
        var root = _env.Dir(Path.Combine(Profile, "Ext"));
        _env.File(Path.Combine(root, "vendor.tool-1.0", "a.bin"), new string('x', 10));
        _env.File(Path.Combine(root, "vendor.tool-2.0", "b.bin"), new string('x', 40));
        _env.File(Path.Combine(root, "other.tool-1.0", "c.bin"), new string('x', 5));
        var spec = new AgentSpaceScanner.RootSpec("UserProfile", "Ext", "根", [new("vendor.tool*", "厂商扩展")]);

        var parts = AgentSpaceScanner.MeasureRoot(root, spec, prefixLabels: false, sessionRetentionDays: 0, default);

        var part = parts.Single(p => p.Label == "厂商扩展");
        Assert.Equal(50, part.SizeBytes);
        Assert.Equal(Path.Combine(root, "vendor.tool-2.0"), part.Path);
        Assert.Equal(2, part.Paths!.Count);
        Assert.Equal(5, parts.Single(p => p.Label == "其他").SizeBytes);

        var items = AgentSpaceScanner.BuildCleanItems(_env.Guard, [("Ext", part)], 0, default);

        Assert.Equal(2, items.Count);
        Assert.Equal(50, items.Sum(i => i.SizeBytes));
    }
}
