using CleanSweep.Core.Environment;
using CleanSweep.Core.Model;
using CleanSweep.Core.Safety;

namespace CleanSweep.Core.Agents;

/// <summary>一个部分能否由本程序清理，以及怎么清。</summary>
public enum AgentCleanMode
{
    /// <summary>只展示占用，不提供清理。</summary>
    None,

    /// <summary>整个目录移入隔离区（缓存、日志等可重新生成的内容）。</summary>
    WholeDirectory,

    /// <summary>只清理超过保留天数的 *.jsonl 会话记录文件。</summary>
    SessionLogs,
}

/// <summary>一个工具数据目录里的一个部分（例如"会话记录"）。Protected 为 true 表示它位于受保护的开发依赖 / 运行环境目录，只展示占用。</summary>
public sealed record AgentSpacePart(string Label, string Path, long SizeBytes, int FileCount, DateTime? NewestWriteUtc, string? Hint,
    AgentCleanMode CleanMode = AgentCleanMode.None, long? CleanableBytes = null, int? CleanableFiles = null,
    IReadOnlyList<string>? Paths = null, bool Protected = false);

/// <summary>一个 Agent / Harness 工具的占用汇总。</summary>
public sealed record AgentSpaceTool(string Id, string Name, IReadOnlyList<AgentSpacePart> Parts,
    long SizeBytes, int FileCount, DateTime? NewestWriteUtc);

public sealed record AgentSpaceProgress(string ToolName, int ToolsDone, long BytesFound);

/// <summary>
/// AI agent / harness 空间扫描：按内置目录清单统计各工具数据目录的逻辑大小。
/// 只有明确可重新生成的内容（缓存、日志）和用户设定保留天数后的旧会话记录才标记为可清理；
/// 清理走 CleanEngine（隔离区、路径护栏、执行前复核、占用跳过）。统计不跟随重解析点，读不到的目录跳过。
/// </summary>
public static class AgentSpaceScanner
{
    public const string ModuleId = "agent-space";

    /// <summary>遍历时表示"整棵跳过"的标记：嵌套部分的父目录既不算"其他"，也不清理。</summary>
    private const int Ignored = -2;

    private static readonly EnumerationOptions Options = new()
    {
        IgnoreInaccessible = true,
        AttributesToSkip = FileAttributes.ReparsePoint,
        RecurseSubdirectories = false,
        ReturnSpecialDirectories = false,
    };

    /// <summary>根目录下的一个已知部分；Relative 可含嵌套，末段可以 <c>*</c> 结尾按前缀匹配。</summary>
    internal sealed record PartSpec(string Relative, string Label, string? Hint = null, AgentCleanMode Clean = AgentCleanMode.None);

    /// <summary>一个待统计的根目录。Parts 为空表示整个根目录算作一项。</summary>
    internal sealed record RootSpec(string Base, string Relative, string Label, PartSpec[] Parts,
        string? Hint = null, bool IncludeOther = true, string OtherLabel = "其他", AgentCleanMode Clean = AgentCleanMode.None);

    private sealed record ToolSpec(string Id, string Name, RootSpec[] Roots);

    // 可清理范围只收"删了会自己重新生成"的内容：下载缓存、索引、日志。
    // 会话记录只在用户设定保留天数后才清理；扩展、生成的图片、数据库、配置一律只展示。
    private static readonly ToolSpec[] Catalog =
    [
        new("claude-code", "Claude Code", [
            new("UserProfile", ".claude", "用户目录", [
                new("projects", "会话记录", "每次对话的完整记录，删除后历史会话无法恢复", AgentCleanMode.SessionLogs),
                new("file-history", "文件修改历史", "编辑前的文件副本"),
                new("plugins", "插件"),
                new("shell-snapshots", "Shell 快照"),
                new("todos", "任务列表"),
                new("cache", "缓存"),
                new("backups", "备份"),
                new("skills", "技能"),
                new("history.jsonl", "命令历史"),
            ]),
        ]),
        new("codex", "Codex", [
            new("UserProfile", ".codex", "用户目录", [
                new("sessions", "会话记录", "删除后历史会话无法恢复", AgentCleanMode.SessionLogs),
                new("archived_sessions", "已归档会话", "删除后历史会话无法恢复", AgentCleanMode.SessionLogs),
                new("thread_history_1.sqlite", "线程历史数据库"),
                new("plugins", "插件"),
                new("generated_images", "生成的图片"),
                new("worktrees", "工作树", "项目的工作树副本，删除后需要重新检出"),
                new("log", "日志"),
            ]),
            new("UserProfile", @"\.cache\codex-runtimes", "运行时缓存", [], "可重新下载", Clean: AgentCleanMode.WholeDirectory),
            new("LocalAppData", @"Packages\OpenAI.Codex_*", "桌面应用数据", []),
        ]),
        new("cursor", "Cursor", [
            new("UserProfile", ".cursor", "用户目录", [
                new("extensions", "扩展", "删除后需重新安装"),
                new("projects", "项目数据"),
                new("ai-tracking", "AI 追踪数据"),
                new("plans", "计划"),
            ]),
            new("AppData", "Cursor", "AppData", [
                new("User", "用户数据", "含工作区存储与聊天记录"),
                new(@"User\globalStorage\saoudrizwan.claude-dev", "Cline 数据"),
                new(@"User\globalStorage\rooveterinaryinc.roo-cline", "Roo Code 数据"),
                new("snapshots", "快照"),
                new("CachedData", "缓存数据", "可重新生成", AgentCleanMode.WholeDirectory),
                new("logs", "日志", "可删除", AgentCleanMode.WholeDirectory),
                new("CachedExtensionVSIXs", "扩展安装包缓存", "可重新下载", AgentCleanMode.WholeDirectory),
                new("WebStorage", "Web 存储"),
            ]),
        ]),
        new("vscode", "VS Code（Agent 相关扩展与数据）", [
            new("UserProfile", @"\.vscode\extensions", "扩展", [
                new("openai.chatgpt*", "ChatGPT 扩展", "删除后需重新安装"),
                new("anthropic.claude-code*", "Claude Code 扩展", "删除后需重新安装"),
                new("github.copilot*", "Copilot 扩展", "删除后需重新安装"),
                new("continue.continue*", "Continue 扩展", "删除后需重新安装"),
                new("saoudrizwan.claude-dev*", "Cline 扩展", "删除后需重新安装"),
                new("rooveterinaryinc.roo-cline*", "Roo Code 扩展", "删除后需重新安装"),
            ], IncludeOther: false),
            new("AppData", "Code", "AppData", [
                new(@"User\globalStorage\github.copilot-chat", "Copilot Chat 数据"),
                new(@"User\globalStorage\saoudrizwan.claude-dev", "Cline 数据"),
                new(@"User\globalStorage\rooveterinaryinc.roo-cline", "Roo Code 数据"),
                new(@"User\globalStorage\continue.continue", "Continue 数据"),
                new(@"User\workspaceStorage", "工作区存储", "含聊天会话"),
                new("agent-host", "Agent 宿主"),
            ], IncludeOther: false),
        ]),
        new("continue", "Continue", [
            new("UserProfile", ".continue", "用户目录", [
                new("index", "代码索引", "可重新生成", AgentCleanMode.WholeDirectory),
                new("dev_data", "开发数据"),
                new("logs", "日志", "可删除", AgentCleanMode.WholeDirectory),
                new("sessions", "会话"),
            ]),
        ]),
        new("opencode", "OpenCode", [
            new("UserProfile", @"\.config\opencode", "配置与依赖", []),
            new("UserProfile", @"\.local\share\opencode", "数据", [
                new("bin", "程序"),
                new("snapshot", "快照"),
                new("storage", "会话存储"),
            ]),
            new("UserProfile", @"\.cache\opencode", "缓存", [], "可重新生成", Clean: AgentCleanMode.WholeDirectory),
            new("AppData", "OpenCode", "桌面版数据", []),
        ]),
        new("windsurf", "Windsurf", [
            new("AppData", "Windsurf", "AppData", [
                new("User", "用户数据"),
                new("CachedData", "缓存数据", "可重新生成", AgentCleanMode.WholeDirectory),
                new("logs", "日志", "可删除", AgentCleanMode.WholeDirectory),
            ]),
            new("UserProfile", ".codeium", "用户目录", []),
            new("UserProfile", ".windsurf", "用户目录", []),
        ]),
        new("aider", "Aider", [new("UserProfile", ".aider", "用户目录", [])]),
        new("gemini-cli", "Gemini CLI", [new("UserProfile", ".gemini", "用户目录", [])]),
        new("claude-desktop", "Claude 桌面版", [new("AppData", "Claude", "AppData", [])]),
        new("copilot-cli", "GitHub Copilot CLI", [
            new("UserProfile", ".copilot", "用户目录", [new("logs", "日志", "可删除", AgentCleanMode.WholeDirectory)]),
        ]),
        new("containers", "容器 / WSL 沙箱", [
            new("LocalAppData", "Docker", "Docker 数据", [], "虚拟磁盘，只能用 Docker Desktop 或 wsl 命令清理"),
            new("LocalAppData", "DockerDesktop", "Docker Desktop 数据", [], "虚拟磁盘，只能用 Docker Desktop 或 wsl 命令清理"),
            new("LocalAppData", @"Packages\CanonicalGroupLimited*", "WSL 发行版", [], "虚拟磁盘，只能用 wsl 命令清理"),
        ]),
        new("browser-automation", "浏览器自动化缓存", [
            // Windows 默认位置由 PathGuard 按"已安装的运行环境"保护（DeveloperCachePolicy），这里只展示占用。
            new("LocalAppData", "ms-playwright", "Playwright 浏览器", [], "Windows 默认位置"),
            new("UserProfile", @"\.cache\ms-playwright", "Playwright 浏览器（自定义位置）", [], "可重新下载", Clean: AgentCleanMode.WholeDirectory),
            new("UserProfile", @"\.cache\puppeteer", "Puppeteer 浏览器", [], "可重新下载", Clean: AgentCleanMode.WholeDirectory),
        ]),
        new("huggingface", "Hugging Face 模型缓存", [
            new("UserProfile", @"\.cache\huggingface", "模型缓存", [], "可重新下载", Clean: AgentCleanMode.WholeDirectory),
        ]),
    ];

    /// <param name="sessionRetentionDays">会话记录保留天数；0 表示不按时间清理会话记录。</param>
    /// <param name="guard">路径护栏；给出时，位于受保护开发依赖 / 运行环境目录的部分标记为不可清理。</param>
    public static IReadOnlyList<AgentSpaceTool> Scan(IEnvironmentResolver env, IProgress<AgentSpaceProgress>? progress, CancellationToken ct,
        int sessionRetentionDays = 0, PathGuard? guard = null)
    {
        var tools = new List<AgentSpaceTool>();
        long bytes = 0;
        foreach (var spec in Catalog)
        {
            ct.ThrowIfCancellationRequested();
            var parts = new List<AgentSpacePart>();
            foreach (var root in spec.Roots)
            {
                ct.ThrowIfCancellationRequested();
                foreach (var dir in ResolveRoots(env, root))
                {
                    var measured = MeasureRoot(dir, root, spec.Roots.Length > 1, sessionRetentionDays, ct);
                    if (guard is not null)
                        for (var i = 0; i < measured.Count; i++)
                            if (IsProtected(guard, measured[i])) measured[i] = measured[i] with { Protected = true };
                    parts.AddRange(measured);
                }
            }
            if (parts.Count == 0) continue;
            var ordered = parts.OrderByDescending(p => p.SizeBytes).ToArray();
            var tool = new AgentSpaceTool(spec.Id, spec.Name, ordered, ordered.Sum(p => p.SizeBytes),
                ordered.Sum(p => p.FileCount), Newest(ordered.Select(p => p.NewestWriteUtc)));
            tools.Add(tool);
            bytes += tool.SizeBytes;
            progress?.Report(new AgentSpaceProgress(spec.Name, tools.Count, bytes));
        }
        return tools.OrderByDescending(t => t.SizeBytes).ToArray();
    }

    /// <summary>部分是否落在 PathGuard 保护的开发依赖 / 运行环境目录里（含通配部分的所有匹配位置）。</summary>
    private static bool IsProtected(PathGuard guard, AgentSpacePart part) =>
        guard.IsDeveloperDataProtected(part.Path) || (part.Paths?.Any(guard.IsDeveloperDataProtected) == true);

    /// <summary>
    /// 为选中的部分生成清理条目，交给 CleanEngine 执行（执行前会再次核对路径、指纹与文件状态）：
    /// 会话记录在设了保留天数时只取超过天数的 *.jsonl；其余整项清理——目录整体移入隔离区，单个文件按文件处理；
    /// "其他"只取不属于任何已知部分的直接子项，不会连带已知部分。受保护的部分不生成条目。
    /// </summary>
    public static IReadOnlyList<ScanItem> BuildCleanItems(PathGuard guard, IReadOnlyList<(string ToolName, AgentSpacePart Part)> selection,
        int sessionRetentionDays, CancellationToken ct)
    {
        var items = new List<ScanItem>();
        foreach (var (tool, part) in selection)
        {
            ct.ThrowIfCancellationRequested();
            if (part.Protected) continue;
            if (part.CleanMode == AgentCleanMode.SessionLogs && sessionRetentionDays > 0)
            {
                var cutoff = DateTime.UtcNow.AddDays(-sessionRetentionDays);
                var files = guard.EnumerateFiles(part.Path, "*.jsonl", recurse: true, ct).Where(f => f.LastWriteUtc < cutoff).ToList();
                if (files.Count == 0) continue;
                items.Add(new ScanItem
                {
                    Id = MakeId(part.Path), ModuleId = ModuleId, Group = tool,
                    DisplayName = $"{part.Label}（{sessionRetentionDays} 天前）",
                    Kind = ItemKind.FileSet, Path = part.Path, Files = files, SizeBytes = files.Sum(f => f.Size),
                    Risk = RiskLevel.Confirm, Description = "删除后历史会话无法恢复",
                    LastWriteUtc = files.Max(f => f.LastWriteUtc),
                });
                continue;
            }

            foreach (var target in part.Paths ?? new[] { part.Path })
            {
                ct.ThrowIfCancellationRequested();
                AddWholeItem(items, tool, part, target, guard, ct);
            }
        }
        return items;
    }

    private static void AddWholeItem(List<ScanItem> items, string tool, AgentSpacePart part, string path, PathGuard guard, CancellationToken ct)
    {
        FileAttributes attr;
        try
        {
            if (!File.Exists(path) && !Directory.Exists(path)) return;
            attr = File.GetAttributes(path);
        }
        catch (Exception) { return; }
        if (PathGuard.IsReparsePoint(attr)) return;

        if ((attr & FileAttributes.Directory) != 0)
        {
            try { if (!Directory.EnumerateFileSystemEntries(path).Any()) return; }
            catch (Exception) { return; }
            var (size, count, last, fingerprint) = guard.FingerprintDirectory(path, ct);
            items.Add(new ScanItem
            {
                Id = MakeId(path), ModuleId = ModuleId, Group = tool, DisplayName = part.Label,
                Kind = ItemKind.Directory, Path = path, SizeBytes = size, Risk = RiskLevel.Confirm,
                Description = part.Hint ?? "", LastWriteUtc = last,
                DirectoryFingerprint = fingerprint, DirectoryFileCount = count,
            });
            return;
        }

        long length;
        DateTime write;
        try { var fi = new FileInfo(path); length = fi.Length; write = fi.LastWriteTimeUtc; }
        catch (Exception) { return; }
        items.Add(new ScanItem
        {
            Id = MakeId(path), ModuleId = ModuleId, Group = tool, DisplayName = part.Label,
            Kind = ItemKind.FileSet, Path = Path.GetDirectoryName(path), Files = [new(path, length, write)],
            SizeBytes = length, Risk = RiskLevel.Confirm, Description = part.Hint ?? "", LastWriteUtc = write,
        });
    }

    private static string MakeId(string path) => ModuleId + "|" + path.ToLowerInvariant();

    private static DateTime? Newest(IEnumerable<DateTime?> values)
    {
        DateTime? newest = null;
        foreach (var v in values) if (v is { } t && (newest is null || t > newest)) newest = t;
        return newest;
    }

    private static IEnumerable<string> ResolveRoots(IEnvironmentResolver env, RootSpec root)
    {
        if (!env.Variables.TryGetValue(root.Base, out var basePath) || string.IsNullOrWhiteSpace(basePath)) yield break;
        // 开头不能带分隔符：Path.Combine 会把 "\x" 当成已带根的路径，丢掉前面的用户目录
        var relative = root.Relative.TrimStart('\\', '/');
        var star = relative.IndexOf('*');
        if (star < 0)
        {
            var full = Path.Combine(basePath, relative);
            if (IsUsableDirectory(full)) yield return full;
            yield break;
        }

        // 通配只允许出现在最后一段，例如 Packages\OpenAI.Codex_*
        var slash = relative.LastIndexOf('\\');
        if (slash < 0 || relative.IndexOf('\\', star) >= 0) yield break;
        var parent = Path.Combine(basePath, relative[..slash]);
        var prefix = relative[(slash + 1)..].TrimEnd('*');
        IEnumerable<string> children;
        try { children = Directory.EnumerateDirectories(parent); }
        catch (Exception) { yield break; }
        foreach (var child in children.OrderBy(c => c, StringComparer.OrdinalIgnoreCase))
        {
            if (!Path.GetFileName(child).StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) continue;
            if (IsUsableDirectory(child)) yield return child;
        }
    }

    private static bool IsUsableDirectory(string path)
    {
        try { return Directory.Exists(path) && !PathGuard.IsReparsePoint(path); }
        catch { return false; }
    }

    private sealed class Tally
    {
        public long Bytes;
        public int Files;
        public DateTime? Newest;
        public long OldSessionBytes;
        public int OldSessionFiles;
        private readonly Dictionary<string, long> _byAnchor = new(StringComparer.OrdinalIgnoreCase);

        public void Add(string anchor, long size, DateTime writeUtc, DateTime limit, bool oldSession)
        {
            Bytes += size;
            Files++;
            if (oldSession)
            {
                OldSessionBytes += size;
                OldSessionFiles++;
            }
            // 时间戳异常（未来日期）不参与"最近写入"
            if (writeUtc <= limit && (Newest is null || writeUtc > Newest)) Newest = writeUtc;
            _byAnchor[anchor] = _byAnchor.GetValueOrDefault(anchor) + size;
        }

        /// <summary>占用最大的那个匹配位置，用作"打开位置"的目标。</summary>
        public string? TopAnchor() => _byAnchor.Count == 0 ? null : _byAnchor.OrderByDescending(kv => kv.Value).First().Key;

        /// <summary>某个归属位置累计的字节数。</summary>
        public long BytesOf(string anchor) => _byAnchor.GetValueOrDefault(anchor);

        /// <summary>全部匹配位置（按占用从大到小），清理时逐个处理。</summary>
        public IReadOnlyList<string> Anchors() => _byAnchor.OrderByDescending(kv => kv.Value).Select(kv => kv.Key).ToArray();
    }

    internal static List<AgentSpacePart> MeasureRoot(string root, RootSpec spec, bool prefixLabels, int sessionRetentionDays, CancellationToken ct)
    {
        var whole = spec.Parts.Length == 0;
        var tallies = spec.Parts.Select(_ => new Tally()).ToArray();
        var other = new Tally();
        var limit = DateTime.UtcNow.AddDays(1);
        var cutoff = sessionRetentionDays > 0 ? DateTime.UtcNow.AddDays(-sessionRetentionDays) : (DateTime?)null;
        var stack = new Stack<(string Dir, int Part, string Anchor)>();
        stack.Push((root, -1, root));
        var otherPaths = new List<string>();

        while (stack.Count > 0)
        {
            ct.ThrowIfCancellationRequested();
            var (dir, inherited, inheritedAnchor) = stack.Pop();
            IEnumerable<FileSystemInfo> entries;
            try { entries = new DirectoryInfo(dir).EnumerateFileSystemInfos("*", Options); }
            catch (Exception) { continue; } // 读不到的目录跳过，不当作不存在

            foreach (var entry in entries)
            {
                var part = MatchPart(spec.Parts, root, entry.FullName);
                string anchor;
                if (part >= 0)
                {
                    anchor = part != inherited ? entry.FullName : inheritedAnchor;
                }
                else if (inherited == Ignored)
                {
                    part = Ignored;
                    anchor = inheritedAnchor;
                }
                else
                {
                    part = inherited;
                    anchor = inheritedAnchor;
                    if (part < 0 && string.Equals(dir, root, StringComparison.OrdinalIgnoreCase))
                    {
                        // 根目录下不属于任何已知部分的直接子项：单独记下来，清理"其他"时只动这些。
                        // 嵌套部分的父目录（已知部分是 User\globalStorage\x 时的 User）整棵跳过：
                        // 既不算"其他"，清理时也不会连带删掉里面的已知部分。
                        if (IsPartPrefix(spec.Parts, entry.Name)) part = Ignored;
                        else otherPaths.Add(entry.FullName);
                    }
                }

                if (entry is DirectoryInfo sub)
                {
                    // "其他"按根目录下的直接子项归属：根目录这一层用自己的路径，更深的层沿用上层
                    var childAnchor = part < 0 && part != Ignored && string.Equals(dir, root, StringComparison.OrdinalIgnoreCase)
                        ? sub.FullName : anchor;
                    stack.Push((sub.FullName, part, childAnchor));
                    continue;
                }

                long size;
                DateTime write;
                try { var file = (FileInfo)entry; size = file.Length; write = file.LastWriteTimeUtc; }
                catch (Exception) { continue; }

                var mode = part >= 0 ? spec.Parts[part].Clean : whole ? spec.Clean : AgentCleanMode.None;
                var oldSession = mode == AgentCleanMode.SessionLogs && cutoff is { } c && write < c
                                 && entry.Name.EndsWith(".jsonl", StringComparison.OrdinalIgnoreCase);
                var tally = part >= 0 ? tallies[part] : part == Ignored ? null : whole || spec.IncludeOther ? other : null;
                tally?.Add(anchor, size, write, limit, oldSession);
            }
        }

        var result = new List<AgentSpacePart>();
        string Name(string label) => prefixLabels && !whole ? $"{spec.Label} · {label}" : label;
        for (int i = 0; i < spec.Parts.Length; i++)
        {
            var tally = tallies[i];
            if (tally.Files == 0) continue;
            var partSpec = spec.Parts[i];
            var path = partSpec.Relative.Contains('*') ? tally.TopAnchor() : Path.Combine(root, partSpec.Relative);
            if (path is null) continue;
            result.Add(new AgentSpacePart(Name(partSpec.Label), path, tally.Bytes, tally.Files, tally.Newest, partSpec.Hint,
                partSpec.Clean, CleanableBytes(partSpec.Clean, tally, cutoff), CleanableFiles(partSpec.Clean, tally, cutoff),
                partSpec.Relative.Contains('*') ? tally.Anchors() : null));
        }
        if (other.Files > 0)
        {
            var (label, hint) = whole ? (spec.Label, spec.Hint) : (spec.OtherLabel, null);
            var mode = whole ? spec.Clean : AgentCleanMode.None;
            // "其他"只给一个总大小，看不出是谁占的：标出占用最大的那个直接子项
            if (!whole && other.TopAnchor() is { } top && !string.Equals(top, root, StringComparison.OrdinalIgnoreCase))
                hint = $"其中 {Path.GetFileName(top)} 最大（{DescribeSize(other.BytesOf(top))}）";
            result.Add(new AgentSpacePart(Name(label), root, other.Bytes, other.Files, other.Newest, hint,
                mode, CleanableBytes(mode, other, cutoff), CleanableFiles(mode, other, cutoff), whole ? null : otherPaths));
        }
        return result;
    }

    private static string DescribeSize(long bytes) => bytes switch
    {
        >= 1L << 30 => $"{bytes / (double)(1L << 30):0.0} GB",
        >= 1L << 20 => $"{bytes / (double)(1L << 20):0.0} MB",
        _ => $"{bytes / 1024.0:0.0} KB",
    };

    private static long? CleanableBytes(AgentCleanMode mode, Tally tally, DateTime? cutoff) => mode switch
    {
        AgentCleanMode.WholeDirectory => tally.Bytes,
        AgentCleanMode.SessionLogs when cutoff is not null => tally.OldSessionBytes,
        _ => null,
    };

    private static int? CleanableFiles(AgentCleanMode mode, Tally tally, DateTime? cutoff) => mode switch
    {
        AgentCleanMode.WholeDirectory => tally.Files,
        AgentCleanMode.SessionLogs when cutoff is not null => tally.OldSessionFiles,
        _ => null,
    };

    /// <summary>根目录下的直接子项是否是某个嵌套部分的父级。</summary>
    private static bool IsPartPrefix(PartSpec[] parts, string name)
    {
        foreach (var part in parts)
        {
            var segments = part.Relative.Split('\\');
            if (segments.Length > 1 && SegmentMatches(segments[0], name)) return true;
        }
        return false;
    }

    /// <summary>返回最具体的那个匹配部分；都不匹配返回 -1。</summary>
    private static int MatchPart(PartSpec[] parts, string root, string fullPath)
    {
        if (parts.Length == 0 || !fullPath.StartsWith(root, StringComparison.OrdinalIgnoreCase)) return -1;
        var relative = fullPath[root.Length..].TrimStart('\\');
        if (relative.Length == 0) return -1;
        var segments = relative.Split('\\');
        var best = -1;
        var bestDepth = 0;
        for (int i = 0; i < parts.Length; i++)
        {
            var pattern = parts[i].Relative.Split('\\');
            if (pattern.Length <= bestDepth || pattern.Length > segments.Length) continue;
            var matches = true;
            for (int s = 0; s < pattern.Length; s++)
            {
                if (SegmentMatches(pattern[s], segments[s])) continue;
                matches = false;
                break;
            }
            if (!matches) continue;
            best = i;
            bestDepth = pattern.Length;
        }
        return best;
    }

    private static bool SegmentMatches(string pattern, string segment) =>
        pattern.EndsWith('*') ? segment.StartsWith(pattern[..^1], StringComparison.OrdinalIgnoreCase)
                              : string.Equals(pattern, segment, StringComparison.OrdinalIgnoreCase);
}
