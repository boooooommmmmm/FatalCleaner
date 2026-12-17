using CleanSweep.Core.Model;
using CleanSweep.Core.Rules;
using CleanSweep.Core.Scanning;
using CleanSweep.Core.Settings;

namespace CleanSweep.Core.Tests;

/// <summary>
/// 第一批办公应用缓存规则（飞书 Chromium 缓存与日志、腾讯会议日志、微信 4.x 日志）：
/// 内置规则的目标与检测条件逐条钉住，新增或改动目标必须显式改测试；样例命中，反例（离线缓存、登录态、用户数据、
/// 程序本体、第二批范围、日志目录里的配置与索引文件、目录联接）不命中。
/// </summary>
public sealed class OfficeAppCacheRuleTests : IDisposable
{
    private static readonly string[] FeishuTargets =
    {
        @"%AppData%\LarkShell\aha\users\*\profile_main\Cache",
        @"%AppData%\LarkShell\aha\users\*\profile_main\Code Cache",
        @"%AppData%\LarkShell\aha\users\*\profile_main\GPUCache",
        @"%AppData%\LarkShell\aha\users\*\profile_explorer\Cache",
        @"%AppData%\LarkShell\aha\users\*\profile_explorer\Code Cache",
        @"%AppData%\LarkShell\aha\users\*\profile_explorer\GPUCache",
        @"%AppData%\LarkShell\CodeCache",
        @"%AppData%\LarkShell\GrShaderCache",
        @"%AppData%\LarkShell\sdk_storage\log",
    };

    private static readonly string[] WeChatTargets =
    {
        @"%UserProfile%\Documents\WeChat Files\*\FileStorage\Cache",
        @"%UserProfile%\Documents\WeChat Files\*\FileStorage\Temp",
        @"%AppData%\Tencent\xwechat\log",
    };

    private static readonly string[] WeMeetTargets = { @"%AppData%\Tencent\WeMeet\Global\Logs" };

    private static readonly string[] FeishuDetect = { @"HKCU\Software\Feishu", @"%LocalAppData%\Feishu\Feishu.exe" };

    private static readonly string[] WeChatDetect =
    {
        @"HKCU\Software\Tencent\WeChat",
        @"HKCU\Software\Tencent\Weixin",
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\Weixin",
    };

    private static readonly string[] WeMeetDetect =
    {
        @"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\WeMeet",
        @"HKCU\Software\Microsoft\Windows\CurrentVersion\Uninstall\WeMeet",
    };

    private readonly TestEnv _t = new();

    public void Dispose() => _t.Dispose();

    private static string BundledDir(string kind) => Path.Combine(AppContext.BaseDirectory, kind);

    private CleanRule Bundled(string id)
    {
        var r = new RuleLoader(_t.Guard).LoadDirectory(BundledDir("rules"));
        Assert.Empty(r.Rejected);
        return Assert.Single(r.Rules, x => x.Id == id);
    }

    /// <summary>扫描时去掉检测条件：这些应用在测试机上不一定安装，检测条件由结构测试钉住。</summary>
    private async Task<IReadOnlyList<ScanItem>> ScanAsync(params string[] ids)
    {
        var rules = ids.Select(id => Bundled(id) with { Detect = null }).ToList();
        return await ScanRulesAsync(rules);
    }

    private async Task<IReadOnlyList<ScanItem>> ScanRulesAsync(IReadOnlyList<CleanRule> rules)
    {
        var ctx = new ScanContext { Env = _t.Env, Guard = _t.Guard, Whitelist = new Whitelist(), Rules = rules };
        return await RuleScanner.AppCache().ScanAsync(ctx, null, default);
    }

    /// <summary>反例：条目的任何路径（相对临时根）都不得提到这些词。</summary>
    private void AssertNoPathMentions(IEnumerable<ScanItem> items, params string[] forbidden)
    {
        foreach (var word in forbidden)
            Assert.DoesNotContain(items, i => Mentions(i.Path, word) || i.Files?.Any(f => Mentions(f.Path, word)) == true);
    }

    private bool Mentions(string? path, string word)
    {
        if (path is null) return false;
        var relative = Path.GetRelativePath(_t.Root, path);
        // 路径不在临时根以内时按"提到"处理：既不会因为前缀切片切错而漏判，也说明扫描列出了测试目录之外的东西
        if (Path.IsPathRooted(relative) || relative.StartsWith("..", StringComparison.Ordinal)) return true;
        return relative.Contains(word, StringComparison.OrdinalIgnoreCase);
    }

    private void Aged(params string[] paths)
    {
        foreach (var p in paths) System.IO.File.SetLastWriteTimeUtc(p, DateTime.UtcNow.AddDays(-30));
    }

    /// <summary>目标路径与检测条件必须与审阅过的清单完全一致（忽略大小写与顺序）。</summary>
    private CleanRule AssertPinned(string id, string[] targets, string[] detect)
    {
        var rule = Bundled(id);
        Assert.Equal("app", rule.Category);
        Assert.Equal(
            targets.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray(),
            rule.Targets.Select(t => t.RawPath!).OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray(),
            StringComparer.OrdinalIgnoreCase);
        Assert.Equal(
            detect.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray(),
            rule.Detect!.AnyOf!.Select(c => c.Registry ?? c.File ?? c.Directory ?? "").OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray(),
            StringComparer.OrdinalIgnoreCase);
        Assert.Null(rule.Detect!.AllOf);
        Assert.All(rule.Targets, t =>
        {
            Assert.Equal(RuleWhen.Installed, t.When);
            Assert.Equal(TargetKind.Files, t.Kind);
            Assert.True(t.Recurse);
            Assert.False(string.IsNullOrEmpty(t.Pattern));
            Assert.Empty(t.PreActions);
            Assert.Empty(t.Exclude);
        });
        return rule;
    }

    [Fact]
    public void Bundled_rules_are_pinned_to_the_reviewed_targets_and_detect_conditions()
    {
        var feishu = AssertPinned("bytedance.feishu", FeishuTargets, FeishuDetect);
        var wechat = AssertPinned("tencent.wechat", WeChatTargets, WeChatDetect);
        var wemeet = AssertPinned("tencent.wemeet", WeMeetTargets, WeMeetDetect);

        // 飞书：只有日志是 confirm，其余缓存是 safe；日志只删日志文件本身
        Assert.All(feishu.Targets, t => Assert.Equal(t.RawPath!.EndsWith(@"\log", StringComparison.OrdinalIgnoreCase) ? RiskLevel.Confirm : RiskLevel.Safe, t.Risk));
        // 非日志目标按 "*" 匹配整个目录（真实文件在子目录里），日志目标只匹配各自的日志扩展名
        Assert.All(feishu.Targets.Concat(wechat.Targets).Where(t => !t.RawPath!.EndsWith(@"\log", StringComparison.OrdinalIgnoreCase)), t => Assert.Equal("*", t.Pattern));
        var feishuLog = Assert.Single(feishu.Targets, t => string.Equals(t.RawPath, @"%AppData%\LarkShell\sdk_storage\log", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(7, feishuLog.MinAgeDays);
        Assert.Equal("*.alaudalog;*.log", feishuLog.Pattern);

        var xlog = Assert.Single(wechat.Targets, t => string.Equals(t.RawPath, @"%AppData%\Tencent\xwechat\log", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(RiskLevel.Confirm, xlog.Risk);
        Assert.Equal(7, xlog.MinAgeDays);
        Assert.Equal("*.xlog", xlog.Pattern);

        var logs = Assert.Single(wemeet.Targets);
        Assert.Equal(RiskLevel.Confirm, logs.Risk);
        Assert.Equal(7, logs.MinAgeDays);
        Assert.Equal("*.log;*.xlog", logs.Pattern);
    }

    [Fact]
    public async Task Feishu_scan_hits_caches_and_aged_logs_but_not_offline_login_or_program_data()
    {
        var shell = Path.Combine(_t.Vars["AppData"], "LarkShell");
        var users = Path.Combine(shell, "aha", "users");
        var user = Path.Combine(users, "22dbff558d616bbd3c07d365a53dc945");
        foreach (var profile in new[] { "profile_main", "profile_explorer" })
            foreach (var cache in new[] { "Cache", "Code Cache", "GPUCache" })
            {
                _t.File(Path.Combine(user, profile, cache, "a.bin"), "aaaa");
                // 真实布局里 Cache 下是 Cache_Data、Code Cache 下是 js：子目录里的文件也必须列出
                _t.File(Path.Combine(user, profile, cache, "sub", "b.bin"), "bbbb");
            }
        // 第二个账号只命中它有的那个缓存
        _t.File(Path.Combine(users, "second", "profile_main", "Cache", "a.bin"), "aaaa");

        // 反例：离线缓存、登录态、会话与 Cookie、本地数据库、其他分区、未知目录
        _t.File(Path.Combine(user, "profile_explorer", "Service Worker", "CacheStorage", "offline.bin"), "offline");
        foreach (var profile in new[] { "profile_main", "profile_explorer" })
        {
            _t.File(Path.Combine(user, profile, "Local Storage", "leveldb", "login"), "login");
            _t.File(Path.Combine(user, profile, "IndexedDB", "state"), "state");
            _t.File(Path.Combine(user, profile, "Session Storage", "s"), "session");
            _t.File(Path.Combine(user, profile, "WebStorage", "w"), "web");
        }
        _t.File(Path.Combine(user, "profile_explorer", "Network", "Cookies"), "cookie");
        _t.File(Path.Combine(user, "PartitionsV2", "p1", "Cache", "c.bin"), "cccc");
        _t.File(Path.Combine(user, "doubao", "sandbox_envs_dir", "env.bin"), "env");
        foreach (var name in new[] { "AllDownloadHistory", "fgs", "morpheus", "security_center", "trust_layer" })
            _t.File(Path.Combine(user, name, "x.bin"), "xxxx");
        _t.File(Path.Combine(shell, "CodeCache", "s.bin"), "ss");
        // 外层 CodeCache 的文件在版本号子目录里
        _t.File(Path.Combine(shell, "CodeCache", "14.7.173.28", "v.bin"), "vv");
        _t.File(Path.Combine(shell, "GrShaderCache", "s.bin"), "ss");
        // 反例：默认配置目录、运行时、小组件程序、视频缓存、资源、设置、水印
        _t.File(Path.Combine(shell, "Default", "d.bin"), "dddd");
        _t.File(Path.Combine(shell, "sandbox_runtime", "bases", "node.exe"), "node");
        _t.File(Path.Combine(shell, "PC_Gadget", "g1", "app", "gadget.dll"), "gadget");
        _t.File(Path.Combine(shell, "media_center", "video_cache", "v.vesf"), "video");
        _t.File(Path.Combine(shell, "sdk_storage", "22dbff558d616bbd3c07d365a53dc945", "resources", "r.bin"), "res");
        _t.File(Path.Combine(shell, "sdk_storage", "settings", "s.json"), "settings");
        _t.File(Path.Combine(shell, "sdk_storage", "temp", "t.bin"), "temp");
        _t.File(Path.Combine(shell, "sdk_storage", "security_watermark", "assets", "a.bin"), "watermark");

        // 日志：只命中 7 天以上的 .alaudalog / .log
        var log = Path.Combine(shell, "sdk_storage", "log");
        Aged(_t.File(Path.Combine(log, "xlog", "old.alaudalog"), "old"),
            _t.File(Path.Combine(log, "old.log"), "old"),
            _t.File(Path.Combine(log, "xlog", "old.json"), "cfg"),
            _t.File(Path.Combine(log, "ttnet", "old.config"), "cfg"),
            _t.File(Path.Combine(log, "monitor", "old.pma"), "perf"),
            _t.File(Path.Combine(log, "netlog", "old.mmap"), "idx"));
        _t.File(Path.Combine(log, "xlog", "new.alaudalog"), "new");
        _t.File(Path.Combine(log, "new.log"), "new");

        // 反例：账号目录是指向别处的目录联接时不能跟进去
        var external = _t.Dir("external");
        _t.File(Path.Combine(external, "profile_main", "Cache", "outside.bin"), "outside");
        var hasJunction = TestEnv.TryCreateJunction(Path.Combine(users, "linked"), external);

        var items = await ScanAsync("bytedance.feishu");

        Assert.Equal(10, items.Count);
        Assert.Equal(items.Count, items.Select(i => i.Id).Distinct().Count());
        var logItem = Assert.Single(items, i => i.Path!.EndsWith(@"\sdk_storage\log", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(RiskLevel.Confirm, logItem.Risk);
        Assert.Equal(2, logItem.Files!.Count);
        Assert.All(logItem.Files!, f => Assert.True(f.LastWriteUtc < DateTime.UtcNow.AddDays(-7)));
        Assert.Equal(9, items.Count(i => i.Risk == RiskLevel.Safe));
        foreach (var profile in new[] { "profile_main", "profile_explorer" })
            foreach (var cache in new[] { "Cache", "Code Cache", "GPUCache" })
                Assert.Contains(items, i => i.Files!.Any(f => f.Path.EndsWith(Path.Combine(profile, cache, "sub", "b.bin"), StringComparison.OrdinalIgnoreCase)));
        Assert.Contains(items, i => i.Files!.Any(f => f.Path.EndsWith(Path.Combine("CodeCache", "14.7.173.28", "v.bin"), StringComparison.OrdinalIgnoreCase)));
        AssertNoPathMentions(items, "Service Worker", "Local Storage", "IndexedDB", "Session Storage", "WebStorage", "Network",
            "PartitionsV2", "doubao", "AllDownloadHistory", "fgs", "morpheus", "security_center", "trust_layer",
            "Default", "sandbox_runtime", "PC_Gadget", "video_cache", "resources", "settings", "temp", "security_watermark",
            "new.", "old.json", "old.config", "old.pma", "old.mmap");
        if (hasJunction) AssertNoPathMentions(items, "outside", "linked");
    }

    [Fact]
    public async Task WeChat_and_Tencent_Meeting_scan_hit_only_logs_and_legacy_wechat_caches()
    {
        var appData = _t.Vars["AppData"];
        var profile = _t.Vars["UserProfile"];

        var xlog = Path.Combine(appData, "Tencent", "xwechat", "log");
        Aged(_t.File(Path.Combine(xlog, "old.xlog"), "old"),
            _t.File(Path.Combine(xlog, "radium", "old.xlog"), "old"),
            _t.File(Path.Combine(xlog, "old.ini"), "cfg"),
            _t.File(Path.Combine(xlog, "old.mmap3"), "idx"),
            _t.File(Path.Combine(xlog, "xplayer", "old.mmap"), "idx"));
        _t.File(Path.Combine(xlog, "new.xlog"), "new");
        // 反例：登录、配置、网络状态、用户数据、插件、WebView 缓存（第二批）
        foreach (var name in new[] { "login", "config", "net", "ilink", "confsdk" })
            _t.File(Path.Combine(appData, "Tencent", "xwechat", name, "x.bin"), "xxxx");
        _t.File(Path.Combine(appData, "Tencent", "xwechat", "radium", "users", "u1", "msg.db"), "msg");
        _t.File(Path.Combine(appData, "Tencent", "xwechat", "radium", "web", "profiles", "multitab_u1", "Cache", "c.bin"), "cccc");
        _t.File(Path.Combine(appData, "Tencent", "xwechat", "XPlugin", "Plugins", "RadiumWMPF", "p.dll"), "plugin");
        // 3.x 的旧目录仍然命中；FileStorage 下的其他子目录不命中
        _t.File(Path.Combine(profile, "Documents", "WeChat Files", "wxid_a", "FileStorage", "Cache", "thumb.jpg"), "thumb");
        _t.File(Path.Combine(profile, "Documents", "WeChat Files", "wxid_a", "FileStorage", "Cache", "2026-01", "thumb2.jpg"), "thumb2");
        var temp = _t.File(Path.Combine(profile, "Documents", "WeChat Files", "wxid_a", "FileStorage", "Temp", "t.tmp"), "temp");
        System.IO.File.SetLastWriteTimeUtc(temp, DateTime.UtcNow.AddDays(-2));
        var temp2 = _t.File(Path.Combine(profile, "Documents", "WeChat Files", "wxid_a", "FileStorage", "Temp", "2026-01", "t2.tmp"), "temp2");
        System.IO.File.SetLastWriteTimeUtc(temp2, DateTime.UtcNow.AddDays(-2));
        _t.File(Path.Combine(profile, "Documents", "WeChat Files", "wxid_a", "FileStorage", "File", "doc.pdf"), "attachment");

        var logs = Path.Combine(appData, "Tencent", "WeMeet", "Global", "Logs");
        Aged(_t.File(Path.Combine(logs, "old.log"), "old"),
            _t.File(Path.Combine(logs, "im", "old.xlog"), "old"),
            _t.File(Path.Combine(logs, "old.mmap3"), "idx"),
            _t.File(Path.Combine(logs, "old.dump"), "dump"));
        _t.File(Path.Combine(logs, "new.log"), "new");
        // 反例：下载的资源、模型、虚拟背景、数据库、WebKit 缓存（第二批）
        _t.File(Path.Combine(appData, "Tencent", "WeMeet", "Global", "Data", "DynamicResourcePackage", "r.pkg"), "res");
        _t.File(Path.Combine(appData, "Tencent", "WeMeet", "Global", "Data", "AudioModel", "m.bin"), "model");
        _t.File(Path.Combine(appData, "Tencent", "WeMeet", "Global", "Data", "VirtualBkg", "bg.png"), "bg");
        _t.File(Path.Combine(appData, "Tencent", "WeMeet", "Global", "Data", "WebkitCacheData", "3_cache", "c.bin"), "cache");
        _t.File(Path.Combine(appData, "Tencent", "WeMeet", "Global", "Database", "db.sqlite"), "db");

        var items = await ScanAsync("tencent.wechat", "tencent.wemeet");

        Assert.Equal(4, items.Count);
        Assert.All(items, i => Assert.Equal(RiskLevel.Confirm, i.Risk));
        var xlogItem = Assert.Single(items, i => i.Path!.EndsWith(@"\xwechat\log", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, xlogItem.Files!.Count);
        Assert.All(xlogItem.Files!, f => Assert.EndsWith(".xlog", f.Path));
        var meetingLogs = Assert.Single(items, i => i.Path!.EndsWith(@"\WeMeet\Global\Logs", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(2, meetingLogs.Files!.Count);
        Assert.All(meetingLogs.Files!, f => Assert.True(f.LastWriteUtc < DateTime.UtcNow.AddDays(-7)));
        Assert.Contains(items, i => i.Path!.EndsWith(@"\FileStorage\Cache", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(items, i => i.Path!.EndsWith(@"\FileStorage\Temp", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(items, i => i.Files!.Any(f => f.Path.EndsWith(Path.Combine("FileStorage", "Cache", "2026-01", "thumb2.jpg"), StringComparison.OrdinalIgnoreCase)));
        Assert.Contains(items, i => i.Files!.Any(f => f.Path.EndsWith(Path.Combine("FileStorage", "Temp", "2026-01", "t2.tmp"), StringComparison.OrdinalIgnoreCase)));
        AssertNoPathMentions(items, "login", "config", "net", "ilink", "confsdk", "radium\\users", "radium\\web", "XPlugin",
            "FileStorage\\File", "DynamicResource", "AudioModel", "VirtualBkg", "WebkitCacheData", "Database",
            "new.", "old.ini", "old.mmap", "old.dump");
    }

    [Fact]
    public async Task Scan_lists_nothing_when_the_data_folder_sits_behind_a_junction()
    {
        // 用户把 LarkShell 用目录联接迁到了别的盘：扫描阶段就不列出来（执行阶段本来也会逐个拒绝）
        var external = _t.Dir("moved");
        var shell = Path.Combine(external, "LarkShell");
        var user = Path.Combine(shell, "aha", "users", "u1");
        _t.File(Path.Combine(user, "profile_main", "Cache", "a.bin"), "aaaa");
        _t.File(Path.Combine(user, "profile_main", "Code Cache", "a.js"), "aaaa");
        _t.File(Path.Combine(user, "profile_explorer", "Cache", "b.bin"), "bbbb");
        _t.File(Path.Combine(shell, "CodeCache", "s.bin"), "ss");
        Aged(_t.File(Path.Combine(shell, "sdk_storage", "log", "old.log"), "old"));
        Assert.True(TestEnv.TryCreateJunction(Path.Combine(_t.Vars["AppData"], "LarkShell"), shell), "测试环境无法创建目录联接");

        var items = await ScanAsync("bytedance.feishu");

        Assert.Empty(items);

        // 对照：同样的规则放在没有联接的目录上能命中；放在联接后面时，通配、非通配、整目录、单文件目标都不命中
        var direct = Path.Combine(_t.Vars["AppData"], "Direct");
        Directory.CreateDirectory(direct);
        _t.File(Path.Combine(direct, "sdk_storage", "log", "old.log"), "old");
        _t.File(Path.Combine(direct, "aha", "users", "u1", "profile_main", "Cache", "a.bin"), "aaaa");
        _t.File(Path.Combine(direct, "aha", "users", "u1", "profile_explorer", "Cache", "c.bin"), "cccc");
        var probe = new RuleLoader(_t.Guard).LoadJson("""
            { "version": 1, "rules": [ { "id": "probe", "app": "P", "category": "app",
              "targets": [
                { "path": "%AppData%\\Direct\\aha\\users\\*\\profile_main\\Cache", "pattern": "*", "recurse": true, "risk": "safe", "when": "always", "description": "缓存" },
                { "path": "%AppData%\\Direct\\sdk_storage\\log", "pattern": "*", "recurse": true, "risk": "confirm", "when": "always", "description": "日志" },
                { "path": "%AppData%\\Direct\\sdk_storage\\log\\old.log", "pattern": "*", "recurse": false, "risk": "confirm", "when": "always", "description": "单个日志文件" },
                { "path": "%AppData%\\Direct\\aha\\users\\u1\\profile_explorer\\Cache", "kind": "directory", "risk": "confirm", "when": "always", "description": "整目录" },
                { "path": "%AppData%\\LarkShell\\aha\\users\\*\\profile_main\\Cache", "pattern": "*", "recurse": true, "risk": "safe", "when": "always", "description": "联接后的缓存" },
                { "path": "%AppData%\\LarkShell\\sdk_storage\\log", "pattern": "*", "recurse": true, "risk": "confirm", "when": "always", "description": "联接后的日志" },
                { "path": "%AppData%\\LarkShell\\sdk_storage\\log\\old.log", "pattern": "*", "recurse": false, "risk": "confirm", "when": "always", "description": "联接后的单个日志文件" },
                { "path": "%AppData%\\LarkShell\\aha\\users\\u1\\profile_explorer\\Cache", "kind": "directory", "risk": "confirm", "when": "always", "description": "联接后的整目录" }
              ] } ] }
            """, "probe.json");
        Assert.Empty(probe.Rejected);

        var probed = await ScanRulesAsync(probe.Rules);

        Assert.Equal(4, probed.Count);
        Assert.Equal(probed.Count, probed.Select(i => i.Id).Distinct().Count());
        Assert.All(probed, i => Assert.StartsWith(Path.Combine(_t.Vars["AppData"], "Direct"), i.Path!, StringComparison.OrdinalIgnoreCase));
    }
}
