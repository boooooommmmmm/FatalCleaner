using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using CleanSweep.Core.Backup;
using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Elevation;
using CleanSweep.Core.Inventory;
using CleanSweep.Core.Model;
using CleanSweep.Core.Optimize;
using CleanSweep.Core.Privacy;
using CleanSweep.Core.Residue;
using CleanSweep.Core.Safety;
using CleanSweep.Core.Scanning;
using CleanSweep.Core.Settings;
using CleanSweep.Core.Startup;
using CleanSweep.Core.Storage;
using CleanSweep.Core.Uninstall;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CleanSweep.Core.Tests;

/// <summary>2026-12-15 整仓复查修复项的回归测试。</summary>
public sealed class RepoReview20261215Tests : IDisposable
{
    private const string TestRoot = @"Software\CleanSweepTests";
    private readonly string _name = "review-" + Guid.NewGuid().ToString("N")[..8];
    private readonly TestEnv _t = new();

    public void Dispose()
    {
        try { Registry.CurrentUser.DeleteSubKeyTree($@"{TestRoot}\{_name}", false); } catch { }
        _t.Dispose();
    }

    [Fact]
    public async Task Failed_periodic_commit_does_not_leave_the_bulk_connection_locked()
    {
        using var db = CleanSweepDb.InMemory();
        using var bulk = db.BeginBulk();
        db.BeforePeriodicCommit = () => throw new InvalidOperationException("模拟提交失败");

        // 租约释放累计到阈值时触发一次周期提交；这次提交失败
        for (var i = 0; i < CleanSweepDb.BulkCommitEvery - 1; i++)
        {
            using (db.Open()) { }
        }
        Assert.Throws<InvalidOperationException>(() => { using (db.Open()) { } });
        db.BeforePeriodicCommit = null;

        // 另一个线程的 Open() 必须能继续：提交失败时连接监视器要归还，否则界面读隔离区与日志会永远卡住
        var opened = Task.Run(() => { using (db.Open()) { } });
        try
        {
            await opened.WaitAsync(TimeSpan.FromSeconds(10));
        }
        catch (TimeoutException)
        {
            Assert.Fail("周期提交失败后其他线程的 Open() 一直阻塞");
        }
    }

    /// <summary>保存后重新读取内容一致、不留临时文件。原子替换本身（临时文件 + 移动）在这里无法直接观测：旧实现直接覆盖写也不会留临时文件，本用例只防回归，不单独证明原子性。</summary>
    [Fact]
    public void Whitelist_save_round_trips_and_leaves_no_temp_files()
    {
        var dir = _t.Dir("config");
        var file = Path.Combine(dir, "whitelist.json");
        var whitelist = new Whitelist(file);
        whitelist.AddPath(Path.Combine(_t.Vars["LocalAppData"], "Keep"));
        whitelist.AddItem("item-1");
        Assert.Empty(Directory.GetFiles(dir, "*.tmp"));

        var reloaded = new Whitelist(file);
        Assert.Contains(reloaded.Paths, p => p.EndsWith("Keep", StringComparison.OrdinalIgnoreCase));
        Assert.True(reloaded.IsItemExcluded("item-1"));

        // 覆盖已有文件再保存一次，同样不留临时文件
        reloaded.AddRule("rule-1");
        Assert.Empty(Directory.GetFiles(dir, "*.tmp"));
        Assert.True(new Whitelist(file).IsRuleExcluded("rule-1"));
    }

    [Fact]
    public void Unblocking_a_context_menu_extension_fails_when_the_machine_side_entry_remains()
    {
        using var db = CleanSweepDb.InMemory();
        var machine = $@"HKCU\{TestRoot}\{_name}\Machine";
        var user = $@"HKCU\{TestRoot}\{_name}\User";
        const string clsid = "{11111111-2222-3333-4444-555555555555}";
        var backup = new RegistryBackup(db, Path.Combine(_t.Root, "cm-backups"));
        var handler = new ContextMenuHandler(clsid, "测试扩展", "所有文件", null, null, SignatureState.Unknown, false, true, "k", RegistryView.Registry64, false);
        var cm = new ContextMenuManager(backup, new OperationLog(db), machine, user, elevated: false);

        // 普通权限：登记写在用户范围
        Assert.True(cm.SetBlocked(handler, true).Success);
        Assert.NotNull(ReadValue(user, clsid));
        Assert.Null(ReadValue(machine, clsid));

        // 两处都有登记且都能删：解除成功
        WriteValue(machine, clsid, "旧登记");
        Assert.True(cm.SetBlocked(handler, false).Success);
        Assert.Null(ReadValue(user, clsid));
        Assert.Null(ReadValue(machine, clsid));

        // 系统范围的登记删不掉（普通权限下的 HKLM）：不能报"已启用"
        WriteValue(machine, clsid, "旧登记");
        using (var key = OpenForPermissions($@"{TestRoot}\{_name}\Machine"))
        {
            var security = key.GetAccessControl();
            security.AddAccessRule(new RegistryAccessRule(WindowsIdentity.GetCurrent().User!, RegistryRights.SetValue | RegistryRights.Delete, AccessControlType.Deny));
            key.SetAccessControl(security);
        }
        try
        {
            var result = cm.SetBlocked(handler, false);
            Assert.False(result.Success);
            Assert.Contains("HKLM", result.Message);
            Assert.NotNull(ReadValue(machine, clsid));
            Assert.Null(ReadValue(user, clsid));
        }
        finally
        {
            // 撤掉拒绝规则，让测试键能正常清理
            using var key = OpenForPermissions($@"{TestRoot}\{_name}\Machine");
            var security = key.GetAccessControl();
            foreach (RegistryAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
                if (rule.AccessControlType == AccessControlType.Deny) security.RemoveAccessRule(rule);
            key.SetAccessControl(security);
        }
    }

    /// <summary>只申请读 / 改权限的句柄：键上拒绝写入与删除之后，仍能凭所有者身份改回权限。</summary>
    private static RegistryKey OpenForPermissions(string subPath) =>
        Registry.CurrentUser.OpenSubKey(subPath, RegistryKeyPermissionCheck.ReadWriteSubTree, RegistryRights.ChangePermissions | RegistryRights.ReadPermissions)!;

    private static object? ReadValue(string keyPath, string name)
    {
        using var key = RegistryPath.Open(keyPath, RegistryView.Registry64, writable: false);
        return key?.GetValue(name);
    }

    private static void WriteValue(string keyPath, string name, string value)
    {
        using var key = RegistryPath.Open(keyPath, RegistryView.Registry64, writable: true, create: true)!;
        key.SetValue(name, value, RegistryValueKind.String);
    }

    [Fact]
    public void Shred_refusal_keeps_the_read_only_attribute()
    {
        var original = _t.File(Path.Combine(_t.Vars["ProgramFiles"], "Vendor", "keep.bin"), "important-content");
        var link = Path.Combine(_t.Dir("links"), "alias.bin");
        if (!TestEnv.TryCreateHardLink(link, original)) return; // 文件系统不支持硬链接时跳过
        File.SetAttributes(original, FileAttributes.ReadOnly);

        try
        {
            var r = FileShredder.Shred(link, 1, _t.Guard);
            Assert.False(r.Success);
            Assert.Contains("硬链接", r.Message);
            Assert.True(File.GetAttributes(original).HasFlag(FileAttributes.ReadOnly), "拒绝粉碎却清掉了文件的只读属性");
            Assert.Equal("important-content", File.ReadAllText(original));
        }
        finally
        {
            File.SetAttributes(original, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task Node_modules_is_not_stale_when_a_nested_source_file_was_edited_recently()
    {
        var project = _t.Dir("proj");
        var nm = _t.Dir(Path.Combine(project, "node_modules", "left-pad"));
        _t.File(Path.Combine(nm, "index.js"), "x");
        _t.File(Path.Combine(project, "package.json"), "{}");
        var deep = _t.File(Path.Combine(project, "src", "feature", "view.ts"), "export {};");

        var old = DateTime.UtcNow.AddDays(-90);
        foreach (var f in Directory.EnumerateFiles(project, "*", SearchOption.AllDirectories)) File.SetLastWriteTimeUtc(f, old);
        foreach (var d in Directory.EnumerateDirectories(project, "*", SearchOption.AllDirectories)) Directory.SetLastWriteTimeUtc(d, old);
        Directory.SetLastWriteTimeUtc(project, old);
        // 只改了一个嵌套源码文件的内容：任何目录自身的修改时间都不会变
        File.SetLastWriteTimeUtc(deep, DateTime.UtcNow.AddDays(-1));

        var ctx = new ScanContext { Env = _t.Env, Guard = _t.Guard, Whitelist = new Whitelist() };
        var items = await new DevCacheScanner(AppFingerprintDb.Empty(), new[] { project }, 30).ScanAsync(ctx, null, default);
        Assert.DoesNotContain(items, i => i.Group.Contains("node_modules"));
    }

    [Fact]
    public void Unblock_message_names_the_remaining_entry_and_does_not_suggest_elevation_when_already_elevated()
    {
        using var db = CleanSweepDb.InMemory();
        var machine = $@"HKCU\{TestRoot}\{_name}\ElevatedMachine";
        var user = $@"HKCU\{TestRoot}\{_name}\ElevatedUser";
        const string clsid = "{22222222-3333-4444-5555-666666666666}";
        var backup = new RegistryBackup(db, Path.Combine(_t.Root, "cm-backups-elevated"));
        var handler = new ContextMenuHandler(clsid, "测试扩展", "所有文件", null, null, SignatureState.Unknown, false, true, "k", RegistryView.Registry64, false);

        // 普通权限时登记写在用户范围
        Assert.True(new ContextMenuManager(backup, new OperationLog(db), machine, user, elevated: false).SetBlocked(handler, true).Success);
        Assert.NotNull(ReadValue(user, clsid));

        // 管理员解除：系统范围没有登记，但用户范围的登记删不掉（权限被拒）
        DenyWrite($@"{TestRoot}\{_name}\ElevatedUser");
        try
        {
            var result = new ContextMenuManager(backup, new OperationLog(db), machine, user, elevated: true).SetBlocked(handler, false);
            Assert.False(result.Success);
            Assert.Contains("HKCU", result.Message);
            Assert.DoesNotContain("以管理员身份重新启动", result.Message);
        }
        finally
        {
            AllowWrite($@"{TestRoot}\{_name}\ElevatedUser");
        }
    }

    private static void DenyWrite(string subPath)
    {
        using var key = OpenForPermissions(subPath);
        var security = key.GetAccessControl();
        security.AddAccessRule(new RegistryAccessRule(WindowsIdentity.GetCurrent().User!, RegistryRights.SetValue | RegistryRights.Delete, AccessControlType.Deny));
        key.SetAccessControl(security);
    }

    private static void AllowWrite(string subPath)
    {
        using var key = OpenForPermissions(subPath);
        var security = key.GetAccessControl();
        foreach (RegistryAccessRule rule in security.GetAccessRules(true, false, typeof(SecurityIdentifier)))
            if (rule.AccessControlType == AccessControlType.Deny) security.RemoveAccessRule(rule);
        key.SetAccessControl(security);
    }

    [Fact]
    public void Shred_keeps_the_read_only_attribute_when_the_file_cannot_be_opened()
    {
        var file = _t.File(Path.Combine(_t.Vars["ProgramFiles"], "Vendor", "locked.bin"), "locked-content");
        File.SetAttributes(file, FileAttributes.ReadOnly);

        try
        {
            // 其他程序占用着文件：不允许写，粉碎打不开它
            using (new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                var r = FileShredder.Shred(file, 1, _t.Guard);
                Assert.False(r.Success);
            }
            Assert.True(File.GetAttributes(file).HasFlag(FileAttributes.ReadOnly), "打开失败却清掉了文件的只读属性");
            Assert.Equal("locked-content", File.ReadAllText(file));
        }
        finally
        {
            File.SetAttributes(file, FileAttributes.Normal);
        }
    }

    [Fact]
    public async Task Node_modules_is_not_stale_when_a_deeply_nested_source_file_was_edited_recently()
    {
        var project = _t.Dir("deep");
        var nm = _t.Dir(Path.Combine(project, "node_modules", "left-pad"));
        _t.File(Path.Combine(nm, "index.js"), "x");
        _t.File(Path.Combine(project, "package.json"), "{}");
        var deep = _t.File(Path.Combine(project, "src", "a", "b", "c", "d", "e", "f", "g", "deep.ts"), "export {};");
        AgeEverything(project);
        File.SetLastWriteTimeUtc(deep, DateTime.UtcNow.AddDays(-1));

        var ctx = new ScanContext { Env = _t.Env, Guard = _t.Guard, Whitelist = new Whitelist() };
        var items = await new DevCacheScanner(AppFingerprintDb.Empty(), new[] { project }, 30).ScanAsync(ctx, null, default);
        Assert.DoesNotContain(items, i => i.Group.Contains("node_modules"));
    }

    [Fact]
    public async Task Node_modules_is_not_listed_when_the_project_could_not_be_fully_checked()
    {
        var project = _t.Dir("big");
        var nm = _t.Dir(Path.Combine(project, "node_modules", "left-pad"));
        _t.File(Path.Combine(nm, "index.js"), "x");
        for (var i = 0; i < 6; i++) _t.File(Path.Combine(project, "src", $"file{i}.ts"), "x");
        AgeEverything(project);

        // 检查预算只有 3 个条目：项目目录看不全，就不能凭看了一半的结果说它长期没动
        var ctx = new ScanContext { Env = _t.Env, Guard = _t.Guard, Whitelist = new Whitelist() };
        var items = await new DevCacheScanner(AppFingerprintDb.Empty(), new[] { project }, 30, latestWriteBudget: 3).ScanAsync(ctx, null, default);
        Assert.DoesNotContain(items, i => i.Group.Contains("node_modules"));

        // 对照：同一个项目在正常预算下确实会被列为闲置，扫描器退化成"从不列出"时本用例要失败
        var normal = await new DevCacheScanner(AppFingerprintDb.Empty(), new[] { project }, 30).ScanAsync(ctx, null, default);
        Assert.Contains(normal, i => i.Group.Contains("node_modules"));
    }

    /// <summary>把项目目录里的所有文件和目录的修改时间设为 90 天前。</summary>
    private static void AgeEverything(string project)
    {
        var old = DateTime.UtcNow.AddDays(-90);
        foreach (var f in Directory.EnumerateFiles(project, "*", SearchOption.AllDirectories)) File.SetLastWriteTimeUtc(f, old);
        foreach (var d in Directory.EnumerateDirectories(project, "*", SearchOption.AllDirectories)) Directory.SetLastWriteTimeUtc(d, old);
        Directory.SetLastWriteTimeUtc(project, old);
    }

    // ---------- 清理批次遇到数据库故障：带着已完成的报告中止，而不是抛异常 ----------

    private static FileEntry Snapshot(string path)
    {
        var fi = new FileInfo(path);
        return new FileEntry(fi.FullName, fi.Length, fi.LastWriteTimeUtc);
    }

    private static void Execute(CleanSweepDb db, string sql)
    {
        using var lease = db.Open();
        using var cmd = lease.CreateCommand();
        cmd.CommandText = sql;
        cmd.ExecuteNonQuery();
    }

    /// <summary>a、b、c 三个文件组成的文件集合；数据库故障由触发器在指定位置模拟。</summary>
    private (ScanItem Item, string A, string B, string C) ThreeFiles()
    {
        var root = Path.Combine(_t.Vars["LocalAppData"], "AbortBatch", "Cache");
        var a = _t.File(Path.Combine(root, "a.bin"), "aaaa");
        var b = _t.File(Path.Combine(root, "b.bin"), "bb");
        var c = _t.File(Path.Combine(root, "c.bin"), "ccc");
        var files = new[] { Snapshot(a), Snapshot(b), Snapshot(c) };
        var item = new ScanItem
        {
            Id = "abort", ModuleId = "test", Group = "g", DisplayName = "set", Kind = ItemKind.FileSet,
            Path = root, Files = files, SizeBytes = files.Sum(f => f.Size),
        };
        return (item, a, b, c);
    }

    [Fact]
    public async Task Log_failure_mid_batch_aborts_with_a_report_instead_of_throwing()
    {
        using var db = CleanSweepDb.InMemory();
        Execute(db, "CREATE TRIGGER fail_log BEFORE INSERT ON operations WHEN NEW.target LIKE '%b.bin' BEGIN SELECT RAISE(ABORT, 'simulated log failure'); END");
        var (item, a, b, c) = ThreeFiles();
        var q = new Quarantine(db, null, _ => Path.Combine(_t.Root, "Q"));

        var report = await new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner()).CleanAsync(new[] { item }, null, default);

        Assert.True(report.Aborted);
        Assert.False(report.Cancelled);
        Assert.Contains("simulated log failure", report.AbortReason);
        Assert.Equal(2, report.FilesQuarantined);
        var outcome = report.Outcomes[item.Id];
        Assert.Equal(2, outcome.Succeeded);
        Assert.Equal(1, outcome.RemainingCount);
        Assert.Equal(3, outcome.RemainingBytes);
        Assert.False(outcome.Complete);
        Assert.Contains(item.Id, report.IncompleteItemIds);
        Assert.False(File.Exists(a));
        Assert.False(File.Exists(b));
        Assert.True(File.Exists(c));
        Assert.Equal(2, q.ListActive().Count);
    }

    [Fact]
    public async Task Index_failure_moves_the_current_file_back_and_counts_it_as_remaining()
    {
        using var db = CleanSweepDb.InMemory();
        Execute(db, "CREATE TRIGGER fail_index BEFORE INSERT ON quarantine_items WHEN NEW.original_path LIKE '%b.bin' BEGIN SELECT RAISE(ABORT, 'simulated index failure'); END");
        var (item, a, b, c) = ThreeFiles();
        var q = new Quarantine(db, null, _ => Path.Combine(_t.Root, "Q"));

        var report = await new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner()).CleanAsync(new[] { item }, null, default);

        Assert.True(report.Aborted);
        Assert.Contains("simulated index failure", report.AbortReason);
        Assert.Equal(1, report.FilesQuarantined);
        Assert.False(File.Exists(a));
        Assert.True(File.Exists(b));
        Assert.True(File.Exists(c));
        var outcome = report.Outcomes[item.Id];
        Assert.Equal(1, outcome.Succeeded);
        Assert.Equal(2, outcome.RemainingCount);
        Assert.Equal(5, outcome.RemainingBytes);
        Assert.Single(q.ListActive());
    }

    [Fact]
    public async Task Final_commit_failure_reports_the_abort_and_results_survive_reconcile()
    {
        using var db = CleanSweepDb.InMemory();
        db.BeforeFinalCommit = () => throw new InvalidOperationException("simulated commit failure");
        var (item, a, b, c) = ThreeFiles();
        var qRoot = Path.Combine(_t.Root, "Q");
        var q = new Quarantine(db, null, _ => qRoot);

        var report = await new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner()).CleanAsync(new[] { item }, null, default);

        Assert.True(report.Aborted);
        Assert.Contains("保存清理记录失败", report.AbortReason);
        Assert.Contains("simulated commit failure", report.AbortReason);
        Assert.True(report.RecordsUnsaved);
        Assert.True(report.AbortedAtCommit);
        Assert.Equal(3, report.FilesQuarantined);
        Assert.False(File.Exists(a));
        Assert.False(File.Exists(b));
        Assert.False(File.Exists(c));
        // 事务回滚后索引里没有这三项；隔离区目录里的元数据供启动时的 Reconcile 重建
        Assert.Empty(q.ListActive());
        Assert.Equal(3, q.Reconcile([qRoot]));
        Assert.Equal(3, q.ListActive().Count);
    }

    [Fact]
    public async Task Cancelling_after_the_first_file_counts_every_unprocessed_file_as_remaining()
    {
        using var cts = new CancellationTokenSource();
        var (item, a, b, c) = ThreeFiles();
        using var db = CleanSweepDb.InMemory();
        // 第二个文件开始移入时请求取消：第三个文件还没处理，必须计入剩余
        var moves = 0;
        var q = new Quarantine(db, null, _ => { if (++moves == 2) cts.Cancel(); return Path.Combine(_t.Root, "Q"); });

        var ex = await Assert.ThrowsAsync<CleanCancelledException>(() =>
            new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner()).CleanAsync(new[] { item }, null, cts.Token));

        var outcome = ex.Report.Outcomes[item.Id];
        Assert.Equal(2, outcome.Succeeded);
        Assert.Equal(1, outcome.RemainingCount);
        Assert.Equal(3, outcome.RemainingBytes);
        Assert.False(outcome.Complete);
        Assert.True(File.Exists(c));
    }

    [Fact]
    public async Task A_file_already_counted_as_skipped_is_not_counted_again_when_its_log_write_fails()
    {
        using var db = CleanSweepDb.InMemory();
        Execute(db, "CREATE TRIGGER fail_skip_log BEFORE INSERT ON operations WHEN NEW.target LIKE '%b.bin' BEGIN SELECT RAISE(ABORT, 'simulated log failure'); END");
        var (item, a, b, c) = ThreeFiles();
        // b 在扫描后被改过：先被记为跳过（已计入剩余），随后写这条日志时数据库出错
        File.AppendAllText(b, "changed");
        var q = new Quarantine(db, null, _ => Path.Combine(_t.Root, "Q"));

        var report = await new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner()).CleanAsync(new[] { item }, null, default);

        Assert.True(report.Aborted);
        Assert.Equal(1, report.FilesQuarantined);
        var outcome = report.Outcomes[item.Id];
        Assert.Equal(1, outcome.Skipped);
        Assert.Equal(2, outcome.RemainingCount);
        Assert.Equal(new FileInfo(b).Length + new FileInfo(c).Length, outcome.RemainingBytes);
        Assert.True(File.Exists(b));
        Assert.True(File.Exists(c));
    }

    [Fact]
    public async Task Periodic_commit_failure_during_index_insert_leaves_no_stale_quarantine_row()
    {
        using var db = CleanSweepDb.InMemory();
        var thrown = false;
        db.BeforePeriodicCommit = () => { if (!thrown) { thrown = true; throw new InvalidOperationException("simulated periodic commit failure"); } };
        var (item, a, b, c) = ThreeFiles();
        var q = new Quarantine(db, null, _ => Path.Combine(_t.Root, "Q"));
        var engine = new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner());

        CleanReport report;
        using (db.BeginBulk())
        {
            // 让第一个文件写隔离区索引那次操作正好是第 500 次：它释放租约时触发周期提交并失败
            for (var i = 0; i < CleanSweepDb.BulkCommitEvery - 2; i++) using (db.Open()) { }
            report = await engine.CleanAsync(new[] { item }, null, default);
        }

        Assert.True(thrown);
        Assert.True(report.Aborted);
        Assert.False(report.RecordsUnsaved);
        Assert.Equal(0, report.FilesQuarantined);
        Assert.Equal(3, report.Outcomes[item.Id].RemainingCount);
        Assert.True(File.Exists(a));   // 索引写失败后已移回原位
        Assert.Empty(q.ListActive());  // 事务里那一行也删掉了，不会留下指向不存在文件的记录
    }

    [Fact]
    public void Failed_bulk_start_leaves_the_database_usable()
    {
        var dir = _t.Dir("dbdir");
        var path = Path.Combine(dir, "app.db");
        using var db = new CleanSweepDb(path);
        Microsoft.Data.Sqlite.SqliteConnection.ClearAllPools();
        var moved = dir + "-moved";
        Directory.Move(dir, moved);
        try
        {
            // 批量连接打不开：不能留下半初始化的批量状态
            Assert.ThrowsAny<Exception>(() => db.BeginBulk());
        }
        finally
        {
            Directory.Move(moved, dir);
        }

        using var lease = db.Open();
        using var cmd = lease.CreateCommand();
        cmd.CommandText = "SELECT 1";
        Assert.Equal(1L, Convert.ToInt64(cmd.ExecuteScalar()));
    }

    [Fact]
    public void Registered_sids_are_trusted_only_when_passed_explicitly()
    {
        var dir = _t.Dir("trusted-extra");
        var other = new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-12345");
        var info = new DirectoryInfo(dir);
        var security = info.GetAccessControl();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(other, FileSystemRights.WriteData | FileSystemRights.AppendData, AccessControlType.Allow));
        info.SetAccessControl(security);

        Assert.NotNull(ProtectedDirectory.FindAclProblem(dir));
        Assert.Null(ProtectedDirectory.FindAclProblem(dir, new[] { other }));

        Assert.True(ProtectedDirectory.RestrictAcl(dir, new[] { other }));
        var rules = new DirectoryInfo(dir).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.Contains(rules, r => r.IdentityReference == other && r.AccessControlType == AccessControlType.Allow);
        Assert.Null(ProtectedDirectory.FindAclProblem(dir, new[] { other }));
    }

    [Fact]
    public async Task Node_modules_is_not_listed_when_a_subdirectory_cannot_be_read()
    {
        var project = _t.Dir("locked-proj");
        var nm = _t.Dir(Path.Combine(project, "node_modules", "left-pad"));
        _t.File(Path.Combine(nm, "index.js"), "x");
        var locked = _t.Dir(Path.Combine(project, "private"));
        _t.File(Path.Combine(locked, "secret.txt"), "x");
        AgeEverything(project);

        var me = WindowsIdentity.GetCurrent().User!;
        var info = new DirectoryInfo(locked);
        var security = info.GetAccessControl();
        security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.ListDirectory | FileSystemRights.ReadData,
            InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit, PropagationFlags.None, AccessControlType.Deny));
        info.SetAccessControl(security);
        try
        {
            var ctx = new ScanContext { Env = _t.Env, Guard = _t.Guard, Whitelist = new Whitelist() };
            var items = await new DevCacheScanner(AppFingerprintDb.Empty(), new[] { project }, 30).ScanAsync(ctx, null, default);
            Assert.DoesNotContain(items, i => i.Group.Contains("node_modules"));
        }
        finally
        {
            var restore = new DirectorySecurity();
            restore.SetAccessRuleProtection(true, false);
            restore.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
            info.SetAccessControl(restore);
        }
    }

    [Fact]
    public async Task Large_responses_use_the_response_limit_and_requests_keep_the_request_limit()
    {
        var big = new ElevationResponse(true, new string('x', 70_000));
        using (var ms = new MemoryStream())
        {
            await ElevationProtocol.WriteAsync(ms, big, default, ElevationProtocol.MaxResponseBytes);
            ms.Position = 0;
            var back = await ElevationProtocol.ReadAsync<ElevationResponse>(ms, default, ElevationProtocol.MaxResponseBytes);
            Assert.NotNull(back);
            Assert.Equal(70_000, back!.Message.Length);
        }
        await Assert.ThrowsAsync<InvalidOperationException>(() => ElevationProtocol.WriteAsync(new MemoryStream(), big, default));
    }

    [Fact]
    public void Rule_clean_payload_carries_the_abort_flag()
    {
        var json = ElevationProtocol.ToJson(new ElevatedOperations.RuleCleanPayload(0, 0, 0, [], [], Aborted: true, AbortReason: "保存清理记录失败：x"));
        var back = ElevatedOperations.ParsePayload(json);
        Assert.NotNull(back);
        Assert.True(back!.Aborted);
        Assert.Equal("保存清理记录失败：x", back.AbortReason);

        // 批次中途已中止、收尾提交又失败：客户端要靠 RecordsUnsaved 知道记录没保存下来
        var both = ElevatedOperations.ParsePayload(ElevationProtocol.ToJson(new ElevatedOperations.RuleCleanPayload(0, 0, 0, [], [], Aborted: true, AbortReason: "x", RecordsUnsaved: true)));
        Assert.NotNull(both);
        Assert.True(both!.RecordsUnsaved);
        Assert.False(both.AbortedAtCommit);
    }

    [Fact]
    public void Docker_and_notepadpp_residue_are_flagged_as_not_safe()
    {
        var db = AppFingerprintDb.LoadDirectory(Path.Combine(AppContext.BaseDirectory, "fingerprints"), _t.Guard);
        var docker = db.Fingerprints.Single(f => f.Id == "docker-desktop");
        Assert.True(docker.Has(FingerprintFlags.ProgramBody));
        Assert.True(docker.Has(FingerprintFlags.LoginState));
        Assert.True(db.Fingerprints.Single(f => f.Id == "notepadpp").Has(FingerprintFlags.UserContent));
    }

    [Fact]
    public void Pipe_owner_must_be_local_system_or_the_current_user()
    {
        Assert.True(ElevationClient.IsTrustedOwner(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null)));
        Assert.True(ElevationClient.IsTrustedOwner(WindowsIdentity.GetCurrent().User!));
        Assert.False(ElevationClient.IsTrustedOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)));
        Assert.False(ElevationClient.IsTrustedOwner(new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-12345")));
    }

    [Fact]
    public async Task Pipe_created_by_this_process_passes_the_owner_check()
    {
        var name = "cs-owner-" + Guid.NewGuid().ToString("N");
        // 与服务端同样显式把所有者设成当前身份：提权 shell 里跑测试时，默认所有者是 Administrators。
        // 访问规则也要给：只有所有者的管道 DACL 为空，谁都连不上
        var security = new PipeSecurity();
        var me = WindowsIdentity.GetCurrent().User!;
        security.SetOwner(me);
        security.AddAccessRule(new PipeAccessRule(me, PipeAccessRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), PipeAccessRights.FullControl, AccessControlType.Allow));
        using var server = NamedPipeServerStreamAcl.Create(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 4096, 4096, security);
        using var client = new NamedPipeClientStream(".", name, PipeDirection.InOut, PipeOptions.Asynchronous);
        var connecting = client.ConnectAsync(5000);
        await server.WaitForConnectionAsync();
        await connecting;

        Assert.True(ElevationClient.IsTrustedServer(client.SafePipeHandle));
    }

    [Fact]
    public void Registered_sids_must_be_user_accounts()
    {
        var account = "S-1-5-21-111111111-222222222-333333333-12345";
        var azureAd = "S-1-12-2-111111111-222222222-333333333-12345";
        var parsed = ElevationConfig.ParseSids(new[]
        {
            account, azureAd, account, "S-1-1-0", "S-1-5-11", "S-1-5-32-545", "S-1-5-18",
            "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464", "S-1-12-3-111111111-222222222-333333333-12345", "not-a-sid",
        });

        Assert.Equal(new[] { account, azureAd }, parsed.Select(s => s.Value));
    }

    [Fact]
    public void Trusted_principals_missing_from_the_acl_are_added_back()
    {
        var dir = _t.Dir("trusted-missing");
        var other = new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-12345");
        Assert.True(ProtectedDirectory.RestrictAcl(dir));   // 只有 SYSTEM、Administrators、当前用户
        Assert.Equal(new[] { other.Value }, ProtectedDirectory.FindMissingWriters(dir, new[] { other }));
        Assert.Empty(ProtectedDirectory.FindMissingWriters(dir));

        ProtectedDirectory.EnsureTrusted(dir, trustedSids: new[] { other });

        Assert.Empty(ProtectedDirectory.FindMissingWriters(dir, new[] { other }));
        Assert.Null(ProtectedDirectory.FindAclProblem(dir, new[] { other }));
        Assert.NotNull(ProtectedDirectory.FindAclProblem(dir));   // 没有登记它时，它持有写权限就是问题
    }

    [Fact]
    public async Task Final_commit_failure_after_an_earlier_abort_still_reports_records_unsaved()
    {
        using var db = CleanSweepDb.InMemory();
        Execute(db, "CREATE TRIGGER fail_log BEFORE INSERT ON operations WHEN NEW.target LIKE '%b.bin' BEGIN SELECT RAISE(ABORT, 'simulated log failure'); END");
        db.BeforeFinalCommit = () => throw new InvalidOperationException("simulated commit failure");
        var (item, a, b, c) = ThreeFiles();
        var q = new Quarantine(db, null, _ => Path.Combine(_t.Root, "Q"));

        var report = await new CleanEngine(_t.Guard, q, new OperationLog(db), new NullPreActionRunner()).CleanAsync(new[] { item }, null, default);

        Assert.True(report.Aborted);
        Assert.Contains("simulated log failure", report.AbortReason);   // 第一原因保持不变
        Assert.True(report.RecordsUnsaved);
        Assert.False(report.AbortedAtCommit);
        Assert.Equal(2, report.FilesQuarantined);
        Assert.Empty(q.ListActive());   // 收尾提交失败，整个事务回滚
    }

    [Fact]
    public void Uninstall_watcher_reports_stopped_immediately_and_can_restart()
    {
        using var db = new CleanSweepDb(Path.Combine(_t.Dir("watch-db"), "app.db"));
        var watcher = new UninstallWatcher(new AppInventory(_t.Env), new UninstallHistory(db), new OperationLog(db));

        Assert.False(watcher.IsRunning);
        watcher.Start();
        Assert.True(watcher.IsRunning);
        watcher.Stop();
        Assert.False(watcher.IsRunning);
        watcher.Start();
        Assert.True(watcher.IsRunning);
        watcher.Dispose();
        Assert.False(watcher.IsRunning);
    }

    [Fact]
    public void Config_file_writable_by_anyone_else_is_not_trusted()
    {
        var file = Path.Combine(_t.Dir("config-trust"), "elevation.json");
        File.WriteAllText(file, "{}");
        var me = WindowsIdentity.GetCurrent().User!;
        var users = new SecurityIdentifier(WellKnownSidType.BuiltinUsersSid, null);
        var account = new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-12345");

        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(file).SetAccessControl(security);
        Assert.True(ProtectedDirectory.IsTrustedConfigFile(file));

        // 另一个用户账户可写（登记用户的普通权限进程）：不可信
        security.AddAccessRule(new FileSystemAccessRule(account, FileSystemRights.WriteData, AccessControlType.Allow));
        new FileInfo(file).SetAccessControl(security);
        Assert.False(ProtectedDirectory.IsTrustedConfigFile(file));

        // Users 组可写（数据目录收紧前继承来的权限）：不可信
        security.AddAccessRule(new FileSystemAccessRule(users, FileSystemRights.WriteData, AccessControlType.Allow));
        new FileInfo(file).SetAccessControl(security);
        Assert.False(ProtectedDirectory.IsTrustedConfigFile(file));
    }

    [Fact]
    public void Config_directory_gives_registered_users_read_only_access()
    {
        var dir = _t.Dir("config-dir");
        var me = WindowsIdentity.GetCurrent().User!;
        var account = new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-12345");

        // 先摆成"登记用户完全控制"的样子（数据目录里的 ACE 继承过来）
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(account, FileSystemRights.FullControl, AccessControlType.Allow));
        new DirectoryInfo(dir).SetAccessControl(security);

        Assert.True(ProtectedDirectory.RestrictConfigDir(dir, new[] { account }));

        var rules = new DirectoryInfo(dir).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => r.IdentityReference == account && r.AccessControlType == AccessControlType.Allow).ToList();
        Assert.NotEmpty(rules);
        Assert.All(rules, r =>
        {
            Assert.True((r.FileSystemRights & FileSystemRights.ReadData) != 0);
            Assert.True((r.FileSystemRights & FileSystemRights.WriteData) == 0);
            Assert.True((r.FileSystemRights & FileSystemRights.Delete) == 0);
            Assert.True((r.FileSystemRights & FileSystemRights.DeleteSubdirectoriesAndFiles) == 0);
        });
        Assert.Null(ProtectedDirectory.FindAclProblem(dir));   // 没有不可信主体持有写权限
        Assert.False(ProtectedDirectory.RestrictConfigDir(Path.Combine(_t.Root, "not-created"), Array.Empty<SecurityIdentifier>()));
    }

    [Fact]
    public async Task Service_response_carries_the_index_pending_flag()
    {
        using var ms = new MemoryStream();
        await ElevationProtocol.WriteAsync(ms, new ElevationResponse(true, "已恢复到 X", "X", IndexPending: true), default);
        ms.Position = 0;
        var back = await ElevationProtocol.ReadAsync<ElevationResponse>(ms, default);
        Assert.NotNull(back);
        Assert.True(back!.IndexPending);
        Assert.Equal("X", back.Payload);

        // 旧服务的应答没有这个字段：按 false 处理
        using var old = new MemoryStream();
        var legacy = System.Text.Encoding.UTF8.GetBytes("{\"ok\":true,\"msg\":\"已恢复到 X\"}");
        old.Write(BitConverter.GetBytes(legacy.Length));
        old.Write(legacy);
        old.Position = 0;
        var legacyBack = await ElevationProtocol.ReadAsync<ElevationResponse>(old, default);
        Assert.NotNull(legacyBack);
        Assert.False(legacyBack!.IndexPending);
    }

    [Fact]
    public void Restore_succeeds_with_a_warning_when_the_index_mark_cannot_be_written()
    {
        using var db = CleanSweepDb.InMemory();
        var qRoot = Path.Combine(_t.Root, "Q");
        var q = new Quarantine(db, null, _ => qRoot);
        var file = _t.File(@"restore-mark\a.bin", "aaaa");
        var entry = q.MoveIn(file, isDirectory: false, 4, "test", "batch", "a");
        Execute(db, "CREATE TRIGGER fail_mark BEFORE UPDATE ON quarantine_items WHEN NEW.restored_at IS NOT NULL BEGIN SELECT RAISE(ABORT, 'simulated mark failure'); END");

        var restored = q.Restore(entry.Id);

        // 文件已经恢复：不能因为索引标记写不进去就报失败
        Assert.Equal(file, restored, ignoreCase: true);
        Assert.Equal("aaaa", File.ReadAllText(file));
        Assert.Contains("simulated mark failure", q.LastIndexWarning);
        Assert.Single(q.ListActive());   // 标记没写进去，记录还在

        q.Reconcile([qRoot]);            // 下次启动核对时清理
        Assert.Empty(q.ListActive());
    }

    [Fact]
    public void Config_is_stored_in_a_directory_writable_only_by_administrators()
    {
        var dataDir = _t.Dir("data-dir");
        var account = new SecurityIdentifier("S-1-5-21-111111111-222222222-333333333-12345");
        var config = new ElevationConfig { AllowedSids = { account.Value } };

        config.SaveTo(dataDir);

        Assert.True(File.Exists(ElevationConfig.PathFor(dataDir)));
        var dirRules = new DirectoryInfo(ElevationConfig.ConfigDirFor(dataDir)).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => r.IdentityReference == account && r.AccessControlType == AccessControlType.Allow).ToList();
        Assert.NotEmpty(dirRules);
        Assert.All(dirRules, r => Assert.True((r.FileSystemRights & (FileSystemRights.WriteData | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles)) == 0));

        // 配置文件自己也是登记用户只读（通过句柄设置目录权限时不会传播到已有文件，所以文件权限是单独设置的）
        var fileRules = new FileInfo(ElevationConfig.PathFor(dataDir)).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => r.IdentityReference == account && r.AccessControlType == AccessControlType.Allow).ToList();
        Assert.NotEmpty(fileRules);
        Assert.All(fileRules, r => Assert.True((r.FileSystemRights & (FileSystemRights.WriteData | FileSystemRights.Delete)) == 0));

        // 普通权限进程读得到，登记用户原样返回
        var back = ElevationConfig.LoadFrom(dataDir, elevated: false);
        Assert.Equal(new[] { account.Value }, back.RegisteredSids().Select(s => s.Value));
    }

    [Fact]
    public void Elevated_load_migrates_the_legacy_config_and_normalizes_the_directory()
    {
        var dataDir = _t.Dir("legacy-dir");
        var account = "S-1-5-21-111111111-222222222-333333333-12345";
        var legacy = ElevationConfig.LegacyPathFor(dataDir);
        File.WriteAllText(legacy, "{\"AllowedSids\":[\"" + account + "\"],\"AllowedClientExePaths\":[],\"RequireSignedClient\":false}");
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(legacy).SetAccessControl(security);

        var config = ElevationConfig.LoadFrom(dataDir, elevated: true);

        Assert.Equal(new[] { account }, config.RegisteredSids().Select(s => s.Value));
        Assert.False(File.Exists(legacy));
        Assert.True(File.Exists(ElevationConfig.PathFor(dataDir)));

        // 登记用户的完全控制又出现在配置目录和配置文件上时（数据目录 ACL 变化传播过来），提权进程下一次读取把它们规范回只读。
        // 测试进程不是提权的：先给自己完全控制，模拟提权令牌在配置目录与配置文件上的权限。
        var configDir = new DirectoryInfo(ElevationConfig.ConfigDirFor(dataDir));
        var accountSid = new SecurityIdentifier(account);
        GrantSelfFullControl(configDir.FullName, isDirectory: true);
        GrantSelfFullControl(ElevationConfig.PathFor(dataDir), isDirectory: false);
        var dirSecurity = configDir.GetAccessControl();
        dirSecurity.AddAccessRule(new FileSystemAccessRule(accountSid, FileSystemRights.FullControl, AccessControlType.Allow));
        configDir.SetAccessControl(dirSecurity);
        var fileSecurity = new FileInfo(ElevationConfig.PathFor(dataDir)).GetAccessControl();
        fileSecurity.AddAccessRule(new FileSystemAccessRule(accountSid, FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(ElevationConfig.PathFor(dataDir)).SetAccessControl((FileSecurity)fileSecurity);
        Assert.NotNull(ProtectedDirectory.FindAclProblem(configDir.FullName));
        Assert.False(ProtectedDirectory.IsTrustedConfigFile(ElevationConfig.PathFor(dataDir)));

        var again = ElevationConfig.LoadFrom(dataDir, elevated: true);

        Assert.Equal(new[] { account }, again.RegisteredSids().Select(s => s.Value));
        Assert.Null(ProtectedDirectory.FindAclProblem(configDir.FullName));
        Assert.True(ProtectedDirectory.IsTrustedConfigFile(ElevationConfig.PathFor(dataDir)));
        var fileRules = new FileInfo(ElevationConfig.PathFor(dataDir)).GetAccessControl()
            .GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>()
            .Where(r => r.IdentityReference == accountSid && r.AccessControlType == AccessControlType.Allow).ToList();
        Assert.NotEmpty(fileRules);
        Assert.All(fileRules, r => Assert.True((r.FileSystemRights & (FileSystemRights.WriteData | FileSystemRights.Delete)) == 0));
    }

    [Fact]
    public void Legacy_config_with_broad_write_access_is_restricted_and_migrated()
    {
        var dataDir = _t.Dir("legacy-broad");
        var account = "S-1-5-21-111111111-222222222-333333333-12345";
        var legacy = ElevationConfig.LegacyPathFor(dataDir);
        File.WriteAllText(legacy, "{\"AllowedSids\":[\"" + account + "\"]}");
        var security = new FileSecurity();
        security.SetAccessRuleProtection(true, false);
        security.AddAccessRule(new FileSystemAccessRule(WindowsIdentity.GetCurrent().User!, FileSystemRights.FullControl, AccessControlType.Allow));
        // 已发布版本的配置就是这个样子：所有者是安装者，登记用户的完全控制从数据目录继承过来
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(account), FileSystemRights.FullControl, AccessControlType.Allow));
        new FileInfo(legacy).SetAccessControl(security);
        Assert.False(ProtectedDirectory.IsTrustedConfigFile(legacy));

        var config = ElevationConfig.LoadFrom(dataDir, elevated: true);

        Assert.Equal(new[] { account }, config.RegisteredSids().Select(s => s.Value));
        Assert.False(File.Exists(legacy));
        Assert.True(File.Exists(ElevationConfig.PathFor(dataDir)));
    }

    [Fact]
    public void Machine_config_directory_is_a_sibling_of_the_data_directory()
    {
        // 登记用户对数据目录有"删除子文件"权限，能把里面的子目录改名挪走；并列目录的父目录不给他们这个权限
        var configDir = ElevationConfig.ConfigDirFor(AppPaths.MachineDataDir);
        Assert.Equal(Path.Combine(Path.GetDirectoryName(AppPaths.MachineDataDir)!, "CleanSweep.Elevation"), configDir);
        Assert.False(configDir.StartsWith(AppPaths.MachineDataDir + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase));

        // 其他数据目录（不共用机器目录）仍放在自己的 config 子目录里
        var userDir = Path.Combine(_t.Root, "user-data");
        Assert.Equal(Path.Combine(userDir, "config"), ElevationConfig.ConfigDirFor(userDir));
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(string name, uint access, FileShare share, IntPtr security, FileMode disposition, uint flags, IntPtr template);

    /// <summary>以带删除权限的方式打开目录：别的程序这样打开时，我们的写句柄不共享删除，会遇到共享冲突。</summary>
    private static SafeFileHandle OpenDirectoryWithDeleteAccess(string dir) =>
        CreateFileW(@"\\?\" + dir, 0x80 | 0x1 | 0x20 | 0x00010000, FileShare.ReadWrite | FileShare.Delete, IntPtr.Zero, FileMode.Open, 0x02000000, IntPtr.Zero);

    /// <summary>测试进程不是提权的：给自己完全控制，模拟提权令牌在配置目录或配置文件上的权限。</summary>
    private static void GrantSelfFullControl(string path, bool isDirectory)
    {
        var me = WindowsIdentity.GetCurrent().User!;
        if (isDirectory)
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
            new DirectoryInfo(path).SetAccessControl(security);
        }
        else
        {
            var security = new FileSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, AccessControlType.Allow));
            new FileInfo(path).SetAccessControl(security);
        }
    }

    [Fact]
    public void Config_directory_lock_applies_to_the_opened_directory_not_to_the_path()
    {
        var root = _t.Dir("swap-lock");
        var dir = Path.Combine(root, "CleanSweep.Elevation");
        var moved = dir + ".moved";
        var victim = Path.Combine(root, "victim");
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(victim);
        var me = WindowsIdentity.GetCurrent().User!;
        GrantSelfFullControl(victim, isDirectory: true);

        // 默认不共享删除：持有句柄期间目录不能被改名，竞态在第一步就被挡住
        using (var d = ConfigDirectory.Open(dir))
        {
            Assert.Throws<IOException>(() => Directory.Move(dir, moved));
            Assert.False(d.IsReparsePoint);
            Assert.True(d.IsDirectory);
            Assert.True(d.HasTrustedOwner);
        }

        // 最坏情况：别人已经持有句柄，目录在核对之后被改名，原位置换成指向 victim 的联接
        using (var d = ConfigDirectory.Open(dir, FileShare.ReadWrite | FileShare.Delete))
        {
            Directory.Move(dir, moved);
            Assert.True(TestEnv.TryCreateJunction(dir, victim));

            d.Restrict(Array.Empty<SecurityIdentifier>());

            // 设置落在被改名的目录上；联接目标（victim）的权限没有被动过
            var victimRules = new DirectoryInfo(victim).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
            Assert.Contains(victimRules, r => r.IdentityReference == me && r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl);
            Assert.True(new DirectoryInfo(victim).GetAccessControl().AreAccessRulesProtected);
            Assert.True(new DirectoryInfo(moved).GetAccessControl().AreAccessRulesProtected);
            Assert.Null(ProtectedDirectory.FindAclProblem(moved));
        }
    }

    [Fact]
    public void Config_files_are_created_and_renamed_relative_to_the_directory_handle()
    {
        var root = _t.Dir("swap-file");
        var dir = Path.Combine(root, "CleanSweep.Elevation");
        var moved = dir + ".moved";
        var victim = Path.Combine(root, "victim");
        Directory.CreateDirectory(dir);
        Directory.CreateDirectory(victim);

        using var d = ConfigDirectory.Open(dir, FileShare.ReadWrite | FileShare.Delete);
        Directory.Move(dir, moved);
        Assert.True(TestEnv.TryCreateJunction(dir, victim));

        using (var stream = d.CreateFile("elevation.json.abc12345.tmp"))
        {
            stream.Write("{}"u8);
            stream.Flush();
            d.Rename(stream.SafeFileHandle, "elevation.json");
        }

        // 文件落在被改名的目录里，联接目标里什么都没有
        Assert.True(File.Exists(Path.Combine(moved, "elevation.json")));
        Assert.Empty(Directory.GetFileSystemEntries(victim));

        using var handle = d.OpenFile("elevation.json");
        Assert.NotNull(handle);
        using var stream2 = new FileStream(handle!, FileAccess.Read);
        using var reader = new StreamReader(stream2);
        Assert.Equal("{}", reader.ReadToEnd());
    }

    [Fact]
    public void Config_directory_junction_is_rejected_and_its_target_is_left_alone()
    {
        var dataDir = _t.Dir("junction-data");
        var victim = _t.Dir("junction-victim");
        var configDir = ElevationConfig.ConfigDirFor(dataDir);
        Assert.True(TestEnv.TryCreateJunction(configDir, victim));
        GrantSelfFullControl(victim, isDirectory: true);
        var me = WindowsIdentity.GetCurrent().User!;

        var ex = Assert.Throws<IOException>(() => new ElevationConfig { AllowedSids = { "S-1-5-21-111111111-222222222-333333333-12345" } }.SaveTo(dataDir));
        Assert.Contains("重解析点", ex.Message);

        Assert.Empty(Directory.GetFileSystemEntries(victim));
        var victimRules = new DirectoryInfo(victim).GetAccessControl().GetAccessRules(true, true, typeof(SecurityIdentifier)).Cast<FileSystemAccessRule>().ToList();
        Assert.Contains(victimRules, r => r.IdentityReference == me && r.AccessControlType == AccessControlType.Allow && (r.FileSystemRights & FileSystemRights.FullControl) == FileSystemRights.FullControl);
        Assert.True(PathGuard.IsReparsePoint(configDir));
    }

    [Fact]
    public void Config_directory_emptiness_is_read_from_the_opened_directory()
    {
        var dir = _t.Dir("emptiness");
        using (var d = ConfigDirectory.Open(dir))
        {
            Assert.True(d.IsEmpty());
            Assert.Null(d.OpenFile("elevation.json"));
            using var stream = d.CreateFile("elevation.json.abc12345.tmp");
            // 仅新建：同名文件已存在时失败
            Assert.Throws<IOException>(() => d.CreateFile("elevation.json.abc12345.tmp"));
        }
        using (var d = ConfigDirectory.Open(dir)) Assert.False(d.IsEmpty());

        // 名为 elevation.json 的目录不是普通文件
        File.Delete(Path.Combine(dir, "elevation.json.abc12345.tmp"));
        Directory.CreateDirectory(Path.Combine(dir, "elevation.json"));
        using (var d = ConfigDirectory.Open(dir))
        {
            Assert.False(d.IsEmpty());
            Assert.Null(d.OpenFile("elevation.json"));
        }

        Assert.Throws<IOException>(() => ConfigDirectory.Open(Path.Combine(_t.Root, "no-such-dir")));
        var file = _t.File("not-a-directory.txt");
        Assert.Throws<IOException>(() => ConfigDirectory.Open(file));
    }

    [Fact]
    public void Saving_the_config_twice_replaces_the_file_and_leaves_no_temporary_files()
    {
        var dataDir = _t.Dir("save-twice");
        var first = "S-1-5-21-111111111-222222222-333333333-1";
        var second = "S-1-5-21-111111111-222222222-333333333-2";
        new ElevationConfig { AllowedSids = { first } }.SaveTo(dataDir);
        // 测试进程不是提权的：第二次保存前给自己完全控制，模拟提权令牌
        GrantSelfFullControl(ElevationConfig.ConfigDirFor(dataDir), isDirectory: true);
        new ElevationConfig { AllowedSids = { second } }.SaveTo(dataDir);

        var back = ElevationConfig.LoadFrom(dataDir, elevated: false);
        Assert.Equal(new[] { second }, back.RegisteredSids().Select(s => s.Value));
        Assert.Single(Directory.GetFiles(ElevationConfig.ConfigDirFor(dataDir)));
    }

    [Fact]
    public void Saving_the_config_fails_cleanly_when_a_directory_named_like_the_config_file_exists()
    {
        var dataDir = _t.Dir("save-blocked");
        var configDir = ElevationConfig.ConfigDirFor(dataDir);
        Directory.CreateDirectory(Path.Combine(configDir, "elevation.json", "inner"));
        File.WriteAllText(Path.Combine(configDir, "elevation.json", "inner", "x.txt"), "x");

        var ex = Assert.Throws<IOException>(() => new ElevationConfig { AllowedSids = { "S-1-5-21-111111111-222222222-333333333-12345" } }.SaveTo(dataDir));
        Assert.Contains("elevation.json", ex.Message);
        // 临时文件已按句柄删除，没有留下
        Assert.Empty(Directory.GetFiles(configDir, "*.tmp"));
    }

    [Fact]
    public void Elevated_load_does_not_need_write_access_when_the_directory_is_already_locked()
    {
        var dataDir = _t.Dir("readonly-load");
        var account = "S-1-5-21-111111111-222222222-333333333-12345";
        new ElevationConfig { AllowedSids = { account } }.SaveTo(dataDir);

        // 登记用户的进程以"只共享读"的方式持有配置目录：服务启动只读打开，不受影响
        using (File.OpenHandle(ElevationConfig.ConfigDirFor(dataDir), FileMode.Open, FileAccess.Read, FileShare.Read, (FileOptions)0x02000000))
        {
            var config = ElevationConfig.LoadFrom(dataDir, elevated: true);
            Assert.Equal(new[] { account }, config.RegisteredSids().Select(s => s.Value));
            Assert.Null(ElevationConfig.LastLoadError);
        }
    }

    [Fact]
    public void Config_with_a_utf8_bom_is_still_read()
    {
        var dataDir = _t.Dir("bom");
        var account = "S-1-5-21-111111111-222222222-333333333-12345";
        new ElevationConfig { AllowedSids = { account } }.SaveTo(dataDir);
        // 管理员用会加 BOM 的编辑器改过配置文件（权限不变）
        GrantSelfFullControl(ElevationConfig.PathFor(dataDir), isDirectory: false);
        File.WriteAllText(ElevationConfig.PathFor(dataDir), "{\"AllowedSids\":[\"" + account + "\"]}", new System.Text.UTF8Encoding(true));

        var config = ElevationConfig.LoadFrom(dataDir, elevated: true);

        Assert.Equal(new[] { account }, config.RegisteredSids().Select(s => s.Value));
    }

    [Fact]
    public async Task Config_directory_open_and_rename_wait_out_handles_held_by_other_programs()
    {
        var dir = _t.Dir("transient");
        var file = Path.Combine(dir, "elevation.json");
        File.WriteAllText(file, "old");

        // 别的程序以带删除权限的方式短暂打开目录：我们的写句柄不共享删除，要等它松开
        var holder = OpenDirectoryWithDeleteAccess(dir);
        var release = Task.Run(async () => { await Task.Delay(300); holder.Dispose(); });
        var sw = System.Diagnostics.Stopwatch.StartNew();
        using var d = ConfigDirectory.Open(dir);
        Assert.True(sw.ElapsedMilliseconds >= 150, "应当重试过，而不是一次就成功");
        await release;

        // 读者只共享读：覆盖改名要等它松开
        var reader = File.OpenHandle(file, FileMode.Open, FileAccess.Read, FileShare.Read);
        var releaseReader = Task.Run(async () => { await Task.Delay(300); reader.Dispose(); });
        sw.Restart();
        using (var stream = d.CreateFile("elevation.json.abc12345.tmp"))
        {
            stream.Write("new"u8);
            stream.Flush();
            d.Rename(stream.SafeFileHandle, "elevation.json");
        }
        Assert.True(sw.ElapsedMilliseconds >= 150, "应当重试过，而不是一次就成功");
        await releaseReader;
        Assert.Equal("new", File.ReadAllText(file));

        // 别的程序以不共享的方式短暂打开配置文件：读取要等它松开
        var writer = File.OpenHandle(file, FileMode.Open, FileAccess.Write, FileShare.None);
        var releaseWriter = Task.Run(async () => { await Task.Delay(300); writer.Dispose(); });
        sw.Restart();
        using (var handle = d.OpenFile("elevation.json")) Assert.NotNull(handle);
        Assert.True(sw.ElapsedMilliseconds >= 150, "应当重试过，而不是一次就成功");
        await releaseWriter;
    }

    [Fact]
    public void Tightening_refuses_a_directory_that_was_swapped_after_the_read_only_open()
    {
        var root = _t.Dir("swap-tighten");
        var dir = Path.Combine(root, "CleanSweep.Elevation");
        var moved = dir + ".moved";
        Directory.CreateDirectory(dir);

        // 只读句柄共享删除：核对之后目录被改名，原位置换成了另一个目录（所有者是当前用户，可信）
        using var d = ConfigDirectory.Open(dir, FileShare.ReadWrite | FileShare.Delete, writeAccess: false);
        Directory.Move(dir, moved);
        Directory.CreateDirectory(dir);

        var ex = Assert.Throws<IOException>(() => d.RestrictWithWriteAccess(Array.Empty<SecurityIdentifier>()));
        Assert.Contains("已不是原来那个目录", ex.Message);
        // 换上去的目录权限没有被改
        Assert.False(new DirectoryInfo(dir).GetAccessControl().AreAccessRulesProtected);

        // 原来的目录回到原位置后照常收紧
        Directory.Move(dir, dir + ".second");
        Directory.Move(moved, dir);
        using var writable = d.RestrictWithWriteAccess(Array.Empty<SecurityIdentifier>());
        Assert.True(new DirectoryInfo(dir).GetAccessControl().AreAccessRulesProtected);
    }
}
