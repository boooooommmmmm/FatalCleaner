using System.Diagnostics.Eventing.Reader;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using CleanSweep.Core.Inventory;
using CleanSweep.Core.Storage;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;

namespace CleanSweep.Core.Uninstall;

/// <summary>
/// 卸载事件监听（设计文档 3.3.4）：RegNotifyChangeKeyValue 监视 Uninstall 键（HKLM 64 / 32、HKCU）与应用商店包仓库，
/// 再加 Windows Installer 事件日志（MsiInstaller 1034 产品已移除）。任一信号触发后去抖 3 秒重新扫描清单，
/// 比对出消失的应用写入卸载历史并抛出事件。只在程序运行期间生效，默认关闭，开启时界面明确告知。
/// </summary>
public sealed class UninstallWatcher : IDisposable
{
    private const int RegNotifyChangeName = 0x1;
    private const int RegNotifyChangeLastSet = 0x4;

    private readonly AppInventory _inventory;
    private readonly UninstallHistory _history;
    private readonly OperationLog _log;
    private Run? _run;

    public UninstallWatcher(AppInventory inventory, UninstallHistory history, OperationLog log)
    {
        _inventory = inventory;
        _history = history;
        _log = log;
    }

    /// <summary>检测到应用消失。在后台线程触发。</summary>
    public event EventHandler<IReadOnlyList<InstalledApp>>? AppsRemoved;

    /// <summary>监听已请求开启且线程仍在运行。请求停止后立即为 false；线程意外退出后也为 false，可以直接重新开启。</summary>
    public bool IsRunning => _run is { StopRequested: false } && _run.Thread is { IsAlive: true };

    /// <summary>一轮监听用到的全部句柄。线程只用自己的这一份：停止超时后旧线程收尾时不会碰新一轮的句柄。</summary>
    private sealed class Run
    {
        public readonly ManualResetEvent Stop = new(false);
        public readonly AutoResetEvent Poke = new(false);
        public readonly List<(RegistryKey Key, AutoResetEvent Event)> Watches = new();
        public EventLogWatcher? EventLog;
        public Thread? Thread;
        public Dictionary<string, InstalledApp> Known = new(StringComparer.OrdinalIgnoreCase);
        public bool StopRequested;
        public bool Released;
    }

    public void Start()
    {
        if (IsRunning) return;
        var run = new Run { Known = _inventory.Scan().Apps.ToDictionary(a => a.Id, a => a, StringComparer.OrdinalIgnoreCase) };

        foreach (var (hive, view, sub) in new[]
                 {
                     (RegistryHive.LocalMachine, RegistryView.Registry64, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                     (RegistryHive.LocalMachine, RegistryView.Registry32, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                     (RegistryHive.CurrentUser, RegistryView.Registry64, @"Software\Microsoft\Windows\CurrentVersion\Uninstall"),
                     (RegistryHive.CurrentUser, RegistryView.Registry64, @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages"),
                 })
        {
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                var key = baseKey.OpenSubKey(sub, RegistryKeyPermissionCheck.ReadSubTree, RegistryRights.Notify | RegistryRights.ReadKey);
                if (key is null) continue;
                var evt = new AutoResetEvent(false);
                Arm(key.Handle, evt);
                run.Watches.Add((key, evt));
            }
            catch (Exception ex)
            {
                LogQuietly("start", $"{hive}\\{sub}", ex);
            }
        }

        try
        {
            var query = new EventLogQuery("Application", PathType.LogName,
                "*[System[Provider[@Name='MsiInstaller'] and (EventID=1034 or EventID=11724)]]");
            run.EventLog = new EventLogWatcher(query);
            run.EventLog.EventRecordWritten += (_, _) => Poke(run);
            run.EventLog.Enabled = true;
        }
        catch (Exception ex)
        {
            run.EventLog = null;
            LogQuietly("start", "eventlog", ex);
        }

        run.Thread = new Thread(() => Loop(run)) { IsBackground = true, Name = "CleanSweep.UninstallWatcher" };
        _run = run;
        try
        {
            run.Thread.Start();
        }
        catch
        {
            _run = null;
            Release(run);
            throw;
        }
        LogQuietly("start", null, null, $"监视 {run.Watches.Count} 个注册表键{(run.EventLog is null ? "" : "与 MsiInstaller 事件")}");
    }

    private static void Poke(Run run)
    {
        try { run.Poke.Set(); } catch (ObjectDisposedException) { }
    }

    private static void Arm(SafeRegistryHandle handle, AutoResetEvent evt)
    {
        var rc = RegNotifyChangeKeyValue(handle, true, RegNotifyChangeName | RegNotifyChangeLastSet, evt.SafeWaitHandle, true);
        if (rc != 0) throw new System.ComponentModel.Win32Exception(rc);
    }

    private void Loop(Run run)
    {
        try
        {
            var handles = new List<WaitHandle> { run.Stop, run.Poke };
            handles.AddRange(run.Watches.Select(w => (WaitHandle)w.Event));
            var arr = handles.ToArray();

            while (true)
            {
                int idx;
                try { idx = WaitHandle.WaitAny(arr); }
                catch (Exception ex) { LogQuietly("wait", null, ex); return; }
                if (idx == 0) return;

                // 去抖：卸载过程会连续改动多次，等 3 秒安静后再扫
                while (true)
                {
                    int again;
                    try { again = WaitHandle.WaitAny(arr, TimeSpan.FromSeconds(3)); }
                    catch (Exception ex) { LogQuietly("wait", null, ex); return; }
                    if (again == WaitHandle.WaitTimeout) break;
                    if (again == 0) return;
                }

                // 通知是一次性的，重新布防（在扫描前，避免漏掉扫描期间的变化）
                foreach (var (key, evt) in run.Watches)
                {
                    try { Arm(key.Handle, evt); } catch { }
                }

                try { Rescan(run); }
                catch (Exception ex) { LogQuietly("rescan", null, ex); }
            }
        }
        finally
        {
            // 线程自己释放这一轮的句柄：Stop 超时返回后，句柄仍然只由还在运行的线程持有，
            // 后台线程上的未处理异常会直接终止进程，所以绝不能在别处提前释放。
            Release(run);
        }
    }

    private void Rescan(Run run)
    {
        var now = _inventory.Scan().Apps.ToDictionary(a => a.Id, a => a, StringComparer.OrdinalIgnoreCase);
        var removed = run.Known.Values.Where(a => !now.ContainsKey(a.Id)).ToList();
        var unrecorded = new List<InstalledApp>();
        foreach (var app in removed)
        {
            try { _history.Record(app, "watcher"); }
            catch (Exception ex) { unrecorded.Add(app); LogQuietly("removed", app.Name, ex); continue; }
            try { _log.Write(null, "uninstall-watch", "removed", app.Name, 0, true, app.Publisher); } catch { }
        }
        // 历史没写进去的应用留到下一轮再比对，避免这次漏掉就永远不记
        foreach (var app in unrecorded) now[app.Id] = app;
        run.Known = now;
        var recorded = removed.Except(unrecorded).ToList();
        if (recorded.Count > 0) AppsRemoved?.Invoke(this, recorded);
    }

    private void LogQuietly(string action, string? target, Exception? ex, string? note = null)
    {
        try { _log.Write(null, "uninstall-watch", action, target, 0, ex is null, note ?? ex?.Message); } catch { }
    }

    public void Stop()
    {
        var run = _run;
        if (run is null) return;
        run.StopRequested = true;
        try { run.Stop.Set(); } catch (ObjectDisposedException) { }
        bool exited;
        try { exited = run.Thread?.Join(TimeSpan.FromSeconds(5)) ?? true; } catch { exited = true; }
        if (exited) _run = null;
        // 线程没在限时内退出也没关系：它只用自己的句柄，退出时自己释放
    }

    public void Dispose()
    {
        var run = _run;
        if (run is null) return;
        run.StopRequested = true;
        try { run.Stop.Set(); } catch (ObjectDisposedException) { }
        bool exited;
        try { exited = run.Thread?.Join(TimeSpan.FromSeconds(5)) ?? true; } catch { exited = true; }
        // 线程没有在限时内退出：进程即将结束，不再释放它还在用的句柄
        if (!exited) return;
        _run = null;
    }

    private static void Release(Run run)
    {
        lock (run)
        {
            if (run.Released) return;
            run.Released = true;
            if (run.EventLog is not null)
            {
                try { run.EventLog.Enabled = false; run.EventLog.Dispose(); } catch { }
                run.EventLog = null;
            }
            foreach (var (key, evt) in run.Watches)
            {
                try { key.Dispose(); } catch { }
                try { evt.Dispose(); } catch { }
            }
            run.Watches.Clear();
            try { run.Stop.Dispose(); } catch { }
            try { run.Poke.Dispose(); } catch { }
        }
    }

    [DllImport("advapi32.dll", SetLastError = false)]
    private static extern int RegNotifyChangeKeyValue(SafeRegistryHandle hKey, bool bWatchSubtree, int dwNotifyFilter, SafeWaitHandle hEvent, bool fAsynchronous);
}
