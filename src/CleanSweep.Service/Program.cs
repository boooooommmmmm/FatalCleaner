using System.Diagnostics;
using System.Security.Principal;
using System.ServiceProcess;
using CleanSweep.Core.Cleaning;
using CleanSweep.Core.Elevation;
using CleanSweep.Core.Environment;
using CleanSweep.Core.Rules;
using CleanSweep.Core.Safety;
using CleanSweep.Core.Settings;
using CleanSweep.Core.Storage;

namespace CleanSweep.Service;

/// <summary>
/// 提权服务宿主（设计文档 7.4）。以 LocalSystem 运行，只做一件事：在受 ACL 保护的命名管道上接收枚举型指令并交给 Core 执行。
/// 命令行：--install / --uninstall（需要管理员）、--console（前台运行，调试用）、无参数由 SCM 启动。
/// </summary>
public static class Program
{
    public const string ServiceName = "CleanSweepElevation";

    public static int Main(string[] args)
    {
        if (args.Length > 0)
        {
            switch (args[0].ToLowerInvariant())
            {
                case "--install": return Install();
                case "--uninstall": return Uninstall();
                case "--console":
                    using (var host = ElevationHost.Create(Console.WriteLine))
                    {
                        Console.WriteLine($"提权服务前台运行，管道 {host.Server.PipeName}。按回车退出。");
                        Console.ReadLine();
                    }
                    return 0;
                default:
                    Console.Error.WriteLine("用法：CleanSweep.Service [--install | --uninstall | --console]");
                    return 2;
            }
        }

        ServiceBase.Run(new ElevationWindowsService());
        return 0;
    }

    /// <summary>用 sc.exe 注册服务（按需启动，LocalSystem），并把安装者的 SID 与 CleanSweep.exe 路径写入配置。</summary>
    private static int Install()
    {
        if (!ProtectedDirectory.IsElevated())
        {
            Console.Error.WriteLine("需要管理员权限。");
            return 5;
        }
        var exe = System.Environment.ProcessPath!;
        var client = Path.Combine(Path.GetDirectoryName(exe)!, "CleanSweep.exe");
        try
        {
            // 数据目录先按严格规则核对 / 创建；通过后里面的旧配置才可信
            AppPaths.EnsureCreatedForService(() => Array.Empty<string>(), requireRegistration: false);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("数据目录不可用：" + ex.Message);
            return 4;
        }
        var config = ElevationConfig.Load();
        var sid = WindowsIdentity.GetCurrent().User?.Value;
        if (sid is not null && !config.AllowedSids.Contains(sid)) config.AllowedSids.Add(sid);
        if (!config.AllowedClientExePaths.Contains(client, StringComparer.OrdinalIgnoreCase)) config.AllowedClientExePaths.Add(client);
        // 未签名的开发构建：签名要求关闭，发布构建（EV 签名）安装器应把它改回 true
        config.RequireSignedClient = Core.Startup.FileSignature.Inspect(client).State is Core.Startup.SignatureState.Signed or Core.Startup.SignatureState.SignedMicrosoft;
        try
        {
            config.Save();
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("写入服务配置失败：" + ex.Message);
            return 4;
        }
        try
        {
            // 登记的交互用户写进 ACL：服务启动时不会把安装用户从数据目录里修掉
            AppPaths.EnsureCreatedForService(() => config.AllowedSids, requireRegistration: false);
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("数据目录不可用：" + ex.Message);
            return 4;
        }
        // 服务以 SYSTEM 运行时只认 SYSTEM / Administrators 作为数据目录所有者：这里把所有者规范成 Administrators
        if (!ProtectedDirectory.TrySetTrustedOwner(AppPaths.DataDir))
        {
            Console.Error.WriteLine($"无法把数据目录 {AppPaths.DataDir} 的所有者设为 Administrators，提权服务无法启动。");
            return 4;
        }

        // 延迟自动启动：装完就能用，重启后也在；普通权限的界面自己启动不了服务
        var rc = Sc($"create {ServiceName} binPath= \"{exe}\" start= delayed-auto obj= LocalSystem DisplayName= \"FatalCleaner 提权服务\"");
        if (rc != 0)
        {
            Console.WriteLine($"sc.exe create 返回 {rc}");
            return rc;
        }
        Sc($"description {ServiceName} \"FatalCleaner 的提权服务：在受保护的命名管道上执行枚举型清理指令。\"");
        var start = Sc($"start {ServiceName}");
        var online = false;
        for (int i = 0; i < 20 && !online; i++)
        {
            Thread.Sleep(500);
            online = ElevationClient.IsAvailableAsync().GetAwaiter().GetResult();
        }
        Console.WriteLine(online ? "已安装并启动，管道在线。" : $"已安装，但服务未能在 10 秒内上线（sc start 返回 {start}）；请查看事件日志或用 --console 前台运行排查。");
        return online ? 0 : 3;
    }

    private static int Uninstall()
    {
        if (!ProtectedDirectory.IsElevated())
        {
            Console.Error.WriteLine("需要管理员权限。");
            return 5;
        }
        Sc($"stop {ServiceName}");
        var rc = Sc($"delete {ServiceName}");
        Console.WriteLine(rc == 0 ? "已卸载。" : $"sc.exe 返回 {rc}");
        return rc;
    }

    private static int Sc(string args)
    {
        var sc = Path.Combine(System.Environment.SystemDirectory, "sc.exe");
        using var p = Process.Start(new ProcessStartInfo(sc, args) { UseShellExecute = false, RedirectStandardOutput = true, RedirectStandardError = true })!;
        p.WaitForExit(30_000);
        return p.ExitCode;
    }
}

/// <summary>把 Core 服务装配起来并启动管道服务端。</summary>
public sealed class ElevationHost : IDisposable
{
    public required ElevationServer Server { get; init; }
    public required CleanSweepDb Db { get; init; }

    public static ElevationHost Create(Action<string>? console = null)
    {
        // 数据目录先按严格规则核对所有者与 ACL，通过后目录里的服务配置才可信；登记的交互用户随后作为可信主体参与 ACL 核对。
        // 由 SCM 启动时必须已有登记用户；--console 调试没有配置也照常跑，非提权时沿用普通权限的数据目录
        IReadOnlyList<SecurityIdentifier> trustedSids;
        if (AppPaths.Elevated)
            trustedSids = AppPaths.EnsureCreatedForService(() => ElevationConfig.Load().AllowedSids, requireRegistration: console is null);
        else
        {
            AppPaths.EnsureCreated();
            trustedSids = Array.Empty<SecurityIdentifier>();
        }
        var db = new CleanSweepDb(AppPaths.DbPath);
        var log = new OperationLog(db);
        // 已存在的隔离区根按登记用户补齐 ACL：旧版服务建的根只有 SYSTEM 与 Administrators，普通权限界面用不了。
        // 没有登记用户时（--console 调试）不动它，免得把调试用户从根目录里修掉
        if (trustedSids.Count > 0)
        {
            foreach (var drive in DriveInfo.GetDrives().Where(d => d.DriveType == DriveType.Fixed && d.IsReady))
            {
                var root = Path.Combine(drive.RootDirectory.FullName, AppPaths.QuarantineFolderName);
                if (!Directory.Exists(root)) continue;
                try { ProtectedDirectory.EnsureTrusted(root, hidden: true, trustedSids: trustedSids); }
                catch (Exception ex) { try { log.Write(null, "elevation", "quarantine-root", root, 0, false, ex.Message); } catch { } }
            }
        }
        var env = new CurrentUserEnvironmentResolver();
        var guard = new PathGuard(env);
        var whitelist = new Whitelist(AppPaths.WhitelistPath);
        var quarantine = new Quarantine(db, null, null, guard, trustedSids);
        // 与界面相同的规则来源：每次请求都重新定位（内置或在线更新目录）、重新校验签名、按连接方护栏加载；校验失败一条规则都不加载
        RuleLoadResult LoadRules(PathGuard g)
        {
            var location = Core.Integrity.DataSets.LocateInstalled(Core.Integrity.DataKind.Rules, AppPaths.UpdateDir(Core.Integrity.DataKind.Rules));
            if (!location.Verdict.Ok) log.Write(null, "rules", "signature", location.Directory, 0, false, location.Verdict.Reason);
            return new RuleLoader(g).LoadContents(location.Contents);
        }
        var config = ElevationConfig.Load();
        var registered = config.RegisteredSids();
        var requireSignedClient = config.RequireSignedClient;
        // --console 前台调试且没有配置：放行本用户、不要求签名（仅调试模式；正式服务只放行登记用户与管理员，并按配置要求签名）
        if (console is not null && registered.Length == 0)
        {
            registered = new[] { WindowsIdentity.GetCurrent().User! };
            requireSignedClient = false;
        }

        // 白名单每次请求重新读（界面新加的排除项立即生效）；预动作用真实执行器（规则要求先停服务的照停，恢复失败记日志）
        var preActions = new ServicePreActionRunner
        {
            OnRestoreFailure = msg => log.Write(null, "engine", "restore-service", null, 0, false, msg),
        };
        var ops = new ElevatedOperations(quarantine, log, LoadRules, () => new Whitelist(AppPaths.WhitelistPath), preActions: preActions);
        var server = new ElevationServer(ops, new ElevationServerOptions
        {
            AllowedClientSids = new HashSet<string>(registered.Select(s => s.Value)),
            AllowedClientExePaths = new HashSet<string>(config.AllowedClientExePaths, StringComparer.OrdinalIgnoreCase),
            RequireSignedClient = requireSignedClient,
            Log = (msg, ok) =>
            {
                console?.Invoke((ok ? "[ok] " : "[!!] ") + msg);
                try { log.Write(null, "elevation", "pipe", null, 0, ok, msg); } catch { }
            },
        });
        server.Start();
        return new ElevationHost { Server = server, Db = db };
    }

    public void Dispose()
    {
        Server.Dispose();
        Db.Dispose();
    }
}

public sealed class ElevationWindowsService : ServiceBase
{
    private ElevationHost? _host;

    public ElevationWindowsService()
    {
        ServiceName = Program.ServiceName;
        CanStop = true;
        CanPauseAndContinue = false;
        AutoLog = true;
    }

    protected override void OnStart(string[] args)
    {
        _host = ElevationHost.Create();
    }

    protected override void OnStop()
    {
        _host?.Dispose();
        _host = null;
    }
}
