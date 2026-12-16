using System.Security.Principal;
using CleanSweep.Core.Elevation;
using CleanSweep.Core.Safety;

namespace CleanSweep.Core.Storage;

/// <summary>
/// 程序自身的数据目录。
/// 提权运行（含提权服务）时使用 %ProgramData%\CleanSweep 并把权限限制为 SYSTEM、Administrators 与当前用户：
/// 隔离区索引、注册表备份都会被提权进程信任并写回系统，不能放在其他本地进程改得动的位置。
/// 界面以普通权限运行时，若该目录已由同一用户的提权实例创建（ACL 里有自己，能写），就共用同一份数据：
/// 提权实例移入隔离区的文件、做过的备份在普通权限下也能看到；其他用户或目录不存在时退回 %LocalAppData%\CleanSweep。
/// 索引本身始终按不可信输入处理（sidecar、哈希、护栏），同一用户的普通进程能改它不会扩大提权实例的行为范围。
/// </summary>
public static class AppPaths
{
    public static bool Elevated { get; } = ProtectedDirectory.IsElevated();

    public static string MachineDataDir { get; } = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.CommonApplicationData), "CleanSweep");
    public static string UserDataDir { get; } = Path.Combine(System.Environment.GetFolderPath(System.Environment.SpecialFolder.LocalApplicationData), "CleanSweep");

    public static string DataDir { get; } = Elevated ? MachineDataDir : (CanUseMachineDir() ? MachineDataDir : UserDataDir);

    /// <summary>本次启动把用户数据目录迁移到了机器数据目录时，这里是原目录（用于修正备份索引里的路径）。</summary>
    public static string? MigratedFromUserDir { get; private set; }

    /// <summary>
    /// 首次以管理员身份运行时，若此前只以普通权限用过（%LocalAppData%\CleanSweep 存在而 %ProgramData%\CleanSweep 不存在），
    /// 把整个目录搬到 ProgramData：设置、白名单、隔离区索引、注册表备份都跟着走，用户不会在"以管理员身份重新启动"后发现一切归零。
    /// 只在提权、目标不存在、源不是重解析点时进行；搬不动就保留原样，各用各的。
    /// </summary>
    public static void MigrateUserDataIfNeeded()
    {
        if (!Elevated || Directory.Exists(MachineDataDir) || !Directory.Exists(UserDataDir)) return;
        try
        {
            if (PathGuard.IsReparsePoint(UserDataDir)) return;
            Directory.Move(UserDataDir, MachineDataDir);
            MigratedFromUserDir = UserDataDir;
        }
        catch
        {
            MigratedFromUserDir = null;
        }
    }

    /// <summary>共用 ProgramData 目录的条件：目录存在、不是重解析点、能在其中创建文件。</summary>
    private static bool CanUseMachineDir()
    {
        try
        {
            if (!Directory.Exists(MachineDataDir) || PathGuard.IsReparsePoint(MachineDataDir)) return false;
            var probe = Path.Combine(MachineDataDir, ".probe-" + Guid.NewGuid().ToString("N")[..8]);
            using (new FileStream(probe, FileMode.CreateNew, FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose)) { }
            return true;
        }
        catch
        {
            return false;
        }
    }

    public static string DbPath => Path.Combine(DataDir, "cleansweep.db");
    public static string WhitelistPath => Path.Combine(DataDir, "whitelist.json");
    public static string SettingsPath => Path.Combine(DataDir, "settings.json");
    public static string LogDir => Path.Combine(DataDir, "logs");
    public static string RegistryBackupDir => Path.Combine(DataDir, "backups", "registry");

    /// <summary>随程序分发的规则目录。</summary>
    public static string BundledRulesDir => Path.Combine(AppContext.BaseDirectory, "rules");

    /// <summary>随程序分发的应用指纹库目录。</summary>
    public static string BundledFingerprintsDir => Path.Combine(AppContext.BaseDirectory, "fingerprints");

    /// <summary>随程序分发的弹窗规则目录。</summary>
    public static string BundledPopupRulesDir => Path.Combine(AppContext.BaseDirectory, "popups");

    public static string BundledDir(Integrity.DataKind kind) => Path.Combine(AppContext.BaseDirectory, Integrity.DataSets.KindName(kind));

    /// <summary>程序自更新的下载与解压暂存目录。</summary>
    public static string AppUpdateStagingDir => Path.Combine(DataDir, "updates", "app");

    /// <summary>在线更新下载的数据集目录（签名校验通过且版本高于内置时采用）。</summary>
    public static string UpdateDir(Integrity.DataKind kind) => Path.Combine(DataDir, "updates", Integrity.DataSets.KindName(kind));

    /// <summary>hosts 文件备份目录。</summary>
    public static string HostsBackupDir => Path.Combine(DataDir, "backups", "hosts");

    /// <summary>服务优化记录（本程序改过哪些服务、原来的启动类型），恢复只依据它。</summary>
    public static string ServiceTweakRecordsPath => Path.Combine(DataDir, "service-tweaks.json");

    /// <summary>安装监控快照目录。</summary>
    public static string MonitorDir => Path.Combine(DataDir, "monitor");

    public const string QuarantineFolderName = "$CleanSweep.Quarantine";

    /// <summary>提权运行时登记的交互用户（elevation.json 里的账户 SID）；普通权限运行时为 null。</summary>
    public static IReadOnlyList<SecurityIdentifier>? TrustedSids { get; private set; }

    /// <summary>创建数据目录。提权模式下目录必须可信（所有者与 ACL 校验），否则抛出异常由界面提示。</summary>
    public static void EnsureCreated()
    {
        if (Elevated)
        {
            // 先按最严格的规则核对 / 收紧（只有 SYSTEM、Administrators 与当前用户），通过后目录里的 elevation.json 才可信；
            // 再把其中登记的交互用户当作可信主体补进 ACL：别的管理员提权运行或服务启动时不会把他们修掉
            ProtectedDirectory.EnsureTrusted(DataDir);
            TrustedSids = ElevationConfig.Load().RegisteredSids();
            ProtectedDirectory.EnsureTrusted(DataDir, trustedSids: TrustedSids);
            // 与 --install 一致把所有者规范成 Administrators：目录由普通权限实例创建、再迁移过来时，服务（SYSTEM）才认它
            ProtectedDirectory.TrySetTrustedOwner(DataDir);
        }
        else
        {
            Directory.CreateDirectory(DataDir);
            // 与机器数据目录共用时，登记的其他用户也是可信主体：隔离区根的 ACL 里不能把他们修掉。
            // 配置文件本身要先通过所有者与写权限核对，读不到就按没有登记处理
            if (string.Equals(DataDir, MachineDataDir, StringComparison.OrdinalIgnoreCase))
                TrustedSids = ElevationConfig.Load().RegisteredSids();
        }
        Directory.CreateDirectory(LogDir);
    }

    /// <summary>
    /// 提权服务启动时创建 / 校验数据目录，返回可信任的交互用户 SID。三步：先严格核对所有者（SYSTEM / Administrators / 当前身份），
    /// 再按最严格的规则收紧一次——通过后目录里的 elevation.json 才可信；最后把其中登记的交互用户当作可信主体核对并补进 ACL，
    /// 否则服务会把安装用户从 ACL 里修掉，普通权限界面就无法共用同一份索引。数据目录的所有者不接受登记用户：谁能改这个目录，谁就能改服务配置。
    /// <paramref name="requireRegistration"/> 为 true（由 SCM 启动）时，没有登记用户就拒绝启动：
    /// 数据目录被删或配置丢失后，空配置启动会把普通权限界面锁在目录外面，隔离区根也会变成只有 SYSTEM 能写。
    /// </summary>
    public static IReadOnlyList<SecurityIdentifier> EnsureCreatedForService(Func<IEnumerable<string>> loadRegisteredSids, bool requireRegistration = true)
    {
        if (!Elevated) throw new InvalidOperationException("提权服务必须以管理员或 SYSTEM 身份运行");
        var dir = DataDir;
        if (!Directory.Exists(dir))
        {
            if (requireRegistration)
                throw new IOException($"数据目录不存在：{dir}。请重新运行 CleanSweep.Service --install。");
        }
        else
        {
            if (PathGuard.IsReparsePoint(dir)) throw new IOException($"目录是重解析点，拒绝使用：{dir}");
            ProtectedDirectory.VerifyOwner(dir);
            ProtectedDirectory.EnsureTrusted(dir);
        }
        var trusted = ElevationConfig.ParseSids(loadRegisteredSids());
        if (trusted.Length == 0 && requireRegistration)
            throw new IOException($"数据目录 {dir} 里没有登记的交互用户（elevation.json 缺失、损坏或没有有效的账户 SID{(ElevationConfig.LastLoadError is { } reason ? "；" + reason : "")}）。请重新运行 CleanSweep.Service --install。");
        ProtectedDirectory.EnsureTrusted(dir, trustedSids: trusted);
        Directory.CreateDirectory(LogDir);
        return trusted;
    }
}
