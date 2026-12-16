using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using CleanSweep.Core.Safety;
using CleanSweep.Core.Storage;
using Microsoft.Win32.SafeHandles;

namespace CleanSweep.Core.Elevation;

/// <summary>
/// 提权服务的配置：允许连接的用户 SID 与客户端可执行文件路径，安装时由安装者写入。
/// 机器上的配置放在与数据目录并列的 %ProgramData%\CleanSweep.Elevation 里，只有 SYSTEM 与 Administrators 可写，登记用户只读：
/// 登记用户对数据目录有完全控制（共用索引所需），可以改名或删除里面的任何子目录，所以配置不能放在数据目录里面。
/// 非提权且不共用机器数据目录时（--console 调试）放在自己的数据目录下的 config 子目录里。
/// </summary>
public sealed class ElevationConfig
{
    public List<string> AllowedSids { get; set; } = new();
    public List<string> AllowedClientExePaths { get; set; } = new();
    public bool RequireSignedClient { get; set; } = true;

    public static string ConfigDir => ConfigDirFor(AppPaths.DataDir);
    public static string Path => PathFor(AppPaths.DataDir);

    /// <summary>旧版本放在数据目录根下的配置位置；升级后第一次提权运行时迁移到 <see cref="Path"/>。</summary>
    public static string LegacyPath => LegacyPathFor(AppPaths.DataDir);

    internal static string ConfigDirFor(string dataDir) =>
        string.Equals(dataDir, AppPaths.MachineDataDir, StringComparison.OrdinalIgnoreCase)
            ? System.IO.Path.Combine(System.IO.Path.GetDirectoryName(dataDir)!, "CleanSweep.Elevation")
            : System.IO.Path.Combine(dataDir, "config");

    internal static string PathFor(string dataDir) => System.IO.Path.Combine(ConfigDirFor(dataDir), "elevation.json");
    internal static string LegacyPathFor(string dataDir) => System.IO.Path.Combine(dataDir, "elevation.json");

    /// <summary>
    /// 读取配置。配置目录与文件的所有者、可写者任何一项不可信都按"没有配置"处理：
    /// 读它的人会把写它的人登记成可信用户。
    /// 提权进程每次都先把配置目录规范成保护状态（只有 SYSTEM 与 Administrators 可写），再核对文件、读取，最后给登记用户只读权限；
    /// 普通权限进程只在共用机器数据目录时读，不改动任何权限。
    /// </summary>
    public static ElevationConfig Load() => LoadFrom(AppPaths.DataDir, AppPaths.Elevated);

    /// <summary>最近一次读取没有拿到配置时的原因（确实没有配置时为 null），供调用方在拒绝启动或提示时说明。</summary>
    public static string? LastLoadError { get; private set; }

    internal static ElevationConfig LoadFrom(string dataDir, bool elevated)
    {
        LastLoadError = null;
        try
        {
            var path = PathFor(dataDir);
            if (elevated) return LoadElevated(dataDir, path);
            if (!File.Exists(path)) return new ElevationConfig();
            var text = ReadTrustedText(path);
            if (text is null) { LastLoadError = $"配置文件 {path} 不可信（所有者或可写者不对）"; return new ElevationConfig(); }
            return Parse(text);
        }
        catch (Exception ex) { LastLoadError = ex.Message; }
        return new ElevationConfig();
    }

    private static ElevationConfig LoadElevated(string dataDir, string path)
    {
        if (!File.Exists(path)) return MigrateLegacy(dataDir);
        var dir = ConfigDirFor(dataDir);
        try
        {
            // 先只读打开：目录权限已经符合要求时不需要改权限，登记用户的进程持有目录句柄也挡不住服务启动。
            // 核对、读文件都作用在这个目录句柄上，中途目录被换成联接也读不到别处的文件。
            using var d = ConfigDirectory.Open(dir, FileShare.ReadWrite | FileShare.Delete, writeAccess: false);
            ConfigDirectory? writable = null;
            try
            {
                if (d.IsReparsePoint || !d.HasTrustedOwner)
                {
                    LastLoadError = $"配置目录 {dir} 不可信（所有者不对或是重解析点）";
                    return new ElevationConfig();
                }
                // 权限漂移过的目录规范回"只有 SYSTEM 与 Administrators 可写"：确需改权限时用带修改权限的句柄重新打开再设置
                if (!d.IsRestrictedAs(Array.Empty<SecurityIdentifier>())) writable = d.RestrictWithWriteAccess(Array.Empty<SecurityIdentifier>());
                var text = ReadTrustedText(d, out var normalized);
                try
                {
                    if (text is null)
                    {
                        LastLoadError = $"配置文件 {path} 不可信（所有者或可写者不对，或不是普通文件）";
                        return new ElevationConfig();
                    }
                    var config = Parse(text);
                    var registered = config.RegisteredSids();
                    if (registered.Length > 0)
                    {
                        if (!d.IsRestrictedAs(registered))
                        {
                            // 目录刚才已经收紧过（那个句柄还有修改权限）就直接用它，否则重新打开
                            if (writable is null) writable = d.RestrictWithWriteAccess(registered);
                            else writable.Restrict(registered);
                        }
                        // 通过句柄设置目录权限时不会传播到已有文件：漂移后被收紧的配置文件自己也要给登记用户只读
                        if (normalized is not null && !ProtectedDirectory.TrySetConfigDacl(normalized, isDirectory: false, registered))
                        {
                            LastLoadError = $"无法为配置文件 {path} 设置访问权限";
                            return new ElevationConfig();
                        }
                    }
                    return config;
                }
                finally
                {
                    normalized?.Dispose();
                }
            }
            finally
            {
                writable?.Dispose();
            }
        }
        catch (Exception ex)
        {
            LastLoadError = ex.Message;
            return new ElevationConfig();
        }
    }

    /// <summary>
    /// 把旧位置上的配置迁到受保护的配置目录。已发布版本的配置继承了登记用户的完全控制：
    /// 所有者可信时先收紧可写者再读（这是升级前就有的暴露面，迁移后新位置只有 SYSTEM 与 Administrators 能写）；
    /// 所有者不可信（别人放进去的文件）时不迁移，按没有配置处理。
    /// </summary>
    private static ElevationConfig MigrateLegacy(string dataDir)
    {
        var legacyPath = LegacyPathFor(dataDir);
        if (!File.Exists(legacyPath)) return new ElevationConfig();
        var text = ReadTrustedText(legacyPath);
        if (text is null)
        {
            if (!ProtectedDirectory.RestrictLegacyConfigFile(legacyPath))
            {
                LastLoadError = $"旧位置的配置 {legacyPath} 不可信（所有者不对或是重解析点）";
                return new ElevationConfig();
            }
            text = ReadTrustedText(legacyPath);
            if (text is null)
            {
                LastLoadError = $"旧位置的配置 {legacyPath} 不可信（所有者或可写者不对）";
                return new ElevationConfig();
            }
        }
        var legacy = Parse(text);
        if (legacy.RegisteredSids().Length == 0) return new ElevationConfig();
        legacy.SaveTo(dataDir);
        try { File.Delete(legacyPath); } catch { /* 留着也不影响：服务只读新位置 */ }
        return legacy;
    }

    /// <summary>
    /// 按路径读取配置文件：先打开文件流，再按路径核对所有者与可写者，然后从已打开的流读取。不可信时返回 null。
    /// 核对是按路径重新打开的，核对的可能已是另一个文件；这只用于新位置（只有 SYSTEM 与 Administrators 能改名）
    /// 和旧位置（登记用户本来就能改写，已承认的暴露面）。要句柄级核对用 <see cref="ReadTrustedText(ConfigDirectory, out SafeFileHandle?)"/>。
    /// </summary>
    private static string? ReadTrustedText(string path)
    {
        // 共享删除：读取期间安装器可以覆盖改名，不会互相挡住；持有句柄期间文件对象本身换不掉
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read | FileShare.Delete);
        if (!ProtectedDirectory.IsTrustedConfigFile(path)) return null;
        using var reader = new StreamReader(stream, Encoding.UTF8);
        return reader.ReadToEnd();
    }

    /// <summary>
    /// 读取配置目录里的 elevation.json：打开、核对、读取用的是同一个文件句柄，文件相对于目录句柄解析（不跟随重解析点）。
    /// 不存在、不是普通文件、所有者或可写者不可信时返回 null。
    /// 权限从目录漂移到了文件上（所有者可信、可写者过宽）时，把文件收紧成只有 SYSTEM 与 Administrators 可写再复核；
    /// 这时通过 <paramref name="normalized"/> 交出带修改权限的句柄，调用方用它给登记用户只读权限，用完负责关闭。
    /// </summary>
    private static string? ReadTrustedText(ConfigDirectory dir, out SafeFileHandle? normalized)
    {
        normalized = null;
        using (var handle = dir.OpenFile("elevation.json"))
        {
            if (handle is not null && !ConfigDirectory.IsReparseFile(handle) && ProtectedDirectory.IsTrustedConfigFile(handle)) return ReadAll(handle);
        }
        var writable = dir.OpenFile("elevation.json", writableDacl: true);
        if (writable is null || ConfigDirectory.IsReparseFile(writable) || !ProtectedDirectory.HasTrustedOwner(writable)
            || !ProtectedDirectory.TrySetConfigDacl(writable, isDirectory: false, Array.Empty<SecurityIdentifier>())
            || !ProtectedDirectory.IsTrustedConfigFile(writable))
        {
            writable?.Dispose();
            return null;
        }
        normalized = writable;
        try
        {
            return ReadAll(writable);
        }
        catch
        {
            // 读取失败时调用方拿不到内容：句柄在这里关掉，不留给 GC
            normalized = null;
            writable.Dispose();
            throw;
        }
    }

    private static string ReadAll(SafeFileHandle handle)
    {
        var length = RandomAccess.GetLength(handle);
        if (length > 4 * 1024 * 1024) throw new IOException("配置文件过大，拒绝读取");
        var buffer = new byte[(int)length];
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = RandomAccess.Read(handle, buffer.AsSpan(offset), offset);
            if (read == 0) break;
            offset += read;
        }
        var text = new UTF8Encoding(false).GetString(buffer, 0, offset);
        // 管理员用会加 BOM 的编辑器改过配置时，去掉开头的 U+FEFF
        return text.Length > 0 && text[0] == '\uFEFF' ? text[1..] : text;
    }

    private static ElevationConfig Parse(string json) => JsonSerializer.Deserialize<ElevationConfig>(json) ?? new ElevationConfig();

    /// <summary>
    /// 登记的交互用户：只接受账户 SID——本机 / 域账户（S-1-5-21-…）与 Azure AD 账户（S-1-12-1、S-1-12-2）。
    /// Everyone、Authenticated Users、Users、SYSTEM、服务 SID、Azure AD 组 / 应用 / 服务主体，不能让服务把整个目录交给它们。
    /// （S-1-5-21 下的域组同样会通过，这里不区分：能写这个配置文件的只有管理员。）
    /// </summary>
    public SecurityIdentifier[] RegisteredSids() => ParseSids(AllowedSids);

    public static SecurityIdentifier[] ParseSids(IEnumerable<string> values) => values
        .Select(v => { try { return new SecurityIdentifier(v); } catch { return null; } })
        .Where(s => s is not null && ProtectedDirectory.IsUserAccountSid(s!)).Select(s => s!).Distinct().ToArray();

    /// <summary>
    /// 原子写入：先写临时文件再改名，服务启动时不会读到写了一半的配置。
    /// 打开目录、核对、收编、设置权限、新建与改名文件都作用在同一个目录句柄上：中途目录被改名或换成联接，
    /// 只可能让这次写入失败，改不到别处。最后把配置目录规范成只有 SYSTEM 与 Administrators 可写、登记用户只读；
    /// 规范不了就报错，不能把配置留在谁都能改的位置。
    /// </summary>
    public void Save() => SaveTo(AppPaths.DataDir);

    internal void SaveTo(string dataDir)
    {
        var dir = ConfigDirFor(dataDir);
        var path = PathFor(dataDir);
        Directory.CreateDirectory(dir);
        using var d = ConfigDirectory.Open(dir);
        // 目录联接会把这几步带到别处：先看句柄指向的目录本身
        if (d.IsReparsePoint)
            throw new IOException($"配置目录 {dir} 是重解析点，拒绝使用。请以管理员身份删除该目录后重新安装。");
        if (!d.HasTrustedOwner)
        {
            // %ProgramData% 允许标准用户建子目录，不能让他们靠"先建一个空目录"让安装和升级失败：空的收编，非空的拒绝
            if (!d.IsEmpty())
                throw new IOException($"配置目录 {dir} 不是本程序创建的（所有者不可信且不为空），拒绝写入服务配置。请以管理员身份删除该目录后重新安装。");
            d.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            if (!d.HasTrustedOwner)
                throw new IOException($"无法把配置目录 {dir} 的所有者改成 Administrators。请以管理员身份删除该目录后重新安装。");
        }
        else
        {
            // 与数据目录一样把所有者规范成 Administrators：目录由提权用户本人创建时，服务（SYSTEM）才认它
            d.TryNormalizeOwner();
        }

        // 先锁权限再写文件：写文件期间别人动不了这个目录
        d.Restrict(Array.Empty<SecurityIdentifier>(), callerMayWrite: true);
        // 临时文件名带随机后缀并以"仅新建"方式创建；新建与改名都相对于目录句柄，路径被换成联接也写不到别处
        var tmpName = "elevation.json." + Guid.NewGuid().ToString("N")[..8] + ".tmp";
        using (var stream = d.CreateFile(tmpName))
        {
            try
            {
                var json = JsonSerializer.Serialize(this, new JsonSerializerOptions { WriteIndented = true });
                var bytes = new UTF8Encoding(false).GetBytes(json);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush();
                try { ProtectedDirectory.SetOwner(stream.SafeFileHandle, new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)); }
                catch { /* 设不了所有者就保留默认（提权令牌默认是 Administrators）；Load 仍会核对 */ }
                // 文件权限单独设置：通过句柄改目录权限时，可继承的规则不会自动传播到已有文件
                ProtectedDirectory.SetConfigDacl(stream.SafeFileHandle, isDirectory: false, RegisteredSids(), callerMayWrite: false);
                try { d.Rename(stream.SafeFileHandle, "elevation.json"); }
                catch (Exception ex) { throw new IOException($"无法写入配置文件 {path}：{ex.Message}", ex); }
            }
            catch
            {
                try { d.DeleteFile(stream.SafeFileHandle); } catch { }
                throw;
            }
        }
        try { d.Restrict(RegisteredSids()); }
        catch (Exception ex)
        {
            throw new IOException($"无法为配置目录 {dir} 设置访问权限（{ex.Message}），拒绝写入服务配置。请以管理员身份删除该目录后重新安装。", ex);
        }
        // 目录在操作期间被原地改成了重解析点：配置没有落在预期位置，按失败处理
        if (d.IsReparsePoint)
            throw new IOException($"配置目录 {dir} 在写入期间被改成了重解析点，拒绝使用。请以管理员身份删除该目录后重新安装。");
    }
}
