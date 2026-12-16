using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace CleanSweep.Core.Safety;

/// <summary>
/// 只允许 SYSTEM、Administrators 与当前用户访问的目录：隔离区根、程序数据目录（索引、注册表备份）。
/// 这些目录里的内容会被提权运行的程序信任并写回系统，不能让其他本地进程改得动。
/// 可信的判定不只看所有者：已存在的目录还要核对 DACL，任何其他主体持有写权限都视为不可信，
/// 所有者可信时尝试收紧权限修复，修复不了就拒绝使用。
/// </summary>
public static class ProtectedDirectory
{
    private const FileSystemRights WriteRights =
        FileSystemRights.WriteData | FileSystemRights.AppendData | FileSystemRights.WriteAttributes |
        FileSystemRights.WriteExtendedAttributes | FileSystemRights.Delete | FileSystemRights.DeleteSubdirectoriesAndFiles |
        FileSystemRights.ChangePermissions | FileSystemRights.TakeOwnership;

    public static bool IsElevated()
    {
        if (!OperatingSystem.IsWindows()) return false;
        try
        {
            using var identity = WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 确保目录存在且可信：已存在的目录不能是重解析点，所有者必须是 SYSTEM、Administrators 或当前用户，
    /// DACL 不能给其他主体写权限（不满足时尝试收紧，失败即拒绝）；新建目录必须成功设置 ACL（NTFS 上失败即删除并抛出）。
    /// </summary>
    /// <param name="trustedSids">除 SYSTEM、Administrators 与当前用户外还信任的主体。提权服务用它登记已安装的交互用户：
    /// 普通权限界面建的隔离区根目录（所有者是用户）要能被服务使用，服务自己建的目录也要让这些用户能写。</param>
    public static void EnsureTrusted(string dir, bool hidden = false, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        bool created = false;
        if (Directory.Exists(dir))
        {
            if (PathGuard.IsReparsePoint(dir))
                throw new IOException($"目录是重解析点，拒绝使用：{dir}");
            VerifyOwner(dir, trustedSids);
            VerifyAcl(dir, repair: true, trustedSids);
            EnsureWritable(dir, trustedSids);
        }
        else
        {
            Directory.CreateDirectory(dir);
            created = true;
        }

        if (hidden)
        {
            try
            {
                File.SetAttributes(dir, FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System | FileAttributes.NotContentIndexed);
            }
            catch
            {
                // 属性设置失败不影响功能
            }
        }

        if (created && !RestrictAcl(dir, trustedSids) && IsNtfs(dir))
        {
            try { Directory.Delete(dir); } catch { }
            throw new IOException($"无法为目录设置访问权限，拒绝使用：{dir}");
        }
    }

    /// <summary>目录所有者是否是 SYSTEM、Administrators 或当前用户（读不到所有者、目录是重解析点时为 false）。</summary>
    public static bool HasTrustedOwner(string dir)
    {
        if (!OperatingSystem.IsWindows() || !IsNtfs(dir)) return true;
        try
        {
            var info = new DirectoryInfo(dir);
            if (PathGuard.IsReparsePoint(info.Attributes)) return false;
            return info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) is SecurityIdentifier owner && IsTrustedIdentity(owner);
        }
        catch
        {
            return false;
        }
    }

    public static void VerifyOwner(string dir, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        if (!OperatingSystem.IsWindows() || !IsNtfs(dir)) return;
        if (PathGuard.IsReparsePoint(new DirectoryInfo(dir).Attributes)) throw new IOException($"目录是重解析点，拒绝使用：{dir}");
        SecurityIdentifier? owner;
        try
        {
            owner = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
        }
        catch (Exception ex)
        {
            throw new IOException($"无法读取目录所有者：{ex.Message}（{dir}）");
        }
        if (owner is null) throw new IOException($"目录没有所有者信息：{dir}");

        if (!IsTrustedIdentity(owner, trustedSids))
            throw new IOException($"目录 {dir} 的所有者（{owner}）不可信，拒绝使用。请以管理员身份删除该目录后重试。");
    }

    /// <summary>
    /// 目录所有者不是 SYSTEM / Administrators 时尝试改成 Administrators（提权安装时调用）。
    /// 提权服务以 SYSTEM 运行时只认这两个所有者；改不了或复核不过返回 false，调用方应放弃启动服务。
    /// </summary>
    public static bool TrySetTrustedOwner(string dir)
    {
        if (!OperatingSystem.IsWindows() || !Directory.Exists(dir) || !IsNtfs(dir)) return true;
        try
        {
            var info = new DirectoryInfo(dir);
            if (PathGuard.IsReparsePoint(info.Attributes)) return false;
            var current = info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            if (current is not null && (current.IsWellKnown(WellKnownSidType.LocalSystemSid) || current.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)))
                return true;
            var security = new DirectorySecurity();
            security.SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            info.SetAccessControl(security);
            var after = info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) as SecurityIdentifier;
            return after is not null && after.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid);
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 核对 DACL：除 SYSTEM、Administrators、当前用户外，任何主体都不得持有写类权限，且不能继承父目录的规则
    /// （卷根默认给 Authenticated Users 建子目录的权限）。repair 为 true 时先尝试用 <see cref="RestrictAcl"/> 收紧再复查。
    /// </summary>
    public static void VerifyAcl(string dir, bool repair, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        if (!OperatingSystem.IsWindows() || !IsNtfs(dir)) return;

        var problem = FindAclProblem(dir, trustedSids);
        if (problem is null) return;

        if (repair && RestrictAcl(dir, trustedSids))
        {
            problem = FindAclProblem(dir, trustedSids);
            if (problem is null) return;
        }

        throw new IOException($"目录 {dir} 的访问权限不可信（{problem}），拒绝使用。请以管理员身份删除该目录后重试。");
    }

    /// <summary>返回 null 表示 DACL 可信，否则为问题描述。</summary>
    internal static string? FindAclProblem(string dir, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        DirectorySecurity security;
        try
        {
            security = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
        }
        catch (Exception ex)
        {
            return $"无法读取权限：{ex.Message}";
        }

        if (!security.AreAccessRulesProtected)
            return "继承了父目录的权限";

        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            if ((rule.FileSystemRights & WriteRights) == 0 && (rule.FileSystemRights & FileSystemRights.FullControl) != FileSystemRights.FullControl) continue;
            if (rule.IdentityReference is SecurityIdentifier sid && IsTrustedIdentity(sid, trustedSids)) continue;
            return $"{rule.IdentityReference} 拥有写权限";
        }
        return null;
    }

    /// <summary>
    /// 可信主体（SYSTEM、Administrators、当前用户与 <paramref name="trustedSids"/>）必须各自持有写权限：缺了就用 <see cref="RestrictAcl"/> 补齐，补不上拒绝使用。
    /// 没有这一步，把某个登记用户从 ACL 里修掉之后没人会把他加回来，普通权限界面从此用不了共享目录。
    /// </summary>
    private static void EnsureWritable(string dir, IReadOnlyCollection<SecurityIdentifier>? trustedSids)
    {
        if (!OperatingSystem.IsWindows() || !IsNtfs(dir)) return;
        var missing = FindMissingWriters(dir, trustedSids);
        if (missing.Count == 0) return;
        if (RestrictAcl(dir, trustedSids) && FindMissingWriters(dir, trustedSids).Count == 0) return;
        throw new IOException($"目录 {dir} 没有给 {string.Join("、", missing)} 写权限，拒绝使用。请以管理员身份运行一次 FatalCleaner 修复权限。");
    }

    /// <summary>
    /// 配置文件（elevation.json）是否可信：所有者必须是 SYSTEM、Administrators 或当前用户，可写者也只能是这三者。
    /// 数据目录收紧之前别人放进去或改过的配置不能信——读它的人会把写它的人登记成可信用户。
    /// </summary>
    public static bool IsTrustedConfigFile(string path)
    {
        if (!OperatingSystem.IsWindows()) return true;
        FileSecurity security;
        try
        {
            if (PathGuard.IsReparsePoint(File.GetAttributes(path))) return false;
            security = new FileInfo(path).GetAccessControl(AccessControlSections.Owner | AccessControlSections.Access);
        }
        catch
        {
            return false;
        }
        if (security.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !IsTrustedIdentity(owner)) return false;
        foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
        {
            if (rule.AccessControlType != AccessControlType.Allow) continue;
            if ((rule.FileSystemRights & WriteRights) == 0 && (rule.FileSystemRights & FileSystemRights.FullControl) != FileSystemRights.FullControl) continue;
            if (rule.IdentityReference is not SecurityIdentifier sid || !IsTrustedIdentity(sid)) return false;
        }
        return true;
    }

    /// <summary>
    /// 把旧位置上的配置文件收紧成只有 SYSTEM 与 Administrators 可写。所有者必须是 SYSTEM、Administrators 或当前用户。
    /// 只用于升级迁移：已发布版本的 elevation.json 在共用的数据目录根下，继承了登记用户的完全控制；
    /// 迁到受保护的配置目录之后就不再需要。
    /// </summary>
    public static bool RestrictLegacyConfigFile(string path)
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            if (PathGuard.IsReparsePoint(File.GetAttributes(path))) return false;
            var info = new FileInfo(path);
            if (info.GetAccessControl(AccessControlSections.Owner).GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner || !IsTrustedIdentity(owner)) return false;

            var security = new FileSecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, AccessControlType.Allow));
            // 调用者自己（普通权限）留一条只读：收紧之后它还要接着读这个文件
            var me = WindowsIdentity.GetCurrent().User;
            if (me is not null && !me.IsWellKnown(WellKnownSidType.LocalSystemSid) && !me.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid))
                security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.Read, AccessControlType.Allow));
            info.SetAccessControl(security);
            return true;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// 服务配置目录：只有 SYSTEM 与 Administrators 可写，<paramref name="readers"/> 只有读取与执行（不能新建、删除或改写里面的文件）。
    /// 目录不存在、是重解析点或所有者不可信时返回 false（别人预先建的目录不能用来放配置）。
    /// 核对与设置作用在同一个目录句柄上（<see cref="ConfigDirectory"/>）：两步之间目录被换成联接也不会改到别处。
    /// </summary>
    public static bool RestrictConfigDir(string dir, IReadOnlyCollection<SecurityIdentifier> readers)
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            using var d = ConfigDirectory.Open(dir);
            if (d.IsReparsePoint || !d.HasTrustedOwner) return false;
            d.Restrict(readers);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private const int SeFileObject = 1;
    private const uint OwnerSecurityInformation = 0x1;
    private const uint DaclSecurityInformation = 0x4;
    private const uint ProtectedDaclSecurityInformation = 0x20000000;

    /// <summary>句柄指向的对象的所有者；读不到时返回 null。</summary>
    internal static SecurityIdentifier? ReadOwner(SafeFileHandle handle)
    {
        if (GetSecurityInfo(handle, SeFileObject, OwnerSecurityInformation, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out var sd) != 0) return null;
        try
        {
            return sd == IntPtr.Zero ? null : ReadDescriptor(sd)?.Owner;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }

    /// <summary>句柄指向的对象的所有者是 SYSTEM、Administrators 或当前用户。</summary>
    internal static bool HasTrustedOwner(SafeFileHandle handle) => ReadOwner(handle) is { } owner && IsTrustedIdentity(owner);

    /// <summary>把句柄指向的对象的所有者改成指定主体；失败时抛出 IOException。</summary>
    internal static void SetOwner(SafeFileHandle handle, SecurityIdentifier owner)
    {
        var bytes = new byte[owner.BinaryLength];
        owner.GetBinaryForm(bytes, 0);
        var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            var status = SetSecurityInfo(handle, SeFileObject, OwnerSecurityInformation, pin.AddrOfPinnedObject(), IntPtr.Zero, IntPtr.Zero, IntPtr.Zero);
            if (status != 0) throw new IOException($"无法设置所有者：{new Win32Exception((int)status).Message}", (int)status);
        }
        finally
        {
            pin.Free();
        }
    }

    /// <summary>
    /// 允许型 ACE：普通、对象限定与条件型（回调）都按"允许"处理。条件型 ACE 的条件无法在这里求值，按"可能生效"从宽处理：
    /// 带写权限就当它可写。
    /// </summary>
    private static bool IsAllowAce(KnownAce ace) =>
        ace.AceType is AceType.AccessAllowed or AceType.AccessAllowedObject or AceType.AccessAllowedCallback or AceType.AccessAllowedCallbackObject;

    /// <summary>
    /// 配置文件（elevation.json）是否可信：所有者必须是 SYSTEM、Administrators 或当前用户，可写者也只能是这三者。核对的是句柄指向的文件本身。
    /// </summary>
    internal static bool IsTrustedConfigFile(SafeFileHandle handle)
    {
        if (!OperatingSystem.IsWindows()) return true;
        IntPtr sd = IntPtr.Zero;
        try
        {
            if (GetSecurityInfo(handle, SeFileObject, OwnerSecurityInformation | DaclSecurityInformation, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd) != 0 || sd == IntPtr.Zero) return false;
            if (ReadDescriptor(sd) is not RawSecurityDescriptor raw) return false;
            if (raw.Owner is not SecurityIdentifier owner || !IsTrustedIdentity(owner)) return false;
            if (raw.DiscretionaryAcl is not RawAcl dacl) return false;
            foreach (var ace in dacl)
            {
                if (ace is not KnownAce known || !IsAllowAce(known)) continue;
                var rights = (FileSystemRights)known.AccessMask;
                if ((rights & WriteRights) == 0 && (rights & FileSystemRights.FullControl) != FileSystemRights.FullControl) continue;
                if (known.SecurityIdentifier is not SecurityIdentifier sid || !IsTrustedIdentity(sid)) return false;
            }
            return true;
        }
        catch
        {
            return false;
        }
        finally
        {
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }

    /// <summary>
    /// 句柄指向的配置目录是否已经是受保护状态：不继承父目录权限，只有 SYSTEM 与 Administrators 可写，<paramref name="readers"/> 可读。
    /// 读不到、不是受保护状态、有其他可写者或缺少登记用户的读取权限时都返回 false（调用方据此决定是否需要改权限）。
    /// </summary>
    internal static bool IsConfigDacl(SafeFileHandle handle, IReadOnlyCollection<SecurityIdentifier> readers)
    {
        if (!OperatingSystem.IsWindows()) return true;
        IntPtr sd = IntPtr.Zero;
        try
        {
            if (GetSecurityInfo(handle, SeFileObject, DaclSecurityInformation, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out sd) != 0 || sd == IntPtr.Zero) return false;
            if (ReadDescriptor(sd) is not RawSecurityDescriptor raw || raw.DiscretionaryAcl is not RawAcl dacl) return false;
            if ((raw.ControlFlags & ControlFlags.DiscretionaryAclProtected) == 0) return false;
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var writers = new List<SecurityIdentifier>();
            var readable = new List<SecurityIdentifier>();
            foreach (var ace in dacl)
            {
                if (ace is not KnownAce known || !IsAllowAce(known)) continue;
                if (known.SecurityIdentifier is not SecurityIdentifier sid) return false;
                var rights = (FileSystemRights)known.AccessMask;
                if ((rights & WriteRights) != 0 || (rights & FileSystemRights.FullControl) == FileSystemRights.FullControl)
                {
                    if (sid != system && sid != admins) return false;
                    if (!writers.Contains(sid)) writers.Add(sid);
                }
                else if ((rights & FileSystemRights.ReadData) != 0 && !readable.Contains(sid)) readable.Add(sid);
            }
            return writers.Contains(system) && writers.Contains(admins) && readers.All(readable.Contains);
        }
        catch
        {
            return false;
        }
        finally
        {
            if (sd != IntPtr.Zero) LocalFree(sd);
        }
    }

    /// <summary>
    /// 把句柄指向的配置目录或配置文件的权限替换成受保护的 DACL：SYSTEM 与 Administrators 完全控制，登记用户只读。
    /// 目录的 ACE 可被其中的文件继承，文件本身的不继承。
    /// <paramref name="callerMayWrite"/> 为 true 时，非提权的调用者在目录上额外保留写权限，供它在目录里新建配置文件；
    /// 写完后的最终一次调用不带这个参数。提权调用者凭 Administrators 就能写，不需要额外授权。
    /// </summary>
    internal static void SetConfigDacl(SafeFileHandle handle, bool isDirectory, IReadOnlyCollection<SecurityIdentifier> readers, bool callerMayWrite)
    {
        FileSystemSecurity security = isDirectory ? new DirectorySecurity() : new FileSecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        var inherit = isDirectory ? InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit : InheritanceFlags.None;
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        security.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null), FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        foreach (var sid in readers)
            security.AddAccessRule(new FileSystemAccessRule(sid, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
        // 调用者自己（普通权限）也要读得到：它在令牌里不是 SYSTEM / Administrators，没有 ACE 就读不了配置
        var me = WindowsIdentity.GetCurrent().User;
        if (me is not null && !me.IsWellKnown(WellKnownSidType.LocalSystemSid) && !me.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid) && !readers.Contains(me))
        {
            security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.ReadAndExecute, inherit, PropagationFlags.None, AccessControlType.Allow));
            if (callerMayWrite && isDirectory && !IsElevated())
                security.AddAccessRule(new FileSystemAccessRule(me, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
        }

        var bytes = security.GetSecurityDescriptorBinaryForm();
        var pin = GCHandle.Alloc(bytes, GCHandleType.Pinned);
        try
        {
            // 用带控制标志（SE_DACL_PROTECTED）的完整自相对安全描述符：经句柄调用 SetSecurityInfo 时 PROTECTED_DACL 标志不生效，
            // 目录仍会继承父目录的权限（实测），SetKernelObjectSecurity 则按描述符里的标志设置。
            var ok = SetKernelObjectSecurity(handle, DaclSecurityInformation | ProtectedDaclSecurityInformation, pin.AddrOfPinnedObject());
            if (!ok) throw new IOException($"无法设置配置目录或配置文件的访问权限：{new Win32Exception(Marshal.GetLastWin32Error()).Message}");
        }
        finally
        {
            pin.Free();
        }
    }

    /// <summary><see cref="SetConfigDacl"/> 的不抛出版本：设置失败返回 false。</summary>
    internal static bool TrySetConfigDacl(SafeFileHandle handle, bool isDirectory, IReadOnlyCollection<SecurityIdentifier> readers)
    {
        try { SetConfigDacl(handle, isDirectory, readers, callerMayWrite: false); return true; }
        catch { return false; }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

    [DllImport("advapi32.dll")]
    private static extern uint GetSecurityDescriptorLength(IntPtr securityDescriptor);

    /// <summary>把 GetSecurityInfo 返回的自相对安全描述符拷成字节后解析；解析不了返回 null。</summary>
    private static RawSecurityDescriptor? ReadDescriptor(IntPtr sd)
    {
        try
        {
            var length = GetSecurityDescriptorLength(sd);
            if (length == 0 || length > 64 * 1024) return null;
            var bytes = new byte[length];
            Marshal.Copy(sd, bytes, 0, (int)length);
            return new RawSecurityDescriptor(bytes, 0);
        }
        catch
        {
            return null;
        }
    }

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint SetSecurityInfo(SafeFileHandle handle, int objectType, uint securityInfo, IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl);

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern bool SetKernelObjectSecurity(SafeFileHandle handle, uint securityInformation, IntPtr securityDescriptor);

    [DllImport("kernel32.dll")]
    private static extern IntPtr LocalFree(IntPtr handle);

    /// <summary>返回没有写权限的可信主体（值形式）；读不到 DACL 时返回一条说明。</summary>
    internal static List<string> FindMissingWriters(string dir, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        var required = new List<SecurityIdentifier>
        {
            new(WellKnownSidType.LocalSystemSid, null),
            new(WellKnownSidType.BuiltinAdministratorsSid, null),
        };
        var me = WindowsIdentity.GetCurrent().User;
        if (me is not null && !required.Contains(me)) required.Add(me);
        if (trustedSids is not null)
            foreach (var sid in trustedSids)
                if (!required.Contains(sid)) required.Add(sid);

        var writers = new List<SecurityIdentifier>();
        try
        {
            var security = new DirectoryInfo(dir).GetAccessControl(AccessControlSections.Access);
            foreach (FileSystemAccessRule rule in security.GetAccessRules(true, true, typeof(SecurityIdentifier)))
            {
                if (rule.AccessControlType != AccessControlType.Allow) continue;
                if ((rule.FileSystemRights & WriteRights) == 0 && (rule.FileSystemRights & FileSystemRights.FullControl) != FileSystemRights.FullControl) continue;
                if (rule.IdentityReference is SecurityIdentifier sid && !writers.Contains(sid)) writers.Add(sid);
            }
        }
        catch (Exception ex)
        {
            return new List<string> { "无法读取权限：" + ex.Message };
        }
        return required.Where(s => !writers.Contains(s)).Select(s => s.Value).ToList();
    }

    /// <summary>
    /// 用户账户 SID：本机 / 域账户（S-1-5-21-…）与 Azure AD 账户（S-1-12-1、S-1-12-2）。
    /// S-1-5-21 下的域组同样算（不区分）；Azure AD 的组、应用、服务主体（S-1-12-3 起）不算。
    /// </summary>
    public static bool IsUserAccountSid(SecurityIdentifier sid) =>
        sid.IsAccountSid() || sid.Value.StartsWith("S-1-12-1-", StringComparison.Ordinal) || sid.Value.StartsWith("S-1-12-2-", StringComparison.Ordinal);

    internal static bool IsTrustedIdentity(SecurityIdentifier sid, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        if (sid.IsWellKnown(WellKnownSidType.LocalSystemSid) || sid.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) return true;
        try
        {
            var me = WindowsIdentity.GetCurrent().User;
            if (me is not null && sid == me) return true;
        }
        catch
        {
            return false;
        }
        return trustedSids is not null && trustedSids.Contains(sid);
    }

    public static bool IsNtfs(string dir)
    {
        try { return string.Equals(new DriveInfo(Path.GetPathRoot(dir)!).DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase); }
        catch { return false; }
    }

    /// <summary>去掉继承，只保留 SYSTEM、Administrators、当前用户（以及 <paramref name="trustedSids"/>）的完全控制。</summary>
    public static bool RestrictAcl(string dir, IReadOnlyCollection<SecurityIdentifier>? trustedSids = null)
    {
        if (!OperatingSystem.IsWindows()) return true;
        try
        {
            var security = new DirectorySecurity();
            security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);

            const InheritanceFlags inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;

            void Allow(IdentityReference id) =>
                security.AddAccessRule(new FileSystemAccessRule(id, FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));

            Allow(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null));
            Allow(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null));
            var me = WindowsIdentity.GetCurrent().User;
            if (me is not null) Allow(me);
            if (trustedSids is not null)
                foreach (var sid in trustedSids)
                    if (sid != me) Allow(sid);

            new DirectoryInfo(dir).SetAccessControl(security);
            return true;
        }
        catch
        {
            return false;
        }
    }
}
