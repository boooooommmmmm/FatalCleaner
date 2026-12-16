using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using CleanSweep.Core.Cleaning;
using Microsoft.Win32.SafeHandles;

namespace CleanSweep.Core.Safety;

/// <summary>
/// 配置目录的句柄级操作。打开之后，核对、收编、设置权限，以及在目录里新建、改名、读取文件，都作用在同一个目录句柄上。
/// 按路径"先核对、再设置"有竞态：别人可以在两步之间把目录改名，在原位置放一个指向别处的目录联接，
/// 设置就落到联接目标上（提权进程会改掉别的目录的权限）。
/// 要改权限或写文件的句柄以"不跟随重解析点、不共享删除"的方式打开：操作期间别人既不能把目录换成联接，也不能把它改名。
/// 只读句柄不需要这些，申请的权限也只限读取，不会与"只共享读"的持有者冲突。
/// </summary>
internal sealed class ConfigDirectory : IDisposable
{
    private const uint FileListDirectory = 0x1;
    private const uint FileAddFile = 0x2;
    private const uint FileAddSubdirectory = 0x4;
    private const uint DeleteChild = 0x40;
    private const uint FileReadAttributes = 0x80;
    private const uint FileTraverse = 0x20;
    private const uint Delete = 0x00010000;
    private const uint ReadControl = 0x00020000;
    private const uint WriteDac = 0x00040000;
    private const uint WriteOwner = 0x00080000;
    private const uint Synchronize = 0x00100000;
    private const uint FileFlagBackupSemantics = 0x02000000;
    private const uint FileFlagOpenReparsePoint = 0x00200000;
    private const uint FileAttributeDirectory = 0x10;
    private const uint FileAttributeReparsePoint = 0x400;

    private const uint FileReadData = 0x1;
    private const uint FileWriteData = 0x2;
    private const uint FileAppendData = 0x4;
    private const uint FileWriteEa = 0x10;
    private const uint FileWriteAttributes = 0x100;
    private const uint FileShareRead = 0x1;
    private const uint FileShareDelete = 0x4;
    private const int ErrorAccessDenied = 5;
    private const uint FileCreate = 2;
    private const uint FileOpen = 1;
    private const uint FileNonDirectoryFile = 0x40;
    private const uint FileSynchronousIoNonAlert = 0x80;
    private const uint FileOpenReparsePoint = 0x00200000;
    private const uint ObjCaseInsensitive = 0x40;
    private const int StatusObjectNameNotFound = unchecked((int)0xC0000034);
    private const int StatusFileIsADirectory = unchecked((int)0xC00000BA);
    private const int StatusSharingViolation = unchecked((int)0xC0000043);
    private const int StatusNoSuchFile = unchecked((int)0xC000000F);
    private const int ErrorSharingViolation = 32;
    private const int MaxAttempts = 5;       // 共享冲突时重试次数
    private const int RetryDelayMs = 200;    // 合计最多等 1 秒
    private const int ErrorNoMoreFiles = 18;
    private const int FileIdBothDirectoryRestartInfo = 11;
    private const int FileIdInfo = 18;
    private const int FileDispositionInformation = 13;

    private readonly SafeFileHandle _handle;

    private ConfigDirectory(string path, SafeFileHandle handle)
    {
        Path = path;
        _handle = handle;
    }

    public string Path { get; }

    /// <summary>打开目录本身（不跟随重解析点）。目录不存在、不是目录或没有权限时抛出 IOException。</summary>
    /// <param name="share">默认不共享删除：操作期间别人不能把目录改名或换成联接。测试用它模拟"别人已经持有句柄"的最坏情况。</param>
    /// <param name="writeAccess">是否申请修改权限（改权限、改所有者、新建文件）。只读打开只申请读取权限，不会与"只共享读"的持有者冲突，用于不需要改权限的读取。</param>
    public static ConfigDirectory Open(string dir, FileShare share = FileShare.ReadWrite, bool writeAccess = true)
    {
        var access = FileReadAttributes | FileTraverse | FileListDirectory | ReadControl;
        if (writeAccess) access |= FileAddFile | FileAddSubdirectory | DeleteChild | WriteDac | WriteOwner;
        for (var attempt = 0; ; attempt++)
        {
            var handle = CreateFileW(Extended(dir), access, share, IntPtr.Zero, FileMode.Open, FileFlagBackupSemantics | FileFlagOpenReparsePoint, IntPtr.Zero);
            if (!handle.IsInvalid)
            {
                var result = new ConfigDirectory(dir, handle);
                if (!result.IsDirectory)
                {
                    result.Dispose();
                    throw new IOException($"配置目录 {dir} 不是目录");
                }
                return result;
            }
            var err = Marshal.GetLastWin32Error();
            handle.Dispose();
            // 别的程序（备份、杀毒）或登记用户的进程可能短暂以不共享写 / 删除的方式打开目录：等一下再试
            if (err == ErrorSharingViolation && attempt < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
                continue;
            }
            // 共享冲突：合法目录也可能被杀毒、备份或登记用户的进程短暂占用，提示先重试；一直占用才可能是别人预先建好并占着的目录
            var hint = err switch
            {
                ErrorSharingViolation => "。该目录正被其他程序占用，请稍后重试；如果一直如此，请以管理员身份删除该目录后重新安装",
                ErrorAccessDenied => "。没有权限打开该目录，它可能被别人预先建好并设置了权限，请以管理员身份删除后重新安装",
                _ => "",
            };
            throw new IOException($"无法打开配置目录：{new Win32Exception(err).Message}（{dir}）{hint}", err);
        }
    }

    public bool IsDirectory => (Info().FileAttributes & FileAttributeDirectory) != 0;

    /// <summary>句柄指向的目录本身是不是重解析点（目录联接、符号链接）。</summary>
    public bool IsReparsePoint => (Info().FileAttributes & FileAttributeReparsePoint) != 0;

    public SecurityIdentifier? Owner => ProtectedDirectory.ReadOwner(_handle);

    public bool HasTrustedOwner => Owner is { } owner && ProtectedDirectory.IsTrustedIdentity(owner);

    /// <summary>目录里除 "." 和 ".." 之外没有任何条目。读不到时按"不为空"处理。</summary>
    public bool IsEmpty()
    {
        // 一次调用返回缓冲区里放得下的所有条目（按 NextEntryOffset 串起来）；"." 与 ".." 之后的第一条真实条目一定放得下。
        // 下面的字段偏移按 64 位布局（FILE_ID_BOTH_DIR_INFO：NextEntryOffset 在 0，FileNameLength 在 60，FileName 在 104）。
        const int size = 4096;
        var buf = Marshal.AllocHGlobal(size);
        try
        {
            if (!GetFileInformationByHandleEx(_handle, FileIdBothDirectoryRestartInfo, buf, size))
                return Marshal.GetLastWin32Error() == ErrorNoMoreFiles;
            for (var p = buf; ; p += Marshal.ReadInt32(p))
            {
                var name = Marshal.PtrToStringUni(p + 104, Marshal.ReadInt32(p, 60) / 2);
                if (name is not ("." or "..")) return false;
                if (Marshal.ReadInt32(p) == 0) return true;
            }
        }
        finally
        {
            Marshal.FreeHGlobal(buf);
        }
    }

    /// <summary>把目录所有者改成指定主体；失败时抛出 IOException。</summary>
    public void SetOwner(SecurityIdentifier owner) => ProtectedDirectory.SetOwner(_handle, owner);

    /// <summary>所有者不是 SYSTEM / Administrators 时尝试改成 Administrators；改不了就保留原所有者。</summary>
    public void TryNormalizeOwner()
    {
        var owner = Owner;
        if (owner is null || owner.IsWellKnown(WellKnownSidType.LocalSystemSid) || owner.IsWellKnown(WellKnownSidType.BuiltinAdministratorsSid)) return;
        try { SetOwner(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null)); }
        catch { /* 改不了就保留原所有者（调用者自己）：数据目录的同类规范化失败会让安装报错，服务启动时也会再核对 */ }
    }

    /// <summary>把目录权限替换成"只有 SYSTEM 与 Administrators 可写、登记用户只读"的受保护 DACL；失败时抛出 IOException。需要带修改权限的句柄。</summary>
    public void Restrict(IReadOnlyCollection<SecurityIdentifier> readers, bool callerMayWrite = false) =>
        ProtectedDirectory.SetConfigDacl(_handle, isDirectory: true, readers, callerMayWrite);

    /// <summary>目录权限是否已经是"受保护、只有 SYSTEM 与 Administrators 可写、<paramref name="readers"/> 可读"的状态。按句柄核对，不需要修改权限。</summary>
    public bool IsRestrictedAs(IReadOnlyCollection<SecurityIdentifier> readers) => ProtectedDirectory.IsConfigDacl(_handle, readers);

    /// <summary>
    /// 把目录权限规范成受保护状态，当前句柄可以是只读的：用带修改权限的句柄重新打开（重新核对所有者与重解析点）再设置。
    /// 返回带修改权限的句柄，调用方负责关闭；同一次操作里后续还要改权限时直接用它，不再重新打开。
    /// </summary>
    public ConfigDirectory RestrictWithWriteAccess(IReadOnlyCollection<SecurityIdentifier> readers)
    {
        var writable = Open(Path);
        if (writable.IsReparsePoint || !writable.HasTrustedOwner)
        {
            writable.Dispose();
            throw new IOException($"配置目录 {Path} 不可信（所有者不对或是重解析点）");
        }
        // 只读句柄共享删除，重新打开之前目录可能已被改名并换成另一个：权限只能设回原来那个目录
        switch (CompareObjects(this, writable))
        {
            case SameObject.Different:
                writable.Dispose();
                throw new IOException($"配置目录 {Path} 已不是原来那个目录（读取期间被改名或替换）");
            case SameObject.Unknown:
                writable.Dispose();
                throw new IOException($"无法读取配置目录 {Path} 的文件标识，不能确认它仍是原来那个目录");
        }
        try
        {
            writable.Restrict(readers);
            return writable;
        }
        catch
        {
            writable.Dispose();
            throw;
        }
    }

    /// <summary>句柄指向的文件本身是不是重解析点（符号链接、目录联接）。读不到属性时按"是"处理。</summary>
    public static bool IsReparseFile(SafeFileHandle file) =>
        !GetFileInformationByHandle(file, out var info) || (info.FileAttributes & FileAttributeReparsePoint) != 0;

    /// <summary>在目录里新建文件（仅新建，已存在即失败）。返回写方式的流，流关闭时文件句柄随之关闭。</summary>
    public FileStream CreateFile(string name)
    {
        var handle = CreateRelative(name,
            FileWriteData | FileAppendData | FileWriteAttributes | FileWriteEa | FileReadAttributes | ReadControl | WriteDac | WriteOwner | Delete | Synchronize,
            shareAccess: 0, FileCreate, FileNonDirectoryFile | FileSynchronousIoNonAlert, out var status);
        if (handle is null)
            throw new IOException($"无法在配置目录里新建文件：{new Win32Exception((int)RtlNtStatusToDosError(status)).Message}（{Path}\\{name}）");
        return new FileStream(handle, FileAccess.Write);
    }

    /// <summary>以只读、不跟随重解析点的方式打开目录里的文件；不存在或不是普通文件（名为它的目录）时返回 null。调用方负责关闭句柄。</summary>
    /// <param name="writableDacl">同时申请修改权限（用于收紧文件权限）。</param>
    public SafeFileHandle? OpenFile(string name, bool writableDacl = false)
    {
        for (var attempt = 0; ; attempt++)
        {
            // 共享删除：读取期间安装器可以覆盖改名（读者拿着的旧文件在句柄关闭前仍然有效），不会互相挡住
            var handle = CreateRelative(name, FileReadData | FileReadAttributes | ReadControl | Synchronize | (writableDacl ? WriteDac : 0), FileShareRead | FileShareDelete, FileOpen,
                FileNonDirectoryFile | FileOpenReparsePoint | FileSynchronousIoNonAlert, out var status);
            if (handle is not null) return handle;
            if (status is StatusObjectNameNotFound or StatusNoSuchFile or StatusFileIsADirectory) return null;
            // 杀毒、备份或安装器短暂以不共享读的方式打开配置文件：等一下再试
            if (status == StatusSharingViolation && attempt < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
                continue;
            }
            throw new IOException($"无法打开配置文件：{new Win32Exception((int)RtlNtStatusToDosError(status)).Message}（{Path}\\{name}）");
        }
    }

    /// <summary>把目录里已打开的文件改名为 <paramref name="name"/>（覆盖同名文件）。目标名相对于目录句柄解析。</summary>
    public void Rename(SafeFileHandle file, string name)
    {
        // 别的进程（杀毒、备份，或还没走句柄级读取的旧读者）短暂占用目标文件时，覆盖改名会失败：重试几次。
        // 目标被占用时内核返回"拒绝访问"（目标是个目录时也是），所以两种错误码都重试。
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                HandleMove.Rename(file, _handle, name, replace: true);
                return;
            }
            catch (Win32Exception ex) when (ex.NativeErrorCode is ErrorAccessDenied or ErrorSharingViolation && attempt < MaxAttempts)
            {
                Thread.Sleep(RetryDelayMs);
            }
        }
    }

    /// <summary>删除目录里已打开的文件。</summary>
    public void DeleteFile(SafeFileHandle file)
    {
        var info = Marshal.AllocHGlobal(1);
        try
        {
            Marshal.WriteByte(info, 0, 1);   // FILE_DISPOSITION_INFO.DeleteFile = TRUE
            var status = NtSetInformationFile(file, out _, info, 1, FileDispositionInformation);
            if (status != 0) throw new Win32Exception((int)RtlNtStatusToDosError(status));
        }
        finally
        {
            Marshal.FreeHGlobal(info);
        }
    }

    public void Dispose() => _handle.Dispose();

    private BY_HANDLE_FILE_INFORMATION Info()
    {
        if (!GetFileInformationByHandle(_handle, out var info))
            throw new IOException($"无法读取配置目录的属性：{new Win32Exception(Marshal.GetLastWin32Error()).Message}（{Path}）");
        return info;
    }

    private enum SameObject { Same, Different, Unknown }

    /// <summary>两个句柄是否指向同一个对象（卷序列号与 128 位文件 ID 相同）。读不到文件 ID 时返回 <see cref="SameObject.Unknown"/>。</summary>
    private static SameObject CompareObjects(ConfigDirectory a, ConfigDirectory b)
    {
        // GetFileInformationByHandle 的 FileIndex 在 Windows 11 24H2 起返回 0（实测），不能用来比较对象
        var size = (uint)Marshal.SizeOf<FILE_ID_INFO>();
        if (!GetFileInformationByHandleEx(a._handle, FileIdInfo, out var ia, size) || !GetFileInformationByHandleEx(b._handle, FileIdInfo, out var ib, size)) return SameObject.Unknown;
        return ia.VolumeSerialNumber == ib.VolumeSerialNumber && ia.FileIdLow == ib.FileIdLow && ia.FileIdHigh == ib.FileIdHigh ? SameObject.Same : SameObject.Different;
    }

    /// <summary>以"目录句柄 + 相对名"打开文件：目标只相对于这个目录解析，路径被换成联接也写不到别处。</summary>
    private SafeFileHandle? CreateRelative(string name, uint access, uint shareAccess, uint disposition, uint options, out int status)
    {
        if (string.IsNullOrEmpty(name) || name.IndexOfAny(new[] { '\\', '/', ':' }) >= 0 || name is "." or "..")
            throw new ArgumentException("文件名非法", nameof(name));

        var namePtr = Marshal.StringToHGlobalUni(name);
        var unicode = Marshal.AllocHGlobal(Marshal.SizeOf<UNICODE_STRING>());
        try
        {
            var us = new UNICODE_STRING { Length = (ushort)(name.Length * 2), MaximumLength = (ushort)((name.Length + 1) * 2), Buffer = namePtr };
            Marshal.StructureToPtr(us, unicode, false);
            var attributes = new OBJECT_ATTRIBUTES
            {
                Length = Marshal.SizeOf<OBJECT_ATTRIBUTES>(),
                RootDirectory = _handle.DangerousGetHandle(),
                ObjectName = unicode,
                Attributes = ObjCaseInsensitive,
            };
            status = NtCreateFile(out var handle, access, ref attributes, out _, IntPtr.Zero, 0, shareAccess, disposition, options, IntPtr.Zero, 0);
            if (status < 0 || handle is null || handle.IsInvalid)
            {
                handle?.Dispose();
                return null;
            }
            return handle;
        }
        finally
        {
            Marshal.FreeHGlobal(unicode);
            Marshal.FreeHGlobal(namePtr);
        }
    }

    /// <summary>\\?\ 扩展路径前缀，支持长路径。</summary>
    private static string Extended(string path) =>
        path.StartsWith(@"\\", StringComparison.Ordinal) ? @"\\?\UNC\" + path[2..] : @"\\?\" + path;

    [StructLayout(LayoutKind.Sequential)]
    private struct BY_HANDLE_FILE_INFORMATION
    {
        public uint FileAttributes;
        public long CreationTime;
        public long LastAccessTime;
        public long LastWriteTime;
        public long ChangeTime;
        public uint VolumeSerialNumber;
        public uint FileSizeHigh;
        public uint FileSizeLow;
        public uint NumberOfLinks;
        public uint FileIndexHigh;
        public uint FileIndexLow;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct UNICODE_STRING
    {
        public ushort Length;
        public ushort MaximumLength;
        public IntPtr Buffer;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct OBJECT_ATTRIBUTES
    {
        public int Length;
        public IntPtr RootDirectory;
        public IntPtr ObjectName;
        public uint Attributes;
        public IntPtr SecurityDescriptor;
        public IntPtr SecurityQualityOfService;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct FILE_ID_INFO
    {
        public ulong VolumeSerialNumber;
        public ulong FileIdLow;
        public ulong FileIdHigh;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct IO_STATUS_BLOCK
    {
        public IntPtr Status;
        public IntPtr Information;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern SafeFileHandle CreateFileW(
        string lpFileName, uint dwDesiredAccess, FileShare dwShareMode, IntPtr lpSecurityAttributes,
        FileMode dwCreationDisposition, uint dwFlagsAndAttributes, IntPtr hTemplateFile);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle hFile, out BY_HANDLE_FILE_INFORMATION lpFileInformation);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass, IntPtr lpFileInformation, uint dwBufferSize);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern bool GetFileInformationByHandleEx(SafeFileHandle hFile, int fileInformationClass, out FILE_ID_INFO lpFileInformation, uint dwBufferSize);

    [DllImport("ntdll.dll")]
    private static extern int NtCreateFile(
        out SafeFileHandle fileHandle, uint desiredAccess, ref OBJECT_ATTRIBUTES objectAttributes, out IO_STATUS_BLOCK ioStatusBlock,
        IntPtr allocationSize, uint fileAttributes, uint shareAccess, uint createDisposition, uint createOptions, IntPtr eaBuffer, uint eaLength);

    [DllImport("ntdll.dll")]
    private static extern int NtSetInformationFile(SafeFileHandle fileHandle, out IO_STATUS_BLOCK ioStatusBlock, IntPtr fileInformation, uint length, int fileInformationClass);

    [DllImport("ntdll.dll")]
    private static extern uint RtlNtStatusToDosError(int status);
}
