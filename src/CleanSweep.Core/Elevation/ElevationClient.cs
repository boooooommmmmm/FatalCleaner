using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace CleanSweep.Core.Elevation;

/// <summary>界面侧的提权服务客户端。服务不存在时调用方退回单进程提权模式。</summary>
public static class ElevationClient
{
    public static async Task<ElevationResponse> SendAsync(ElevationRequest request, TimeSpan timeout, string pipeName = ElevationProtocol.DefaultPipeName, CancellationToken ct = default)
    {
        // Identification 级模拟：服务端只能读取我们的身份（SID），不能以我们的身份执行任何操作
        using var pipe = new NamedPipeClientStream(".", pipeName, PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
        using var cts = CancellationTokenSource.CreateLinkedTokenSource(ct);
        cts.CancelAfter(timeout);
        await pipe.ConnectAsync((int)Math.Min(timeout.TotalMilliseconds, int.MaxValue), cts.Token).ConfigureAwait(false);
        // 管道名是固定的，任何本地用户都能先建一个同名管道：连接后先核对管道对象的所有者，再发送请求
        if (!IsTrustedServer(pipe.SafePipeHandle))
            throw new InvalidOperationException("管道服务端不是提权服务进程，拒绝发送请求");
        await ElevationProtocol.WriteAsync(pipe, request, cts.Token).ConfigureAwait(false);
        var response = await ElevationProtocol.ReadAsync<ElevationResponse>(pipe, cts.Token, ElevationProtocol.MaxResponseBytes).ConfigureAwait(false);
        return response ?? new ElevationResponse(false, "服务在回应前断开了连接");
    }

    /// <summary>
    /// 管道对象的所有者必须是 LocalSystem（正式运行的服务），或者是本用户自己的进程（--console 前台调试，没有提权可言）。
    /// 其他用户抢注的管道，所有者是抢注者自己，改不成别人（改所有者需要 SeTakeOwnership / SeRestore 特权）。
    /// 这里只看管道对象、不打开服务端进程：普通权限进程打不开 LocalSystem 进程，
    /// 把"打不开"当成不可信，会让非提权界面永远连不上真正的提权服务。
    /// </summary>
    internal static bool IsTrustedServer(SafePipeHandle pipe)
    {
        var owner = GetKernelObjectOwner(pipe);
        return owner is not null && IsTrustedOwner(owner);
    }

    internal static bool IsTrustedOwner(SecurityIdentifier owner)
    {
        if (owner.IsWellKnown(WellKnownSidType.LocalSystemSid)) return true;
        try { return owner == WindowsIdentity.GetCurrent().User; }
        catch { return false; }
    }

    private static SecurityIdentifier? GetKernelObjectOwner(SafePipeHandle pipe)
    {
        IntPtr owner = IntPtr.Zero, descriptor = IntPtr.Zero;
        var status = GetSecurityInfo(pipe, SeKernelObject, OwnerSecurityInformation, out owner, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, out descriptor);
        if (status != 0) return null;
        try { return owner == IntPtr.Zero ? null : new SecurityIdentifier(owner); }
        finally { if (descriptor != IntPtr.Zero) LocalFree(descriptor); }
    }

    private const int SeKernelObject = 6;
    private const uint OwnerSecurityInformation = 0x1;

    [DllImport("advapi32.dll", SetLastError = true)]
    private static extern uint GetSecurityInfo(SafePipeHandle handle, int objectType, uint securityInfo, out IntPtr owner, IntPtr group, IntPtr dacl, IntPtr sacl, out IntPtr descriptor);

    [DllImport("kernel32.dll", SetLastError = false)]
    private static extern IntPtr LocalFree(IntPtr handle);

    /// <summary>管道对象是否存在（服务未安装时立即返回 false，不必等连接超时）。</summary>
    public static bool PipeExists(string pipeName = ElevationProtocol.DefaultPipeName)
    {
        try { return File.Exists(@"\\.\pipe\" + pipeName); }
        catch { return false; }
    }

    /// <summary>服务是否在线（管道存在且 Ping 成功）。</summary>
    public static async Task<bool> IsAvailableAsync(string pipeName = ElevationProtocol.DefaultPipeName)
    {
        if (!PipeExists(pipeName)) return false;
        try
        {
            var r = await SendAsync(new ElevationRequest(ElevatedOperation.Ping), TimeSpan.FromSeconds(2), pipeName).ConfigureAwait(false);
            return r.Success;
        }
        catch
        {
            return false;
        }
    }
}
