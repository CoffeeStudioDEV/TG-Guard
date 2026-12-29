using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;

namespace TgGuard;

internal static class LaunchPrivileges
{
    internal static bool Elevated
    {
        get
        {
            using var current=WindowsIdentity.GetCurrent();
            return new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator);
        }
    }

    // Only called for a validated public launch action, before creating the tray or opening a volume.
    internal static int RequestAdmin(string command)
    {
        var start=new ProcessStartInfo(Environment.ProcessPath!)
        {
            Verb="runas",UseShellExecute=true,WorkingDirectory=AppContext.BaseDirectory
        };
        start.ArgumentList.Add(command);
        try
        {
            using var instance=Process.Start(start);
            return instance==null ? 1 : 0;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode==1223) { return 2; }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message,"无法以管理员身份启动 TG-Guard",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
    }

    [StructLayout(LayoutKind.Sequential)]
    struct StartupInfo
    {
        public int Size;
        public IntPtr Reserved,Desktop,Title;
        public int X,Y,Width,Height,Columns,Rows,Fill,Flags;
        public ushort Show,ReservedSize;
        public IntPtr ReservedBytes,Input,Output,Error;
    }

    [StructLayout(LayoutKind.Sequential)]
    struct ProcessInfo
    {
        public IntPtr Process,Thread;
        public int Pid,Tid;
    }

    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool SaferCreateLevel(int scope,int level,int flags,out IntPtr policy,IntPtr reserved);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool SaferComputeTokenFromLevel(IntPtr policy,IntPtr current,out SafeAccessTokenHandle token,
        int flags,IntPtr reserved);
    [DllImport("advapi32.dll")]
    static extern bool SaferCloseLevel(IntPtr policy);

    [StructLayout(LayoutKind.Sequential)]
    struct MandatoryLabel { public IntPtr Sid; public uint Attributes; }

    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool SetTokenInformation(SafeAccessTokenHandle token,int kind,ref MandatoryLabel label,int size);

    static SafeAccessTokenHandle NormalUserToken()
    {
        const int SaferScopeUser=2, SaferNormalUser=0x20000, SaferLevelOpen=1;
        if (!SaferCreateLevel(SaferScopeUser,SaferNormalUser,SaferLevelOpen,out var policy,IntPtr.Zero))
            throw new Win32Exception();
        try
        {
            if (!SaferComputeTokenFromLevel(policy,IntPtr.Zero,out var token,0,IntPtr.Zero))
                throw new Win32Exception();
            return token;
        }
        finally { SaferCloseLevel(policy); }
    }

    static void SetMediumIntegrity(SafeAccessTokenHandle token)
    {
        const int TokenIntegrityLevel=25, Integrity=0x20;
        var medium=new SecurityIdentifier("S-1-16-8192");
        var sid=new byte[medium.BinaryLength];
        medium.GetBinaryForm(sid,0);
        var pin=GCHandle.Alloc(sid,GCHandleType.Pinned);
        try
        {
            var label=new MandatoryLabel { Sid=pin.AddrOfPinnedObject(),Attributes=Integrity };
            if (!SetTokenInformation(token,TokenIntegrityLevel,ref label,Marshal.SizeOf<MandatoryLabel>()+sid.Length))
                throw new Win32Exception();
        }
        finally { pin.Free(); }
    }

    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true,ExactSpelling=true)]
    static extern bool CreateProcessAsUserW(SafeAccessTokenHandle token,string application,StringBuilder command,
        IntPtr processAttributes,IntPtr threadAttributes,bool inherit,uint flags,IntPtr environment,
        string directory,ref StartupInfo startup,out ProcessInfo result);

    static SafeAccessTokenHandle ClientToken()
    {
        using var current=WindowsIdentity.GetCurrent(TokenAccessLevels.Query);
        var token=NormalUserToken();
        try
        {
            SetMediumIntegrity(token);
            using var limited=new WindowsIdentity(token.DangerousGetHandle());
            if (limited.User!=current.User || new WindowsPrincipal(limited).IsInRole(WindowsBuiltInRole.Administrator))
                throw new IOException("无法确认 Telegram 将使用当前账户的普通权限。");
            return token;
        }
        catch
        {
            token.Dispose();
            throw;
        }
    }

    // The client path comes from per-user settings. Never pass our elevated token to it.
    internal static Process StartClient(ProcessStartInfo start)
    {
        if (!Elevated) return Process.Start(start) ?? throw new IOException("Telegram 启动失败。");
        const int UnicodeEnvironment=0x400;
        using var token=ClientToken();

        string exe=Path.GetFullPath(start.FileName);
        if (exe.Contains('"') || start.ArgumentList.Any(arg=>arg.Contains('"') || arg.EndsWith('\\')))
            throw new IOException("客户端启动路径无效。");
        var command=new StringBuilder().Append('"').Append(exe).Append('"');
        foreach (string arg in start.ArgumentList) command.Append(" \"").Append(arg).Append('"');
        var values=start.Environment.OrderBy(e=>e.Key,StringComparer.OrdinalIgnoreCase)
            .Select(e=>e.Key+"="+e.Value);
        IntPtr environment=Marshal.StringToHGlobalUni(string.Join('\0',values)+"\0");
        try
        {
            var startup=new StartupInfo { Size=Marshal.SizeOf<StartupInfo>() };
            if (!CreateProcessAsUserW(token,exe,command,IntPtr.Zero,IntPtr.Zero,false,UnicodeEnvironment,environment,
                    start.WorkingDirectory,ref startup,out var result))
                throw new Win32Exception(Marshal.GetLastWin32Error(),"无法以普通权限启动 Telegram，请检查文件权限和工作目录。");
            using var process=new SafeProcessHandle(result.Process,true);
            using var thread=new SafeWaitHandle(result.Thread,true);
            return Process.GetProcessById(result.Pid);
        }
        finally { Marshal.FreeHGlobal(environment); }
    }
}
