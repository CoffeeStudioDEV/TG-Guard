using Microsoft.Win32.SafeHandles;
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;

internal static class DriverPrerequisite
{
    const string Package="veracrypt.sys";
    const string Digest="7745B5194E5B4659CF3F8DD57096A18EE4C810899DAD69081168D43E3683501E";
    const uint GetDriverVersion=0x222004; // Common/Apidrvr.h, TC_IOCTL(1)
    internal enum Plan { Reuse, Start, Install, Wait, Blocked }

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr security,
        uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool DeviceIoControl(SafeFileHandle device,uint code,IntPtr input,int inputLength,
        out int version,int size,out int returned,IntPtr overlapped);

    // A portable or already-running driver may expose the device even if
    // its service is not visible. Never interpret access denial as absence.
    static bool Ready()
    {
        using (var device=CreateFileW(@"\\.\VeraCrypt",0,3,IntPtr.Zero,3,0,IntPtr.Zero))
        {
            if (device.IsInvalid)
            {
                int error=Marshal.GetLastWin32Error();
                if (error==2 || error==3) return false;
                throw new IOException("无法检查 VeraCrypt 驱动，未加载其他驱动。"+new Win32Exception(error).Message);
            }
            int version,bytes;
            if (!DeviceIoControl(device,GetDriverVersion,IntPtr.Zero,0,out version,4,out bytes,IntPtr.Zero)
                || bytes!=4 || version!=0x126)
                throw new IOException("已发现 VeraCrypt 驱动，但无法确认其接口兼容性。未替换或重新加载驱动。");
            return true;
        }
    }

    static Plan Decide(bool ready, ServiceControllerStatus? status)
    {
        if (ready) return Plan.Reuse;
        if (!status.HasValue) return Plan.Install;
        if (status==ServiceControllerStatus.Stopped) return Plan.Start;
        if (status==ServiceControllerStatus.Running || status==ServiceControllerStatus.StartPending) return Plan.Wait;
        return Plan.Blocked;
    }

    internal static Plan Inspect()
    {
        if (Ready()) return Plan.Reuse;
        using (var service=new ServiceController("veracrypt"))
        {
            try
            {
                var status=service.Status;
                if ((service.ServiceType & (ServiceType.KernelDriver|ServiceType.FileSystemDriver))==0) return Plan.Blocked;
                return Decide(false,status);
            }
            catch (InvalidOperationException ex)
            {
                var error=ex.InnerException as Win32Exception;
                if (error==null || error.NativeErrorCode!=1060) throw;
                return Decide(false,null);
            }
        }
    }

    static void Validate(Stream data)
    {
        using (var sha=SHA256.Create())
            if (data==null || BitConverter.ToString(sha.ComputeHash(data)).Replace("-","")!=Digest)
                throw new IOException("VeraCrypt 驱动文件校验失败，已停止。");
    }

    static void Run(string exe,string arguments)
    {
        using (var child=Process.Start(new ProcessStartInfo(exe,arguments) {
            WorkingDirectory=Path.GetDirectoryName(exe), UseShellExecute=true, Verb="runas",
            WindowStyle=arguments=="--install-bundled-driver" ? ProcessWindowStyle.Normal : ProcessWindowStyle.Hidden }))
        {
            child.WaitForExit();
            if (child.ExitCode!=0 && !Ready())
                throw new IOException("VeraCrypt 驱动未就绪，操作已取消或失败。返回码 "+child.ExitCode);
        }
    }

    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr OpenSCManager(string host,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern IntPtr CreateService(IntPtr manager,string name,string display,uint access,
        uint type,uint start,uint error,string path,string group,IntPtr tag,string deps,string user,string password);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool StartService(IntPtr service,int count,IntPtr args);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool ChangeServiceConfig(IntPtr service,uint type,uint start,uint error,string path,
        string group,IntPtr tag,string deps,string user,string password,string display);
    [DllImport("advapi32.dll")] static extern bool CloseServiceHandle(IntPtr handle);
    [DllImport("advapi32.dll")] static extern bool DeleteService(IntPtr service);
    [DllImport("kernel32.dll")] static extern void GetNativeSystemInfo([Out] byte[] info);

    static void Extract(string path)
    {
        using (var input=Assembly.GetExecutingAssembly().GetManifestResourceStream(Package))
        using (var output=new FileStream(path,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None))
        {
            input.CopyTo(output);
            output.Flush(true);
            output.Position=0;
            Validate(output);
        }
    }

    // This entry point accepts no path, service name, or external driver payload.
    internal static int InstallElevated()
    {
        using (var identity=WindowsIdentity.GetCurrent())
            if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                throw new IOException("安装驱动需要管理员确认。");
        byte[] info=new byte[64];
        GetNativeSystemInfo(info);
        if (BitConverter.ToUInt16(info,0)!=9) throw new IOException("内置驱动仅适用于 Windows x64。");
        var plan=Inspect();
        if (plan==Plan.Reuse || plan==Plan.Wait) return 0;
        if (plan!=Plan.Install) throw new IOException("驱动状态已变化，请重新检查。");
        if (MessageBox.Show("将安装 VeraCrypt 1.26.31 x64 签名驱动，供本机加密卷使用。仅安装驱动，不安装 VeraCrypt 桌面程序。\n\n验证驱动可用后，将设置为随系统加载。继续吗？",
            "TG-Guard  /  安装驱动",MessageBoxButtons.OKCancel,MessageBoxIcon.Information)!=DialogResult.OK) return 1223;

        string dir=Path.Combine(Environment.SystemDirectory,"drivers");
        string dest=Path.Combine(dir,Package);
        string temp=Path.Combine(dir,"tg-guard-"+Guid.NewGuid().ToString("N")+".tmp");
        IntPtr manager=IntPtr.Zero, service=IntPtr.Zero;
        bool copied=false,started=false;
        try
        {
            Extract(temp);
            if (Inspect()!=Plan.Install) return Ready()?0:1;
            if (File.Exists(dest)) throw new IOException("系统目录已有 VeraCrypt 驱动文件，未覆盖。请先核对现有安装。");
            manager=OpenSCManager(null,null,3); // CONNECT | CREATE_SERVICE
            if (manager==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            File.Move(temp,dest);
            copied=true;
            using (var existing=File.OpenRead(dest)) Validate(existing);
            // Start on demand first. Never modify disk class filters or an existing service.
            service=CreateService(manager,"veracrypt","VeraCrypt",0x10012,1,3,1,
                @"\SystemRoot\System32\drivers\veracrypt.sys",null,IntPtr.Zero,null,null,null);
            if (service==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!StartService(service,0,IntPtr.Zero))
            {
                int error=Marshal.GetLastWin32Error();
                if (error!=1056) throw new Win32Exception(error);
            }
            started=true;
            if (!Ready()) throw new IOException("驱动已启动，但尚未确认可用，未设置随系统加载。");
            if (!ChangeServiceConfig(service,uint.MaxValue,1,uint.MaxValue,null,null,IntPtr.Zero,null,null,null,null))
                throw new Win32Exception(Marshal.GetLastWin32Error(),"驱动已启动，但未能设置随系统加载。");
            return 0;
        }
        finally
        {
            if (service!=IntPtr.Zero)
            {
                if (!started) DeleteService(service);
                CloseServiceHandle(service);
            }
            if (manager!=IntPtr.Zero) CloseServiceHandle(manager);
            if (!started && copied && Inspect()==Plan.Install) File.Delete(dest);
            if (File.Exists(temp)) File.Delete(temp);
        }
    }

    internal static bool Ensure(IWin32Window owner)
    {
        Plan plan=Inspect();
        if (plan==Plan.Reuse) return true;
        if (plan==Plan.Blocked)
            throw new IOException("现有 VeraCrypt 服务状态异常或正在停止，请稍后重试。");
        if (plan==Plan.Install)
        {
            Run(Application.ExecutablePath,"--install-bundled-driver");
        }
        else if (plan==Plan.Start && Inspect()==Plan.Start)
        {
            Run(Path.Combine(Environment.SystemDirectory,"sc.exe"),"start veracrypt");
        }
        for (int attempt=0;attempt<40;attempt++)
        {
            if (Ready()) return true;
            Thread.Sleep(250);
        }
        throw new IOException("VeraCrypt 驱动尚未就绪。请确认安装已完成，如系统提示重启，请重启后再试。");
    }

    internal static void Verify()
    {
        var assembly=Assembly.GetExecutingAssembly();
        if (assembly.GetManifestResourceNames().Length!=6 ||
            assembly.GetManifestResourceInfo(TgGuard.FileProtection.LauncherName)==null ||
            assembly.GetManifestResourceInfo(Package)==null || assembly.GetManifestResourceInfo("tgcore.dll")==null)
            throw new InvalidOperationException("轻量安装包资源清单不正确。");
        using (var altered=new MemoryStream(new byte[1]))
        {
            try { Validate(altered); throw new InvalidOperationException("驱动完整性自检失败。"); }
            catch (IOException) { }
        }
        string temp=Path.Combine(Path.GetTempPath(),"TGGuard-VC-"+Guid.NewGuid().ToString("N")+".sys");
        try { Extract(temp); }
        finally { if (File.Exists(temp)) File.Delete(temp); }
        if (Decide(true,null)!=Plan.Reuse || Decide(true,ServiceControllerStatus.Running)!=Plan.Reuse ||
            Decide(false,null)!=Plan.Install || Decide(false,ServiceControllerStatus.StartPending)!=Plan.Wait ||
            Decide(false,ServiceControllerStatus.Running)!=Plan.Wait ||
            Decide(false,ServiceControllerStatus.Stopped)!=Plan.Start ||
            Decide(false,ServiceControllerStatus.StopPending)!=Plan.Blocked)
            throw new InvalidOperationException("驱动检测自测失败。");
    }
}
