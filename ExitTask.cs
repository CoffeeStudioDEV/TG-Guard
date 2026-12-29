using System.Diagnostics;
using System.Security.AccessControl;
using System.Security.Principal;

namespace TgGuard;

// A visible, on-demand pair of actions in the interactive user's current session.
// Windows waits for the tray process. The two actions use the launcher's existing privilege level.
internal static class ExitTask
{
    const int CreateOnly=2, DontAddPrincipalAce=0x10, InteractiveToken=3, UseSessionId=4, Exec=0;
    const int LeastPrivilege=0, Highest=1, IgnoreNewInstance=2;
    // Do not grant the filtered token of the same account access to an elevated task.
    const string AdminTaskSecurity="O:BAG:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    const string Suffix=".exit-task";
    static string Name(Guid id) => $"TG-Guard Exit Notice {id:N}";
    static string Source(Guid id) => $"TG-Guard.ExitNotice/{id:N}";
    static string Ready(Guid id) => $@"Local\TG-Guard-Ready-{id:N}-{(LaunchPrivileges.Elevated ? "admin" : "user")}";
    static string Record(string directory,Guid id) => Path.Combine(directory,id.ToString("N")+Suffix);

    static dynamic Service()
    {
        dynamic service=Activator.CreateInstance(Type.GetTypeFromProgID("Schedule.Service",true)!)!;
        service.Connect();
        return service;
    }

    internal static FileStream? OpenLease(string directory,Guid id)
    {
        try { return File.Open(Record(directory,id),FileMode.Open,FileAccess.ReadWrite,FileShare.None); }
        catch (IOException) { return null; }
    }

    internal static FileStream? Accept(string directory,Guid id,ExitNotice notice)
    {
        if (!EventWaitHandle.TryOpenExisting(Ready(id),out var ready)) return null;
        using (ready)
        {
            var lease=OpenLease(directory,id);
            if (lease==null) return null;
            try
            {
                // A kill immediately after the launcher exits must still leave a marker.
                if (notice.Enabled) notice.Start();
                ready.Set();
                return lease;
            }
            catch
            {
                lease.Dispose();
                notice.Stop();
                return null;
            }
        }
    }

    static bool AdminOnly(string sddl)
    {
        var admins=new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null);
        var system=new SecurityIdentifier(WellKnownSidType.LocalSystemSid,null);
        var descriptor=new RawSecurityDescriptor(sddl);
        if (descriptor.Owner!=admins && descriptor.Owner!=system) return false;
        if (descriptor.DiscretionaryAcl is not { } acl) return false;
        bool adminAccess=false,systemAccess=false;
        foreach (GenericAce entry in acl)
        {
            if (entry is not CommonAce ace || ace.IsCallback || ace.AceQualifier!=AceQualifier.AccessAllowed)
                return false;
            if (ace.SecurityIdentifier==admins) adminAccess=true;
            else if (ace.SecurityIdentifier==system) systemAccess=true;
            else return false;
        }
        return adminAccess && systemAccess;
    }

#if DEBUG
    internal static void TestAdminAccess()
    {
        if (!AdminOnly(AdminTaskSecurity) || AdminOnly(AdminTaskSecurity+"(A;;FX;;;BU)") ||
            AdminOnly("O:BAG:BAD:NO_ACCESS_CONTROL") || AdminOnly("O:BUG:BAD:P(A;;FA;;;BA)(A;;FA;;;SY)"))
            throw new IOException("Task access verification failed");
        Console.WriteLine("PASS task security descriptor, rejecting user execution, missing DACL and non-admin owner");
    }
#endif

    internal static bool IsRunning(Guid id)
    {
        try
        {
            dynamic job=Service().GetFolder(@"\").GetTask(Name(id));
            dynamic def=job.Definition;
            return (int)job.State==4 && (string)def.RegistrationInfo.Source==Source(id)
                && (int)def.Actions.Count==2 && (int)def.Triggers.Count==0
                && (int)def.Principal.RunLevel==(LaunchPrivileges.Elevated ? Highest : LeastPrivilege);
        }
        catch { return false; }
    }

    internal static void Launch(string directory,Guid id,string command)
    {
        using var user=WindowsIdentity.GetCurrent();
        bool elevated=new WindowsPrincipal(user).IsInRole(WindowsBuiltInRole.Administrator);
        string sid=user.User?.Value ?? throw new IOException("找不到当前用户。");
        string exe=Environment.ProcessPath!;
        if (exe.Contains('%') || exe.Contains("$(")) throw new IOException("安装路径含任务计划程序的变量符号。");
        if (elevated)
        {
            FileProtection.Targets(exe,false); // Local fixed disk, no directory redirection.
            if ((File.GetAttributes(exe)&FileAttributes.ReparsePoint)!=0)
                throw new IOException("程序文件是链接，无法注册管理员退出检查。");
        }
        using var current=Process.GetCurrentProcess();
        using var ready=new EventWaitHandle(false,EventResetMode.ManualReset,Ready(id),out bool created);
        if (!created) throw new IOException("本次启动标识已被使用。");
        dynamic service=Service();
        dynamic folder=service.GetFolder(@"\");
        dynamic task=service.NewTask(0);
        task.RegistrationInfo.Description="本次 TG-Guard 托盘会话及退出通知。仅手动启动，无定时或登录触发器。";
        task.RegistrationInfo.Source=Source(id);
        task.Principal.UserId=sid;
        task.Principal.LogonType=InteractiveToken;
        task.Principal.RunLevel=elevated ? Highest : LeastPrivilege;
        task.Settings.MultipleInstances=IgnoreNewInstance;
        task.Settings.AllowDemandStart=true;
        task.Settings.DisallowStartIfOnBatteries=false;
        task.Settings.StopIfGoingOnBatteries=false;
        task.Settings.ExecutionTimeLimit="PT0S";
        task.Settings.Hidden=false;
        string check="--exit-check";
#if DEBUG
        if (command.StartsWith("--sample-",StringComparison.Ordinal)) check="--sample-check";
#endif
        foreach (string args in new[]{$"--session {id:N} {command}",$"{check} {id:N}"})
        {
            dynamic action=task.Actions.Create(Exec);
            action.Path=exe;
            action.WorkingDirectory=AppContext.BaseDirectory;
            action.Arguments=args;
        }
        Directory.CreateDirectory(directory);
        string record=Record(directory,id);
        using (File.Open(record,FileMode.CreateNew,FileAccess.Write)) { }
        bool registered=false;
        try
        {
            int flags=elevated ? CreateOnly|DontAddPrincipalAce : CreateOnly;
            dynamic job=folder.RegisterTaskDefinition(Name(id),task,flags,sid,null,InteractiveToken,
                elevated ? AdminTaskSecurity : null);
            registered=true;
            const int OwnerAndDacl=1|4;
            if (elevated && !AdminOnly((string)job.GetSecurityDescriptor(OwnerAndDacl)))
                throw new InvalidOperationException("任务权限校验未通过，本次仅在下次启动时补报。");
            job.RunEx(null,UseSessionId,current.SessionId,null);
            if (!ready.WaitOne(TimeSpan.FromSeconds(8))) throw new TimeoutException("Windows 未在限定时间内启动托盘。");
        }
        catch
        {
            if (registered) Cleanup(directory,id);
            else File.Delete(record);
            throw;
        }
    }

    // A shutdown can prevent the second action. Only revisit this app's own recorded tasks.
    internal static void Cleanup(string directory,Guid id,bool stale=false)
    {
        string record=Record(directory,id);
        if (stale && !File.Exists(record)) return;
        try
        {
            dynamic folder=Service().GetFolder(@"\");
            try
            {
                dynamic job=folder.GetTask(Name(id));
                if ((string)job.Definition.RegistrationInfo.Source!=Source(id)) return;
                if (stale && (int)job.State is 2 or 4) return; // queued or running
                folder.DeleteTask(Name(id),0);
            }
            catch (Exception ex) when (ex.HResult==unchecked((int)0x80070002)) { }
            File.Delete(record);
        }
        catch { /* Keep the reference for cleanup at the next launch. */ }
    }

    internal static void CleanupStale(string directory,Guid? active)
    {
        if (!Directory.Exists(directory)) return;
        foreach (string path in Directory.EnumerateFiles(directory,"*"+Suffix))
            if (Guid.TryParseExact(Path.GetFileNameWithoutExtension(path),"N",out var id) && id!=active)
                Cleanup(directory,id,true);
    }
}
