#if DEBUG
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace TgGuard;

internal static class NoticeSample
{
    [DllImport("user32.dll")] static extern IntPtr GetActiveWindow();
    [DllImport("user32.dll",CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h,StringBuilder text,int count);
    [DllImport("user32.dll")] static extern bool EndDialog(IntPtr h,int result);

    // Only the current sample thread's own dialog is addressed.
    static bool TestAlert(string message)
    {
        using var timer=new System.Windows.Forms.Timer { Interval=350 };
        bool seen=false;
        timer.Tick+=(_,_) =>
        {
            var dialog=GetActiveWindow();
            var title=new StringBuilder(128);
            GetWindowText(dialog,title,title.Capacity);
            if (title.ToString()!=ExitNotice.Caption) return;
            seen=EndDialog(dialog,1);
            timer.Stop();
        };
        timer.Start();
        return ExitNotice.Alert(message) && seen;
    }

    static string Folder(Guid id) => Path.Combine(AppContext.BaseDirectory,"exit-sample-"+id.ToString("N"));

    static string Context()
    {
        using var process=Process.GetCurrentProcess();
        return $"session {process.SessionId}, admin={LaunchPrivileges.Elevated}";
    }

    internal static int Session(Guid id,string mode)
    {
        try { return RunSession(id,mode); }
        catch (Exception ex)
        {
            File.WriteAllText(Path.Combine(Folder(id),"error"),ex.ToString());
            return 1;
        }
    }

    static int RunSession(Guid id,string mode)
    {
        string path=Folder(id);
        var notice=new ExitNotice(path,id);
        using var lease=ExitTask.Accept(path,id,notice);
        if (lease==null) return 2;
        if (!notice.Running) throw new IOException("Missing marker at launch handshake");
        if (!notice.Scheduled) throw new IOException("Missing Windows task");
        File.WriteAllText(Path.Combine(path,"tray-context"),Context());
        if (mode=="--sample-interrupted")
        {
            File.WriteAllText(Path.Combine(path,"interrupted"),"");
            return 1;
        }
        if (ExitNotice.Check(path,id,_=>throw new IOException("Premature notification"))!=2)
            throw new IOException("Live session lock failed");
        if (mode is "--sample-normal" or "--sample-emergency" or "--sample-disabled")
        {
            if (mode=="--sample-disabled") notice.Disable();
            else notice.Stop();
            if (mode=="--sample-emergency")
            {
                GuardLinks.Create(Environment.ProcessPath!,path,false);
                EmergencyCompletion.Finish(EmergencyFinish.CleanAndNotify,lease,notice.Scheduled,
                    _=>throw new IOException("Unexpected cleanup before process exit"));
            }
            File.WriteAllText(Path.Combine(path,"clean"),"");
            return 0;
        }
        if (mode=="--sample-crash")
        {
            File.WriteAllText(Path.Combine(path,"exiting"),Environment.TickCount64.ToString());
            return notice.RunTray(()=>throw new InvalidOperationException("TG-Guard isolated tray failure"));
        }
        using var companion=Process.Start(new ProcessStartInfo(Environment.ProcessPath!,"--self-test notice-companion")
            {UseShellExecute=false,CreateNoWindow=true})!;
        File.WriteAllText(Path.Combine(path,"companion"),companion.Id.ToString());
        File.WriteAllText(Path.Combine(path,"exiting"),Environment.TickCount64.ToString());
        Process.GetCurrentProcess().Kill(); // This disposable sample only, leave its companion running.
        return 1;
    }

    internal static int Check(Guid id)
    {
        string path=Folder(id);
        File.WriteAllText(Path.Combine(path,"check-context"),Context());
        if (File.Exists(Path.Combine(path,"interrupted")))
        {
            // Simulate loss of the Windows action before either the alert or cleanup.
            File.WriteAllText(Path.Combine(path,"done"),"interrupted");
            return 1;
        }
        int result=ExitNotice.Check(path,id,message=>
        {
            bool alive=false;
            if (File.Exists(Path.Combine(path,"companion")))
            {
                try
                {
                    using var companion=Process.GetProcessById(int.Parse(File.ReadAllText(Path.Combine(path,"companion"))));
                    alive=!companion.HasExited;
                }
                catch (ArgumentException) { }
            }
            bool shown=TestAlert(message);
            var started=Path.Combine(path,"exiting");
            if (File.Exists(started))
                File.WriteAllText(Path.Combine(path,"delay"),(Environment.TickCount64-long.Parse(File.ReadAllText(started))).ToString());
            File.WriteAllText(Path.Combine(path,"alert"),$"popup={shown} companion={alive}");
            return shown;
        },choice=>EmergencyCompletion.Complete(choice,path,(message,warning)=>
            File.WriteAllText(Path.Combine(path,"notification"),warning ? "failed" : message)));
        File.WriteAllText(Path.Combine(path,"done"),result.ToString());
        return result;
    }

    static void TestSession(string mode)
    {
        var id=Guid.NewGuid();
        var path=Folder(id);
        Console.WriteLine($"Sample {id:N} {mode}");
        string FileAt(string name)=>Path.Combine(path,name);
        try
        {
            ExitTask.Launch(path,id,mode);
            if (!SpinWait.SpinUntil(()=>File.Exists(FileAt("done")),16000)) throw new IOException("Windows exit action timed out");
            if (File.Exists(FileAt("error"))) throw new IOException(File.ReadAllText(FileAt("error")));
            if (File.ReadAllText(FileAt("tray-context"))!=Context() || File.ReadAllText(FileAt("check-context"))!=Context())
                throw new IOException("Wrong session or elevation in scheduled actions");
            if (mode=="--sample-interrupted")
            {
                if (!SpinWait.SpinUntil(()=>!ExitTask.IsRunning(id),5000)) throw new IOException("Task remains active");
                int alerts=0;
                var restarted=new ExitNotice(path);
                restarted.Recover(()=>{alerts++; return true;});
                restarted.Recover(()=>{alerts++; return true;});
                if (alerts!=1 || Directory.GetFiles(path,"*.exit-*").Length>0) throw new IOException("Recovery failed");
                Console.WriteLine("PASS interrupted exit check, one recovery alert and removal of stale task");
                return;
            }
            if (Directory.GetFiles(path,"*.exit-*").Length>0) throw new IOException("Pending file or registered task remains, status "+File.ReadAllText(FileAt("done")));
            if (mode is "--sample-forced" or "--sample-crash")
            {
                string result=File.ReadAllText(FileAt("alert"));
                Console.WriteLine(result+" acknowledged in "+File.ReadAllText(FileAt("delay"))+" ms");
                if (result!=$"popup=True companion={mode=="--sample-forced"}") throw new IOException("Delayed or missing alert");
                return;
            }
            else if (File.Exists(FileAt("alert")) || !File.Exists(FileAt("clean"))) throw new IOException("False alarm");
            if (mode=="--sample-emergency")
            {
                if (Directory.GetFiles(path,"*.lnk").Length>0 ||
                    !File.ReadAllText(FileAt("notification")).Contains("紧急上锁已完成"))
                    throw new IOException("Emergency cleanup was not delivered");
                Console.WriteLine("PASS post-exit link removal and completion notice without crash alert");
            }
            Console.WriteLine("PASS expected exit without crash alert");
        }
        catch (Exception ex)
        {
            Console.WriteLine(ex);
            if (Directory.Exists(path)) Console.WriteLine(string.Join(",",Directory.GetFiles(path).Select(Path.GetFileName)));
            throw;
        }
        finally
        {
            ExitTask.Cleanup(path,id);
            if (Directory.Exists(path))
            {
                foreach (string name in new[]{"done","alert","clean","error","companion","interrupted","notification",
                    "tray-context","check-context","exiting","delay","exit-notice.disabled",
                    "TG-Guard 设置.lnk","Telegram (TG-Guard).lnk",id.ToString("N")+".exit-pending"})
                    File.Delete(FileAt(name));
                Directory.Delete(path);
            }
        }
    }

    internal static int Run()
    {
        var dir=Directory.CreateTempSubdirectory("TGGuard-notice-");
        string path=dir.FullName;
        var notice=new ExitNotice(path);
        bool Pending() => dir.GetFiles("*.exit-pending").Length>0;
        if (!notice.Enabled) return 1;
        notice.Start();
        if (!notice.Running || !Pending()) return 2;
        notice.Recover(()=>throw new IOException("Recovered a live session"));
        notice.Stop();
        if (Pending()) return 3;
        notice.Start();
        notice.Disable();
        if (Pending() || new ExitNotice(path).Enabled) return 4;
        notice.Start();
        notice.Stop();
        if (!notice.Enabled) return 5;
        Console.WriteLine("PASS default on, live session, clean stop, disable and re-enable");
        File.WriteAllText(Path.Combine(path,Guid.NewGuid().ToString("N")+".exit-pending"),"");
        int count=0;
        notice.Recover(()=>{count++; return false;});
        notice.Recover(()=>{count++; return true;});
        notice.Recover(()=>{count++; return true;});
        if (count!=2 || Pending()) return 7;
        Console.WriteLine("PASS pending notice survives until acknowledged");
        if (!PermissionReview.Maximum([1,2,1]) || !PermissionReview.Maximum([1,1,1]) ||
            PermissionReview.Maximum([1,5,1]) || PermissionReview.Maximum([0,2,1]) || PermissionReview.Maximum([1,2,0])) return 8;
        Console.WriteLine("PASS UAC level detection");
        FileProtection.TestSample(path);
        Console.WriteLine("PASS both ACL modes on disposable sample and restore");
        dir.Delete();
        return TestExitActions();
    }

    internal static int TestExitActions()
    {
        Console.WriteLine("Testing "+Context());
        ExitTask.TestAdminAccess();
        TestSession("--sample-normal");
        TestSession("--sample-disabled");
        TestSession("--sample-emergency");
        TestSession("--sample-forced");
        TestSession("--sample-crash");
        TestSession("--sample-interrupted");
        return 0;
    }
}
#endif
