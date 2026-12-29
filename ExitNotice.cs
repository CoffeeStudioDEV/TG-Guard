using System.Runtime.InteropServices;

namespace TgGuard;

internal sealed class ExitNotice(string directory,Guid? session=null)
{
    const string Suffix=".exit-pending";
    FileStream? marker;
    string Disabled => Path.Combine(directory,"exit-notice.disabled");
    internal bool Enabled => !File.Exists(Disabled);
    internal bool Running => marker!=null;
    internal bool Scheduled => session.HasValue && ExitTask.IsRunning(session.Value);
    internal bool HasSession => session.HasValue;
    internal string? FallbackReason { get; set; }

    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern int MessageBoxW(IntPtr owner,string message,string caption,uint flags);

    internal const string Caption="TG-Guard  /  意外退出";
    internal static bool Alert(string message) => MessageBoxW(IntPtr.Zero,message+
        "\n\n请确认 Telegram 是否已退出、加密卷是否已上锁。",Caption,0x50030)==1;

    // A terminal managed exception reaching the tray entry point must let Windows
    // advance to the second action. Keep the pending marker for that action.
    internal int RunTray(Func<int> run)
    {
        try { return run(); }
        catch (Exception ex) when (Running && HasSession)
        {
            System.Diagnostics.Trace.TraceError("TG-Guard tray failure: {0} (0x{1:X8})",ex.GetType().Name,ex.HResult);
            return 1;
        }
    }

    static string PathFor(string directory,Guid id) => Path.Combine(directory,id.ToString("N")+Suffix);

    // Only one of the live session, the Windows exit action and startup recovery may hold a marker.
    static FileStream? Claim(string path)
    {
        try
        {
            var file=File.Open(path,FileMode.Open,FileAccess.Read,FileShare.None);
            if (file.Length==0) return file;
            file.Dispose();
        }
        catch (IOException) { } // Still running, another dialog is open, or already acknowledged.
        return null;
    }

    internal static int Check(string directory,Guid id,Func<string,bool>? alert=null,Action<EmergencyFinish>? finish=null)
    {
        bool finished=false;
        try
        {
            using var lease=ExitTask.OpenLease(directory,id);
            if (lease==null) return 2;
            finished=true;
            string path=PathFor(directory,id);
            using var pending=Claim(path);
            if (pending!=null)
            {
                const string message="TG-Guard 已意外退出，托盘保护已停止。";
                if (!(alert?.Invoke(message) ?? Alert(message))) return 1;
                pending.Dispose();
                File.Delete(path);
            }
            else if (lease.Length==1 && !File.Exists(path) && finish!=null && ExitTask.IsRunning(id))
            {
                var choice=(EmergencyFinish)lease.ReadByte();
                lease.SetLength(0);
                if (choice is EmergencyFinish.Clean or EmergencyFinish.CleanAndNotify) finish(choice);
            }
            return 0;
        }
        catch { return 1; }
        finally { if (finished) ExitTask.Cleanup(directory,id); }
    }

    internal void Recover(Func<bool>? acknowledge=null)
    {
        ExitTask.CleanupStale(directory,session);
        if (!Directory.Exists(directory)) return;
        bool? confirmed=null;
        foreach (var path in Directory.EnumerateFiles(directory,"*"+Suffix))
        {
            if (!Guid.TryParseExact(Path.GetFileNameWithoutExtension(path),"N",out _)) continue;
            using var entry=Claim(path);
            if (entry==null) continue;
            confirmed ??= acknowledge?.Invoke() ?? Alert("上次 TG-Guard 未正常退出，或退出提醒未被确认。");
            if (confirmed.Value)
            {
                entry.Dispose();
                File.Delete(path);
            }
        }
    }

    internal void Start()
    {
        if (Running) return;
        Directory.CreateDirectory(directory);
        marker=File.Open(PathFor(directory,session ?? Guid.NewGuid()),FileMode.CreateNew,FileAccess.Write,FileShare.None);
        try { if (File.Exists(Disabled)) File.Delete(Disabled); }
        catch { Stop(); throw; }
    }

    internal void Disable()
    {
        Directory.CreateDirectory(directory);
        using (File.Open(Disabled,FileMode.OpenOrCreate,FileAccess.Write)) { }
        Stop();
    }

    internal void Stop()
    {
        if (marker==null) return;
        string path=marker.Name;
        marker.Dispose();
        marker=null;
        File.Delete(path);
    }
}

internal sealed partial class GuardForm
{
    ExitNotice? exitNotice;
    Button exitNoticeButton=null!;
    Label noticeStatus=null!,noticeDescription=null!;
    const string NoticeHelp="TG-Guard 意外退出时，Windows 会弹窗提醒。\n未确认的提醒会在下次启动时再次显示。";

    void BuildExitNotice(Panel card)
    {
        Ui.Label(card,"意外退出通知",20,16,200,36,Ui.Bold);
        noticeStatus=Ui.Label(card,"默认开启",230,16,145,36,Ui.Small,Ui.Accent);
        exitNoticeButton=Ui.Button(card,"关闭通知",387,16,202);
        noticeDescription=Ui.Label(card,NoticeHelp,20,61,570,62,Ui.Small,Ui.Muted);
        exitNoticeButton.Click+=(_,_) =>
        {
            if (exitNotice==null || testing) return;
            try
            {
                if (exitNotice.Running) exitNotice.Disable();
                else exitNotice.Start();
            }
            catch (Exception ex) { MessageBox.Show(this,ex.Message,"退出通知",MessageBoxButtons.OK,MessageBoxIcon.Warning); }
            UpdateNotice();
        };
    }

    void UpdateNotice()
    {
        if (exitNotice==null) return;
        bool active=exitNotice.Running;
        bool instant=active && exitNotice.Scheduled;
        noticeStatus.Text=instant ? "已开启" : active ? "仅下次启动时提醒" : exitNotice.Enabled ? "开启失败" : "已关闭";
        noticeStatus.ForeColor=instant ? Ui.Accent : exitNotice.Enabled ? Color.Firebrick : Ui.Muted;
        noticeDescription.Text=active && !instant
            ? exitNotice.FallbackReason ?? (exitNotice.HasSession
                ? "无法确认 Windows 退出检查任务仍在运行。请检查任务计划程序，未确认的提醒会在下次启动时补报。"
                : "当前仅在下次启动时提醒。如需即时通知，"+UiText.Restart)
            : NoticeHelp;
        exitNoticeButton.Text=active ? "关闭通知" : "开启通知";
    }
}
