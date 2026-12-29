using System.Runtime.InteropServices;

namespace TgGuard;

internal enum EmergencyFinish : byte { None, Clean, CleanAndNotify }

internal static class EmergencyCompletion
{
    // A clean exit can pass a single choice through the current session's exclusive lease.
    // Never accept paths or cleanup instructions from command line arguments.
    internal static void Finish(EmergencyFinish choice,FileStream? lease,bool scheduled,Action<EmergencyFinish> apply)
    {
        if (choice==EmergencyFinish.None) return;
        if (scheduled && lease!=null)
        {
            try
            {
                lease.WriteByte((byte)choice);
                lease.Flush(true);
                return;
            }
            catch (IOException) { }
        }
        // No Windows follow-up action available. The form and tray have already closed.
        apply(choice);
    }

    [DllImport("wtsapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern bool WTSSendMessageW(IntPtr server,int session,string title,int titleBytes,
        string text,int textBytes,int style,int timeout,out int response,bool wait);

    internal static void Apply(EmergencyFinish choice)
    {
        Complete(choice,"",Notify);
    }

    internal static void Complete(EmergencyFinish choice,string testFolder,Action<string,bool> notify)
    {
        if (choice is not (EmergencyFinish.Clean or EmergencyFinish.CleanAndNotify)) return;
        int failed;
        try { failed=GuardLinks.RemoveOwned(Environment.ProcessPath!,testFolder); }
        catch (Exception) { failed=1; }
        if (failed!=0)
            notify("当前加密卷已上锁，TG-Guard 已退出。部分快捷方式未能清理，请检查桌面和开始菜单。",true);
        else if (choice==EmergencyFinish.CleanAndNotify)
            notify(UiText.EmergencyDone+"。TG-Guard 已退出，快捷方式已清理。",false);
    }

    internal static void Notify(string text,bool warning)
        => Notify(text,warning,false);

    internal static void Notify(string text,bool warning,bool nonBlocking)
    {
        const string title="TG-Guard";
        var icon=warning ? MessageBoxIcon.Warning : MessageBoxIcon.Information;
        if (!WTSSendMessageW(IntPtr.Zero,-1,title,title.Length*2,text,text.Length*2,(int)icon,10,out _,false) && !nonBlocking)
            MessageBox.Show(text,title,MessageBoxButtons.OK,icon);
    }
}
