#if DEBUG
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
namespace TgGuard;

internal sealed partial class GuardForm
{
    [DllImport("user32.dll")]
    static extern bool IsWindowVisible(IntPtr window);

    bool SettingsVisible => Visible || (IsHandleCreated && IsWindowVisible(Handle));

    internal static int TestShortcut()
    {
        ApplicationConfiguration.Initialize();
        var root=Directory.CreateTempSubdirectory("TGGuard-Shortcut-");
        try
        {
            string path=Path.Combine(root.FullName,"sample.hc");
            File.WriteAllText(path,"mock");
            using var form=new GuardForm(path);
            form.telegram.Text=Path.Combine(root.FullName,"Telegram.exe");
            File.WriteAllText(form.telegram.Text,"mock");
            using var open=new EventWaitHandle(false,EventResetMode.AutoReset);
            using var settings=new EventWaitHandle(false,EventResetMode.AutoReset);
            form.StartTray([open,settings]);
            int step=0;
            bool failed=false;
            var clock=Stopwatch.StartNew();
            using var automation=new System.Windows.Forms.Timer { Interval=120 };
            automation.Tick+=(_,_) =>
            {
                if (clock.Elapsed.TotalSeconds>15) { Console.Error.WriteLine($"Timeout: step {step}"); Environment.Exit(7); }
                var dialog=Application.OpenForms.OfType<UnlockDialog>().FirstOrDefault();
                if (dialog!=null && dialog.Visible && step is 0 or 2 or 4)
                {
                    Console.WriteLine($"Prompt {step}: settings handle={form.IsHandleCreated}, visible={form.Visible}, native={form.IsHandleCreated && IsWindowVisible(form.Handle)}");
                    failed |= form.SettingsVisible || !IsWindowVisible(dialog.Handle) || (step<4 && form.IsHandleCreated);
                    step++;
                    if (step==3) dialog.Controls.OfType<Button>().Single(b=>b.Text=="设置").PerformClick();
                    else dialog.CancelButton!.PerformClick();
                }
                else if (!form.busy && step is 1 or 3 or 5)
                {
                    failed |= form.SettingsVisible!=(step==3) || form.starts!=0;
                    step++;
                    if (step==6) settings.Set(); else open.Set();
                }
                else if (step==6 && form.Visible && IsWindowVisible(form.Handle))
                {
                    automation.Stop();
                    failed |= !form.launch.Visible;
                    form.ExitTray();
                    step++;
                }
            };
            automation.Start();
            form.RunTrayLoop("--open");
            Console.WriteLine(failed ? "FAIL shortcut window state" : "PASS shortcut, cancel, settings and resident restart");
            return failed || step!=7 ? 1 : 0;
        }
        finally { root.Delete(true); }
    }

    int starts;
    Process StartMock(Vault v)
    {
        starts++;
        return StartClient(Path.Combine(AppContext.BaseDirectory,"TG-Guard.exe"),v);
    }

    internal static int TestGate()
    {
        ApplicationConfiguration.Initialize();
        var root=Directory.CreateTempSubdirectory("TGGuard-Gate-");
        string path=Path.Combine(root.FullName,"sample.hc");
        string pw=Convert.ToHexString(RandomNumberGenerator.GetBytes(22));
        var letter="UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\"));
        var owner=new Vault(path,letter);
        var secret=Marshal.StringToHGlobalUni(pw);
        int result=1;
        try
        {
            owner.Unlock(secret,32).GetAwaiter().GetResult();
            Directory.CreateDirectory(Path.Combine(owner.Data,"test"));
            File.WriteAllText(Path.Combine(owner.Data,"test","chat.txt"),"TG-Guard 样本");
            using var form = new GuardForm(path);
            form.telegram.Text=Path.Combine(root.FullName,"Telegram.exe");
            File.WriteAllText(form.telegram.Text,"mock");
            form.screen.Checked=false;
            var signals=commands.Select(_=>new EventWaitHandle(false,EventResetMode.AutoReset)).ToArray();
            form.StartTray(signals);
            int step=0;
            int unlockedId=0;
            bool settingsLeaked=false;
            var clock=Stopwatch.StartNew();
            using var automation=new System.Windows.Forms.Timer { Interval=150 };
            automation.Tick+=(_,_) =>
            {
                if (clock.Elapsed.TotalSeconds>85) { Console.Error.WriteLine($"Timeout: step {step}"); Environment.Exit(7); }
                if (step<=4) settingsLeaked |= form.IsHandleCreated || form.SettingsVisible;
                var dialog=Application.OpenForms.OfType<UnlockDialog>().FirstOrDefault();
                if (step==0 && dialog!=null)
                {
                    if (form.Visible || Vault.FindMounted(path)!=null) throw new IOException("Launch did not first lock the old mount");
                    step++;
                    dialog.Close();
                }
                else if (step==1 && !form.busy)
                {
                    if (form.starts!=0 || form.Visible) throw new IOException("Cancel opened session");
                    step++;
                    signals[0].Set();
                }
                else if (step==2 && dialog!=null)
                {
                    step++;
                    dialog.Controls.OfType<TextBox>().First().Text="intentionally incorrect";
                    dialog.AcceptButton!.PerformClick();
                }
                else if (step==3 && dialog!=null && dialog.Controls.OfType<Label>().Any(l=>l.Text.Contains("密码不正确")))
                {
                    if (form.starts!=0 || Vault.FindMounted(path)!=null) throw new IOException("Wrong password accepted");
                    step++;
                    dialog.Controls.OfType<TextBox>().First().Text=pw;
                    dialog.AcceptButton!.PerformClick();
                }
                else if (step==4 && !form.busy && form.starts==1 && form.client==null && !form.unlocked)
                {
                    if (form.Visible) throw new IOException("Unexpected settings window");
                    step++;
                    form.ShowSettings();
                    form.setup.PerformClick();
                }
                else if (step==5 && dialog!=null)
                {
                    if (!form.Visible || !IsWindowVisible(form.Handle) || dialog.Owner!=form)
                        throw new IOException("Manual unlock lost its settings owner");
                    step++;
                    dialog.Controls.OfType<TextBox>().First().Text=pw;
                    dialog.AcceptButton!.PerformClick();
                }
                else if (step==6 && !form.busy)
                {
                    if (form.launch.Text!="启动 Telegram" || form.manualUnlock==null) throw new IOException("Missing direct launch");
                    unlockedId=form.vault!.MountIdentity();
                    step++;
                    form.launch.PerformClick();
                    if (form.starts!=2 || form.vault!.MountIdentity()!=unlockedId) throw new IOException("Changed mount");
                }
                else if (step==7 && dialog!=null) throw new IOException("Prompted twice");
                else if (step==7 && !form.busy && form.starts==2 && form.client==null && !form.unlocked)
                {
                    if (form.manualUnlock!=null || form.launch.Text!="解锁并启动 Telegram") throw new IOException("Stale grant");
                    Console.WriteLine("PASS manual unlock, same mount direct launch, relock resets label");
                    automation.Stop();
                    if (Vault.FindMounted(path)!=null || form.Visible) throw new IOException("Session did not relock");
                    Profile.CreateLinks(root.FullName);
                    if (!File.Exists(Path.Combine(root.FullName,"Telegram (TG-Guard).lnk"))) throw new IOException("Link missing");
                    Console.WriteLine("PASS existing mount, cancel, tray request, retry, mock launch, auto-lock and shortcut");
                    if (settingsLeaked) Console.Error.WriteLine("FAIL: shortcut created the settings window");
                    else Console.WriteLine("PASS: settings stayed uncreated through unlock, retry, mock launch and relock");
                    result=settingsLeaked ? 1 : 0;
                    form.ExitTray();
                }
            };
            automation.Start();
            signals[0].Set();
            form.RunTrayLoop("--tray");
            foreach(var signal in signals) signal.Dispose();
            return result;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
            if (Vault.FindMounted(path)==null) root.Delete(true);
        }
    }
}
#endif
