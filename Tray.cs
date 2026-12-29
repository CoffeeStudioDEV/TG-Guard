using System.Diagnostics;
using Microsoft.Win32;

namespace TgGuard;

internal sealed partial class GuardForm
{
    const string Instance = @"Local\TG-Guard-Desktop-v2";
    static readonly string[] commands = ["--open","--settings","--inspect"];
    NotifyIcon? tray;
    ContextMenuStrip? actions;
    ToolStripMenuItem? trayLaunch, trayLock, trayInspect;
    readonly System.Windows.Forms.Timer requests = new() { Interval=250 };
    bool exiting;
    bool resident;
    bool captureBalloon;

    [STAThread]
    static int Main(string[] args)
    {
        GuardProcessProtection.Enable();
        CoreLibrary.RegisterResolver();
#if DEBUG
        if (args is ["--session",var sample,"--sample-normal" or "--sample-forced" or "--sample-interrupted" or
            "--sample-emergency" or "--sample-crash" or "--sample-disabled"] && Guid.TryParseExact(sample,"N",out var sid))
            return NoticeSample.Session(sid,args[2]);
        if (args is ["--sample-check",var check] && Guid.TryParseExact(check,"N",out var testId))
            return NoticeSample.Check(testId);
        if (args is ["--self-test", var test]) return Samples.Test(test);
        if (args is ["-workdir", var work])
            return Environment.CurrentDirectory == work
                && File.ReadAllText(Path.Combine(work, "tdata", "test", "chat.txt")) == "TG-Guard 样本" ? 0 : 1;
#endif
        if (args is ["--exit-check",var token] && Guid.TryParseExact(token,"N",out var ended))
            return ExitNotice.Check(Profile.DirectoryPath,ended,finish:EmergencyCompletion.Apply);
        Guid? session=null;
        if (args is ["--session",var ticket,var action] && Guid.TryParseExact(ticket,"N",out var id))
        {
            if (action!="--tray" && !commands.Contains(action)) return 2;
            session=id;
            args=[action];
        }
        if (args is ["--review-access",..])
        {
            ApplicationConfiguration.Initialize();
            return PermissionReview.Review(args);
        }
        // Reject unknown or combined arguments before contacting the resident instance.
        if (args.Length!=0 && (args.Length!=1 ||
            (!commands.Contains(args[0]) && args[0] is not ("--tray" or "--usage-dialog"))))
            return 2;
        ApplicationConfiguration.Initialize();
        // Resolve the launch privilege before opening files protected by an administrator ACL.
        if (!LaunchPrivileges.Elevated)
        {
            bool elevate;
            try
            {
                bool sysmon=GuardLinks.AdminEnabled(Profile.DirectoryPath);
                elevate=GuardLinks.RequiresAdmin(Environment.ProcessPath!,sysmon ? "" : Profile.LaunchTelegramPath(),sysmon);
            }
            catch (Exception ex)
            {
                MessageBox.Show("无法检查程序的启动权限，请检查程序路径和文件权限。\n"+ex.Message,
                    "TG-Guard",MessageBoxButtons.OK,MessageBoxIcon.Warning);
                return 1;
            }
            if (elevate)
            {
                if (session.HasValue) return 2;
                return LaunchPrivileges.RequestAdmin(args.Length==0 ? "--open" : args[0]);
            }
        }
        try { CoreLibrary.EnsureLoaded(); }
        catch (Exception ex)
        {
            MessageBox.Show($"无法安全加载 tgcore.dll，已停止启动。\n\n{ex.Message}\n\n请检查文件占用和权限，或使用可信安装包修复 TG-Guard。",
                "TG-Guard  /  加密核心检查失败",MessageBoxButtons.OK,MessageBoxIcon.Error);
            return 1;
        }
        // A resident older version may be blocked in its own modal usage dialog.
        // This entry point only presents the saved container. It never starts a lock.
        if (args is ["--usage-dialog"])
        {
            try
            {
                using var usageInstance=new Mutex(true,Instance+"-usage-dialog",out bool firstDialog);
                if (!firstDialog) throw new IOException("独立占用检测窗口已打开。");
                var path=Profile.Load()?.Container ?? Profile.DefaultVolume;
                var selected=Vault.FindMounted(path) ?? throw new IOException("未检测到已挂载的指定容器。请在主界面核对容器路径。");
                using var dialog=new UsageDialog(selected,false) { StartPosition=FormStartPosition.CenterScreen };
                dialog.ShowDialog();
                return 0;
            }
            catch (Exception ex) { MessageBox.Show(ex.Message,"TG-Guard  /  占用检测"); return 1; }
        }
        bool trayOnly=args is ["--tray"];
        string command = args.Length==0 ? "--open" : args[0];
        // Never silently hand an elevated request to a resident running at a different level.
        using var level=new Mutex(false,Instance+(LaunchPrivileges.Elevated ? "-admin" : "-user"),out bool firstAtLevel);
        using var single=OpenInstance(Instance,firstAtLevel,out bool first);
        if (single==null)
        {
            if (!session.HasValue)
                MessageBox.Show("启动权限已更改。"+UiText.Restart,
                    "TG-Guard  /  启动权限已更改",MessageBoxButtons.OK,MessageBoxIcon.Information);
            return 2;
        }
        // The second copy can only signal an action. No passwords, paths or commands are sent.
        using var open = new EventWaitHandle(false,EventResetMode.AutoReset,Instance+"-open");
        using var settings = new EventWaitHandle(false,EventResetMode.AutoReset,Instance+"-settings");
        using var inspect = new EventWaitHandle(false,EventResetMode.AutoReset,Instance+"-inspect");
        EventWaitHandle[] signals = [open,settings,inspect];
        if (!first && session==null)
        {
            if (!trayOnly) signals[Array.IndexOf(commands,command)].Set();
            return 0;
        }

        var notice=new ExitNotice(Profile.DirectoryPath,session);
        if (session==null && notice.Enabled)
        {
            try
            {
                ExitTask.Launch(Profile.DirectoryPath,Guid.NewGuid(),command);
                return 0;
            }
            catch (Exception ex)
            {
                notice.FallbackReason=ex switch
                {
                    InvalidOperationException => ex.Message,
                    UnauthorizedAccessException => "Windows 拒绝访问退出检查任务，本次仅在下次启动时补报。",
                    TimeoutException => "等待 Windows 启动托盘超时，本次仅在下次启动时补报。",
                    _ => $"Windows 任务计划程序未能启动退出检查（0x{ex.HResult:X8}）。本次仅在下次启动时补报。"
                };
            }
        }
        // The launcher keeps the existing command events alive until the tray has taken over.
        // A late scheduled action cannot become a second resident after a fallback.
        using var primary=new Mutex(true,Instance+"-primary",out bool only);
        if (!only) return 0;
        using var lease=session.HasValue && !first ? ExitTask.Accept(Profile.DirectoryPath,session.Value,notice) : null;
        if (session.HasValue && lease==null) return 2;
        try { if (!session.HasValue && notice.Enabled) notice.Start(); }
        catch (Exception ex) { MessageBox.Show("退出通知未就绪，请在「启动与托盘」检查。\n"+ex.Message,"TG-Guard"); }
        return notice.RunTray(()=>RunResident(notice,lease,signals,command));
    }

    internal static Mutex? OpenInstance(string name,bool firstAtLevel,out bool first)
    {
        first=false;
        try
        {
            var single=new Mutex(false,name,out first);
            if (first || !firstAtLevel) return single;
            single.Dispose();
            return null;
        }
        catch (UnauthorizedAccessException) { return null; }
    }

    static int RunResident(ExitNotice notice,FileStream? lease,EventWaitHandle[] signals,string command)
    {
        try
        {
            notice.Recover();
        }
        catch (Exception ex) { MessageBox.Show("无法检查上次的退出提醒。\n"+ex.Message,"TG-Guard"); }
        using var form = new GuardForm { exitNotice=notice };
        form.UpdateNotice();
        form.StartTray(signals);
        if (notice.FallbackReason!=null) form.ShowNotification("退出通知仅支持启动补报",notice.FallbackReason,ToolTipIcon.Warning);
        form.RunTrayLoop(command);
        if (form.exiting || form.sessionEnding) notice.Stop();
        if (form.exiting && form.emergencyFinish!=EmergencyFinish.None)
            EmergencyCompletion.Finish(form.emergencyFinish,lease,notice.Scheduled,EmergencyCompletion.Apply);
        return 0;
    }

    // Marshal startup and background events without creating a settings HWND.
    readonly SynchronizationContext uiContext;
    void PostToUi(Action action) => uiContext.Post(_ =>
    {
        if (!exiting && !IsDisposed) action();
    },null);

    void RunTrayLoop(string command)
    {
        if (command!="--tray") PostToUi(() => Dispatch(command));
        SystemEvents.SessionEnded+=OnSessionEnded;
        try { Application.Run(); }
        finally { SystemEvents.SessionEnded-=OnSessionEnded; }
    }

    void StartTray(EventWaitHandle[] signals)
    {
        resident = true;
        actions = new ContextMenuStrip { Font=Font, ShowImageMargin=false };
        ToolStripMenuItem Item(string name,Action onClick)
        {
            var item = new ToolStripMenuItem(name);
            item.Click += (_,_) => onClick();
            actions.Items.Add(item);
            return item;
        }
        trayLaunch = Item(UiText.Launch,() => Dispatch("--open"));
        Item("保护设置",() => Dispatch("--settings"));
        trayInspect = Item(UiText.Inspect,() => Dispatch("--inspect"));
        trayLock = Item(UiText.Lock,async () => await Perform(Lock));
        actions.Items.Add(new ToolStripSeparator());
        Item("退出 TG-Guard",ExitTray);
        tray = new NotifyIcon { Icon=Icon, ContextMenuStrip=actions, Visible=true };
        if (!testing)
        {
            try { GuardLinks.SyncPrivileges(Environment.ProcessPath!,telegram.Text); }
            catch (Exception ex) { ShowNotification("启动入口权限同步失败",ex.Message,ToolTipIcon.Warning); }
            StartProcessProtection();
            RestoreEmergencyKey();
        }
        tray.DoubleClick += (_,_) => Dispatch("--settings");
        tray.BalloonTipClicked += (_,_) =>
        {
            if (busy || exiting || !captureBalloon) return;
            SelectPage(Section.Capture);
            ShowSettings();
        };
        requests.Tick += (_,_) =>
        {
            for (int i=0;i<signals.Length;i++)
                if (signals[i].WaitOne(0)) Dispatch(commands[i]);
        };
        requests.Start();
        RefreshState();
    }

    void ShowNotification(string title,string message,ToolTipIcon icon,bool capture=false)
    {
        if (tray==null || exiting) return;
        captureBalloon=capture;
        tray.ShowBalloonTip(5000,title,message,icon);
    }

#if DEBUG
    internal static int TestWindowsNotice()
    {
        ApplicationConfiguration.Initialize();
        using var form=new GuardForm(Path.Combine(AppContext.BaseDirectory,"notice-sample.hc"));
        form.StartTray([]);
        bool shown=false;
        form.tray!.BalloonTipShown+=(_,_)=>shown=true;
        form.ShowSettings();
        form.SelectPage(Section.Capture);
        Application.DoEvents();
        var probe=form.pages[Section.Capture].Controls.OfType<Panel>().SelectMany(p=>p.Controls.OfType<Button>())
            .Single(b=>b.Text=="截图自测");
        var test=form.TestCapture(probe);
        var timer=Stopwatch.StartNew();
        while (timer.ElapsedMilliseconds<10500 && (!test.IsCompleted || !shown || timer.ElapsedMilliseconds<1800))
        {
            Application.DoEvents();
            Thread.Sleep(25);
        }
        var message=form.captureHistory.Items[0]?.ToString() ?? "";
        Console.WriteLine($"Windows BalloonTipShown: {shown}, {message}");
        form.resident=false;
        return shown && message.Contains("已收到自测") ? 0 : 19;
    }
#endif

    void UpdateTray()
    {
        if (tray == null) return;
        tray.Text = "TG-Guard  ·  " + state.Text + (client == null ? "" : "  ·  Telegram 运行中");
        trayLaunch!.Text=manualUnlock!=null && unlocked ? UiText.UnlockLaunch : launch.Text;
        trayLaunch.Enabled = launch.Enabled;
        trayInspect!.Enabled = inspect.Enabled;
        trayLock!.Enabled = close.Enabled;
    }

    void ShowSettings()
    {
        Show();
        WindowState=FormWindowState.Normal;
        Activate();
        BringToFront();
    }

    async void Dispatch(string command)
    {
        if (busy || exiting)
        {
            ActiveForm?.Activate();
            return;
        }
        SyncMounts(true);
        if (command == "--settings" || scanError != null || protectionIncident)
        {
            ShowSettings();
            return;
        }
        if (command == "--inspect")
        {
            if (inspect.Enabled) await Perform(() => { ShowUsage(false); return Task.CompletedTask; });
            else ShowSettings();
            return;
        }
        if (client != null)
        {
            ShowNotification("Telegram 已启动","可从 Telegram 托盘图标恢复聊天窗口。",ToolTipIcon.Info);
            return;
        }
        if (!Profile.ValidExe(telegram.Text) || missingProfile || (!File.Exists(container.Text) && otherVolumes.Count != 0))
        {
            ShowSettings();
            return;
        }
        // A shortcut can also reach a resident copy with settings already open.
        if (Visible) Hide();
        await Perform(Launch);
    }

    async void ExitTray()
    {
        if (busy || exiting) return;
        SyncMounts();
        if (client != null)
        {
            ShowNotification("Telegram 仍在运行",UiText.ExitTelegram,ToolTipIcon.Warning);
            return;
        }
        if (unlocked) await Perform(Lock);
        if (unlocked || busy) return;
        if (scanError != null && MessageBox.Show("无法确认加密卷是否已卸载。仍退出 TG-Guard？",
            "TG-Guard",MessageBoxButtons.YesNo,MessageBoxIcon.Warning,MessageBoxDefaultButton.Button2)!=DialogResult.Yes) return;
        exiting=true;
        Close();
    }

    bool sessionEnding;
    void OnSessionEnded(object? sender,SessionEndedEventArgs e)
    {
        // A tray-only session has no form to receive FormClosing on sign-out.
        PostToUi(() =>
        {
            sessionEnding=true;
            Application.ExitThread();
        });
    }

    void OnClose(object? sender, FormClosingEventArgs e)
    {
        sessionEnding=e.CloseReason==CloseReason.WindowsShutDown;
        if (!resident || exiting || e.CloseReason != CloseReason.UserClosing) return;
        e.Cancel=true;
        if (!busy) Hide();
    }

    void StopTray(object? sender,EventArgs e)
    {
        // Both Close() and the enclosing using statement can dispose the form.
        Disposed-=StopTray;
        moduleScan?.Stop();
        injectionEvents?.Dispose();
        moduleTimer.Dispose();
        hotkey?.Dispose();
        requests.Dispose();
        watch.Dispose();
        timer.Dispose();
        guard?.Dispose();
        tray?.Dispose();
        actions?.Dispose();
        if (resident) Application.ExitThread();
    }
}
