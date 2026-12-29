using System.Diagnostics;

namespace TgGuard;

internal sealed partial class GuardForm
{
    readonly List<(Label State,Func<GuardProcessProtection.Status,bool> Check)> policyRows=[];
    readonly CheckBox localDetection=new() { Text="本地扫描",AutoCheck=false };
    readonly CheckBox sysmonDetection=new() { Text="Sysmon（需管理员启动）",AutoCheck=false };
    readonly CheckBox lockOnDll=new() { Text="检测到未签名或签名无效的外部 DLL",AutoCheck=false };
    readonly CheckBox autoLockOnAlert=new() { AutoCheck=false };
    LocalModuleScan? moduleScan;
    readonly System.Windows.Forms.Timer moduleTimer=new() { Interval=2000 };
    readonly DateTime guardStarted=GuardStartTime();
    Label moduleStatus=null!,sysmonStatus=null!,lastProcessAlert=null!,policySummary=null!,lockHint=null!;
    InjectionEvents? injectionEvents;
    bool scanningModules,accessWasProtected,protectionIncident;
    bool DetectionSelected=>localDetection.Checked || sysmonDetection.Checked;
    string LocalOffPath=>Path.Combine(ProtectionDirectory,"local-scan.disabled");
    string AutoLockPath=>Path.Combine(ProtectionDirectory,"process-alert-lock.enabled");
    string DllLockOffPath=>Path.Combine(ProtectionDirectory,"dll-alert-lock.disabled");

    static DateTime GuardStartTime()
    {
        using var self=Process.GetCurrentProcess();
        return self.StartTime.ToUniversalTime();
    }

    void BuildProcessPage(Panel detection,Panel response,Panel policies)
    {
        Ui.Label(detection,"检测方式",20,10,190,32,Ui.Bold);
        Ui.Label(detection,"TG-Guard 及通过它启动的 Telegram",217,10,371,32,Ui.Small,Ui.Muted)
            .TextAlign=ContentAlignment.MiddleRight;
        Ui.At(detection,localDetection,22,47,220,36);
        moduleStatus=Ui.Label(detection,"正在检查外部 DLL 的签名…",248,47,340,36,Ui.Small,Ui.Muted);
        Ui.At(detection,sysmonDetection,22,87,220,36);
        sysmonStatus=Ui.Label(detection,"等待订阅事件",248,87,340,36,Ui.Small,Ui.Muted);
        Ui.Divider(detection,20,136,570);
        Ui.Label(detection,"最近提醒",20,145,96,48,Ui.Small,Ui.Muted);
        lastProcessAlert=Ui.Label(detection,UiText.NoAlerts,118,145,469,48,Ui.Small,Ui.Muted);

        Ui.Label(response,"在以下情况自动上锁",20,10,214,32,Ui.Bold);
        lockHint=Ui.Label(response,"请先勾选一种检测方式",240,10,348,32,Ui.Small,Ui.Muted);
        lockHint.TextAlign=ContentAlignment.MiddleRight;
        Ui.At(response,lockOnDll,22,44,565,31);
        Ui.At(response,autoLockOnAlert,22,76,565,31);
        Ui.Caution(response,"触发后关闭 Telegram 并卸载加密卷，上锁成功后退出 TG-Guard。\n"+UiText.ForceRisk,113,49);

        Ui.Label(policies,"TG-Guard 自身防护",20,10,320,32,Ui.Bold);
        policySummary=Ui.Label(policies,"",363,10,225,32,Ui.Small,Ui.Accent);
        policySummary.TextAlign=ContentAlignment.MiddleRight;
        Ui.Divider(policies,20,49,570);
        void Row(string name,Func<GuardProcessProtection.Status,bool> check)
        {
            int x=policyRows.Count<3 ? 19 : 312;
            int y=56+policyRows.Count%3*34;
            var status=Ui.Label(policies,"",x,y,26,32,Ui.Bold);
            status.TextAlign=ContentAlignment.MiddleCenter;
            Ui.Label(policies,name,x+30,y,251,32,Ui.Small);
            status.AccessibleName=name;
            policyRows.Add((status,check));
        }
        Row("校验 tgcore.dll 的 SHA-256",_=>CoreLibrary.IsVerified);
        Row("限制内存写入和线程创建请求",p=>p.Access);
        Row("禁用旧式 DLL 扩展点",p=>p.Extensions);
        Row("阻止加载网络共享中的模块",p=>p.Remote);
        Row("阻止加载低完整性模块",p=>p.LowIntegrity);
        Row("优先从 System32 加载系统库",p=>p.SystemFirst);
        localDetection.Checked=!File.Exists(LocalOffPath);
        sysmonDetection.Checked=GuardLinks.AdminEnabled(ProtectionDirectory);
        localDetection.Click+=(_,_)=>ToggleLocalScan();
        sysmonDetection.Click+=(_,_)=>ToggleSysmon();
        lockOnDll.Click+=(_,_)=>ToggleAutoLock(true);
        autoLockOnAlert.Click+=(_,_)=>ToggleAutoLock();
        UpdateDetectionChoices();
    }

    void RefreshProcessControls()
    {
        bool editable=!busy && !protectionIncident;
        localDetection.Enabled=sysmonDetection.Enabled=editable;
        lockOnDll.Enabled=autoLockOnAlert.Enabled=editable && DetectionSelected;
    }

    void UpdateDetectionChoices()
    {
        moduleStatus.Visible=localDetection.Checked;
        sysmonStatus.Visible=sysmonDetection.Checked;
        lockHint.Visible=!DetectionSelected;
        // Hide the saved choices while there is no active detection source.
        lockOnDll.Checked=DetectionSelected && !File.Exists(DllLockOffPath);
        autoLockOnAlert.Checked=DetectionSelected && File.Exists(AutoLockPath);
        autoLockOnAlert.Text=(localDetection.Checked,sysmonDetection.Checked) switch
        {
            (true,false)=>"检测到 TG-Guard 的进程写入限制被移除",
            (false,true)=>"检测到进程映像被篡改或远程线程加载 DLL",
            _=>"检测到写入限制被移除、进程映像被篡改或远程线程加载 DLL"
        };
        RefreshProcessControls();
    }

    void ToggleLocalScan()
    {
        if (!ToggleProcessOption(localDetection,LocalOffPath,defaultOn:true)) return;
        UpdateDetectionChoices();
        UpdateLocalScan();
    }

    void ToggleSysmon()
    {
        if (!sysmonDetection.Enabled) return;
        bool enable=!sysmonDetection.Checked;
        bool elevate;
        try
        {
            elevate=GuardLinks.ConfigureAdmin(Environment.ProcessPath!,ProtectionDirectory,
                testing ? ProtectionDirectory : "",enable,telegram.Text);
        }
        catch (Exception ex)
        {
            // The choice is saved before the individual shortcuts are updated.
            bool saved=GuardLinks.AdminEnabled(ProtectionDirectory)==enable;
            if (saved) ApplySysmonChoice(enable);
            if (testing)
            {
                if (!saved) throw;
                return;
            }
            string message=saved
                ? "已保存 Sysmon 设置。\n\n"+ex.Message+
                  "\n可在「启动与托盘」重试更新快捷方式。"
                : ex.Message;
            MessageBox.Show(this,message,saved ? "已保存设置，快捷方式需要检查" : "保存 Sysmon 设置失败",
                MessageBoxButtons.OK,MessageBoxIcon.Warning);
            return;
        }
        ApplySysmonChoice(enable);
        if (testing) return;
        string notice=!enable && elevate ? "仍有程序启用了严格权限。" : "已更新桌面和开始菜单入口。";
        MessageBox.Show(this,notice+"\n"+LaunchSummary(elevate),"进程防护");
    }

    void ApplySysmonChoice(bool enable)
    {
        sysmonDetection.Checked=enable;
        UpdateDetectionChoices();
        UpdateSysmon(DateTime.UtcNow);
    }

    void ToggleAutoLock(bool dll=false)
    {
        if (!DetectionSelected) return;
        ToggleProcessOption(dll ? lockOnDll : autoLockOnAlert,dll ? DllLockOffPath : AutoLockPath,defaultOn:dll);
    }

    bool ToggleProcessOption(CheckBox option,string path,bool defaultOn)
    {
        if (!option.Enabled) return false;
        try
        {
            bool enable=!option.Checked;
            if (enable!=defaultOn)
            {
                Directory.CreateDirectory(ProtectionDirectory);
                using (File.Open(path,FileMode.OpenOrCreate,FileAccess.Write)) { }
            }
            else File.Delete(path);
            option.Checked=enable;
            return true;
        }
        catch (Exception ex)
        {
            if (testing) throw;
            MessageBox.Show(this,ex.Message,"进程防护",MessageBoxButtons.OK,MessageBoxIcon.Warning);
            return false;
        }
    }

    void RefreshPolicies()
    {
        var current=GuardProcessProtection.Inspect();
        int active=0;
        foreach (var (state,check) in policyRows)
        {
            bool applied=check(current);
            if (applied) active++;
            state.Text=applied ? "✓" : "!";
            state.AccessibleDescription=applied ? "已生效" : "未确认";
            state.ForeColor=applied ? Ui.Accent : Ui.Warning;
        }
        int pending=policyRows.Count-active;
        policySummary.Text=pending==0 ? $"{active} 项已生效" : $"{active} 项已生效  ·  {pending} 项未确认";
        policySummary.ForeColor=pending==0 ? Ui.Accent : Ui.Warning;
    }

    internal void StartProcessProtection()
    {
        var current=GuardProcessProtection.Inspect();
        if (!current.Complete) ShowNotification("部分进程保护未确认","请打开「进程防护」检查 Windows 策略。",ToolTipIcon.Warning);
        moduleTimer.Tick+=CheckProcessProtection;
        UpdateSysmon();
        UpdateLocalScan();
    }

    void UpdateSysmon(DateTime? enabledSinceUtc=null)
    {
        var previous=injectionEvents;
        injectionEvents=null;
        previous?.Dispose();
        if (!sysmonDetection.Checked) return;
        if (!LaunchPrivileges.Elevated)
        {
            sysmonStatus.Text=UiText.Restart;
            sysmonStatus.ForeColor=Ui.Warning;
            return;
        }

        InjectionEvents? subscription=null;
        void Post(Action action)
        {
            try
            {
                // A callback may already be queued when the user changes the subscription.
                PostToUi(()=>
                {
                    if (subscription!=null && subscription==injectionEvents) action();
                });
            }
            catch (InvalidOperationException) { } // The tray is closing.
        }
        try
        {
            subscription=new InjectionEvents(
                alert=>Post(()=>_ = HandleProcessAlert(alert)),
                error=>Post(()=>SetEventError(error)),enabledSinceUtc);
            injectionEvents=subscription;
            subscription.Track(client);
            sysmonStatus.Text="已订阅事件 7、8、25 · 范围取决于系统规则";
            sysmonStatus.ForeColor=Ui.Accent;
        }
        catch (InvalidOperationException ex) { SetEventError(ex.Message); }
    }

    void UpdateLocalScan()
    {
        moduleTimer.Stop();
        moduleScan?.Stop();
        moduleScan=null;
        scanningModules=false;
        if (!localDetection.Checked) return;

        moduleStatus.Text="正在检查外部 DLL 的签名…";
        moduleStatus.ForeColor=Ui.Muted;
        accessWasProtected=GuardProcessProtection.CheckAccess()==true;
        moduleScan=new LocalModuleScan();
        moduleTimer.Start();
        CheckProcessProtection(this,EventArgs.Empty);
    }

    void SetEventError(string error)
    {
        sysmonStatus.ForeColor=Ui.Warning;
        sysmonStatus.Text=error;
    }

    async void CheckProcessProtection(object? sender,EventArgs args)
    {
        var scanner=moduleScan;
        if (scanner==null || scanningModules || exiting || protectionIncident) return;
        scanningModules=true;
        try
        {
            bool? access=GuardProcessProtection.CheckAccess();
            if (access==false && accessWasProtected && GuardProcessProtection.LostRestriction())
            {
                accessWasProtected=false;
                RefreshPolicies();
                await HandleProcessAlert(new(Environment.ProcessId,guardStarted,"TG-Guard 的进程写入限制已被移除。",true));
                if (scanner!=moduleScan || exiting || protectionIncident) return;
            }
            if (access==true) accessWasProtected=true;
            var alerts=await scanner.ScanAsync(client);
            if (scanner!=moduleScan || exiting || IsDisposed || protectionIncident) return;
            moduleStatus.Text=moduleTimer.Interval==250
                ? "运行中 · 每 250 毫秒检查一次外部 DLL"
                : "运行中 · 每 2 秒检查一次外部 DLL";
            moduleStatus.ForeColor=Ui.Accent;
            foreach (var alert in alerts)
            {
                if (scanner!=moduleScan || protectionIncident) return;
                await HandleProcessAlert(alert);
            }
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception or
                                   UnauthorizedAccessException or NotSupportedException or IOException or
                                   DllNotFoundException or EntryPointNotFoundException)
        {
            if (scanner!=moduleScan || exiting || IsDisposed) return;
            moduleStatus.Text="暂时无法读取进程模块，将自动重试。";
            moduleStatus.ForeColor=Color.Firebrick;
        }
        finally { if (scanner==moduleScan) scanningModules=false; }
    }

    bool MatchesProcess(InjectionAlert alert)
    {
        if (alert.Pid==Environment.ProcessId) return alert.StartedUtc==guardStarted;
        try
        {
            return client!=null && client.Id==alert.Pid && !client.HasExited &&
                client.StartTime.ToUniversalTime()==alert.StartedUtc;
        }
        catch (Exception ex) when (ex is InvalidOperationException or System.ComponentModel.Win32Exception) { return false; }
    }

    async Task HandleProcessAlert(InjectionAlert alert)
    {
        if (!DetectionSelected || exiting || IsDisposed || protectionIncident || !MatchesProcess(alert)) return;
        lastProcessAlert.Text=$"{DateTime.Now:HH:mm:ss}  {alert.Message}";
        lastProcessAlert.ForeColor=Color.Firebrick;
        bool respond=alert.HighConfidence && (alert.ExternalDll ? lockOnDll.Checked : autoLockOnAlert.Checked);
        if (!respond)
        {
            ShowNotification("进程防护提醒",alert.Message,ToolTipIcon.Warning);
            return;
        }
        protectionIncident=true;
        manualUnlock=null;
        protectionReason=alert.Message;
        await EmergencyAsync();
    }
}
