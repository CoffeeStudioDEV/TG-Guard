using System.Diagnostics;
using static TgGuard.Ui;

namespace TgGuard;


internal sealed partial class GuardForm : ProtectedForm
{
    readonly TextBox container = new() { ReadOnly=true };
    readonly TextBox telegram = new() { ReadOnly=true, PlaceholderText=UiText.ChooseTelegram };
    readonly TextBox sourceBox = new() { ReadOnly=true, PlaceholderText=UiText.NoSource };
    readonly CheckBox screen = new() { Text="Telegram 防截屏", Font=Ui.Bold };
    readonly CheckBox captureAlerts = new() { Text="截图和录屏提醒",Font=Ui.Bold };
    readonly Label captureStatus;
    readonly ListBox captureHistory = new() { BorderStyle=BorderStyle.None, Font=Ui.Small, ForeColor=Ui.Ink,
        HorizontalScrollbar=true, IntegralHeight=false };
    readonly ComboBox drive = new() { DropDownStyle=ComboBoxStyle.DropDownList };
    readonly Label state, info, protection;
    readonly Button setup, launch, data, archive, open, close, inspect, mounted;
    readonly List<Control> settings = [];
    readonly System.Windows.Forms.Timer timer = new() { Interval = 150 };
    readonly System.Windows.Forms.Timer watch = new() { Interval = 2000 };
    Dictionary<char,string> otherVolumes = [];
    string? lastSnapshot, scanError;
    bool changingSelection, missingProfile;
    Vault? vault;
    Process? client;
    ScreenGuard? guard;
    bool busy;
    bool unlocked => vault?.Owned == true;
    readonly bool testing;
    static readonly string VersionText=Application.ProductVersion.Split('+')[0];
    enum Section { Files, Capture, Processes, Emergency, Permissions, Startup }
    readonly Dictionary<Section,Panel> pages=[];
    readonly Dictionary<Section,Button> navigation=[];
    readonly Label heading;
    readonly TextBox folderInfo=new() { ReadOnly=true,AccessibleName="当前容器文件" };
    readonly Button shortcuts;

    void SelectPage(Section which)
    {
        heading.Text=navigation[which].Text;
        if (which==Section.Startup) UpdateNotice();
        if (which==Section.Permissions) RefreshPermissions();
        if (which==Section.Processes) RefreshPolicies();
        foreach (var (id,button) in navigation)
        {
            pages[id].Visible=id==which;
            button.BackColor=id==which ? Color.FromArgb(28,76,90) : Ui.Navy;
            button.ForeColor=id==which ? Color.FromArgb(149,248,227) : Color.FromArgb(211,224,237);
        }
    }

    Button ActionButton(Control parent,string title,int x,int y,int width,Func<Task> handler,bool primary=false)
    {
        var button=Ui.Button(parent,title,x,y,width,primary);
        button.Click += async (_,_) => await Perform(handler);
        return button;
    }

    internal GuardForm(string? initialContainer = null)
    {
        uiContext=SynchronizationContext.Current ?? new WindowsFormsSynchronizationContext();
        testing = initialContainer != null;
        if (initialContainer!=null) ProtectionDirectory=Path.GetDirectoryName(initialContainer)!;
        Font=Ui.Body;
        Icon=Ui.AppIcon();
        AutoScaleMode=AutoScaleMode.Dpi;
        AutoScaleDimensions=new SizeF(96,96);
        ClientSize=new Size(848,680);
        AutoScroll=true;
        FormBorderStyle=FormBorderStyle.FixedSingle;
        StartPosition=FormStartPosition.CenterScreen;
        MaximizeBox=false;
        BackColor=Ui.Canvas;
        ForeColor=Ui.Ink;
        var rail=Ui.At(this,new Panel { BackColor=Ui.Navy },0,0,190,680);
        Ui.At(rail,new PictureBox { Image=Icon.ToBitmap(), SizeMode=PictureBoxSizeMode.Zoom },20,26,36,36);
        Ui.Label(rail,"TG-Guard",60,23,129,40,new Font("Segoe UI",13,FontStyle.Bold),Color.White);
        void Nav(Section id,string title,string glyph,int y)
        {
            var button=Ui.Navigation(rail,title,glyph,y);
            button.Click+=(_,_)=>SelectPage(id);
            navigation.Add(id,button);
            pages.Add(id,Ui.At(this,new Panel { Visible=false },214,86,610,572));
        }
        var railHint=Color.FromArgb(151,176,198);
        Ui.Label(rail,"安全防护",23,92,142,26,Ui.Small,railHint);
        Nav(Section.Files,"文件加密","\uE72E",126);
        Nav(Section.Capture,"防截屏","\uE7B3",178);
        Nav(Section.Processes,"进程防护","\uE9D9",230);
        Nav(Section.Emergency,"紧急情况","\uE7BA",282);
        Ui.Label(rail,"系统设置",23,357,142,26,Ui.Small,railHint);
        Nav(Section.Permissions,"权限管理","\uE8D7",391);
        Nav(Section.Startup,"启动与托盘","\uE713",443);
        Ui.At(rail,new Panel { BackColor=Color.FromArgb(53,74,96) },22,593,146,1);
        Ui.Label(rail,"作者  CoffeeStudio",21,608,162,28,Ui.Small,Color.LightSteelBlue);
        Ui.Label(rail,"版本  "+VersionText,21,635,154,24,Ui.Small,railHint);
        heading=Ui.Label(this,"文件加密",214,17,240,54,Ui.Title);
        var statusBar=Ui.At(this,new FlowLayoutPanel { FlowDirection=FlowDirection.RightToLeft,WrapContents=false },
            455,27,369,40);
        mounted=Ui.Button(statusBar,"切换加密卷",0,0,156);
        mounted.Margin=new Padding(12,0,0,0);
        state=Ui.Label(statusBar,"正在检测",0,0,200,36,Ui.Bold);
        state.Margin=Padding.Empty;
        state.TextAlign=ContentAlignment.MiddleRight;
        mounted.Click+=(_,_)=>ChooseMounted();

        var files=pages[Section.Files];
        var config=Card(files,0,220);
        void PathBox(TextBox box,string label,int y,int width)
        {
            Ui.Label(config,label,18,y,97,36,Ui.Small,Ui.Muted);
            box.AccessibleName=label;
            Ui.PathField(config,box,112,y,width);
        }
        Ui.Label(config,"本地数据",18,10,174,30,Ui.Bold);
        PathBox(telegram,"Telegram",48,380);
        settings.Add(Picker(config,telegram,"选择","Telegram|Telegram.exe",504,48,88));
        PathBox(sourceBox,UiText.Source,92,380);
        settings.Add(ActionButton(config,"选择",504,92,88,SelectSource));
        PathBox(container,UiText.Container,136,280);
        settings.Add(Picker(config,container,"选择","VeraCrypt|*.hc|所有文件|*.*",404,136,88));
        settings.Add(ActionButton(config,"新建",504,136,88,NewContainer));
        Ui.Label(config,"挂载盘符",18,178,96,32,Ui.Small,Ui.Muted);
        Ui.At(config,drive,112,181,74,28);
        drive.Items.AddRange("TUVWXYZSRQPONMLKJIHGFED".Select(c=>(object)c.ToString()).ToArray());
        settings.Add(drive);
        Ui.Label(config,"请将 Telegram 的下载和导出位置设在加密卷内。",195,178,400,34,Ui.Small,Ui.Muted);
        var operations=Card(files,232,148);
        Ui.Label(operations,"会话与附件",18,9,160,30,Ui.Bold);
        launch=ActionButton(operations,UiText.Launch,18,46,214,()=>Launch(true),true);
        setup=ActionButton(operations,"仅解锁",242,46,170,Unlock);
        close=ActionButton(operations,UiText.Lock,422,46,170,Lock);
        data=ActionButton(operations,"导入 tdata",18,94,123,()=>ImportFolder(true));
        archive=ActionButton(operations,"导入聊天记录或附件",151,94,184,()=>ImportFolder(false));
        open=ActionButton(operations,"打开加密卷",345,94,123,() =>
        {
            vault!.Prepare();
            Process.Start(new ProcessStartInfo(vault.Root) { UseShellExecute=true });
            return Task.CompletedTask;
        });
        inspect=ActionButton(operations,UiText.Inspect,478,94,114,() => { ShowUsage(false);return Task.CompletedTask; });
        BuildCapacityCard(Card(files,392,104));
        info=Ui.Label(files,"",4,500,602,46,Ui.Small,Ui.Muted);
        Ui.Label(files,"解锁期间，同一账户下的其他程序也能读取加密卷中的文件。",4,545,602,27,Ui.Small,Ui.Warning);

        var capturePage=pages[Section.Capture];
        var capture=Card(capturePage,0,128);
        Ui.At(capture,screen,20,10,560,32);
        Ui.Label(capture,"优先使用原生防截屏，不支持时采用跟随遮挡。\n快速拖动窗口或单独录制窗口时，跟随遮挡可能露出内容。",20,43,570,45,Ui.Small,Ui.Muted);
        protection=Ui.Label(capture,"",20,89,570,30,Ui.Small,Ui.Accent);
        BuildOwnProtection(Card(capturePage,140,94));
        var alerts=Card(capturePage,246,142);
        Ui.At(alerts,captureAlerts,20,11,397,34);
        var probe=Ui.Button(alerts,"截图自测",459,12,130);
        probe.Click+=async (_,_)=>await TestCapture(probe);
        Ui.Label(alerts,"通过 Windows 通知提醒截图或录屏活动，无法确认是否截到 Telegram。\n取色可能触发提醒，部分截图方式可能漏报。",20,50,570,48,Ui.Small,Ui.Muted);
        captureStatus=Ui.Label(alerts,"",20,100,570,34,Ui.Small,Ui.Accent);
        var events=Card(capturePage,400,170);
        Ui.Label(events,"本次会话提醒",20,13,320,32,Ui.Bold);
        Ui.Divider(events,20,56,570);
        Ui.At(events,captureHistory,22,68,565,88);
        captureHistory.Items.Add(UiText.NoAlerts);
        Ui.Button(events,"清空",495,11,94).Click+=(_,_)=>ClearAlerts();

        var processes=pages[Section.Processes];
        BuildProcessPage(Card(processes,0,204),Card(processes,216,174),Card(processes,402,168));
        var emergency=pages[Section.Emergency];
        BuildEmergencyPage(Card(emergency,0,272),Card(emergency,284,176),Card(emergency,472,98));
        var permissions=pages[Section.Permissions];
        BuildPermissions(Card(permissions,0,170),Card(permissions,182,170),Card(permissions,364,134));
        var startup=pages[Section.Startup];
        var links=Card(startup,0,140);
        Ui.Label(links,"Telegram 快捷方式",20,16,342,36,Ui.Bold);
        shortcuts=ActionButton(links,"创建或更新快捷方式",387,16,202,() =>
        {
            Profile.CreateLinks(telegram:telegram.Text);
            SaveProfile();
            MessageBox.Show(this,"已更新桌面和开始菜单中的 Telegram (TG-Guard) 快捷方式。","TG-Guard");
            return Task.CompletedTask;
        },true);
        Ui.Label(links,"从桌面或开始菜单打开 Telegram (TG-Guard)，输入加密卷密码后启动。\n使用原版快捷方式或外部链接时，可能绕过 TG-Guard。",20,61,570,62,Ui.Small,Ui.Muted);
        BuildStartupOptions(Card(startup,152,136));
        BuildExitNotice(Card(startup,300,136));
        var current=Card(startup,448,122);
        Ui.Label(current,"当前容器文件",20,12,300,32,Ui.Bold);
        Ui.PathField(current,folderInfo,20,56,570);

        Profile? profile = null;
        string? loadError = null;
        if (!testing)
        {
            try { profile=Profile.Load(); }
            catch (Exception ex) { loadError=ex.Message; }
        }
        container.Text=initialContainer ?? profile?.Container ?? Profile.DefaultVolume;
        LoadEmergencyChoices();
        SetResultDisplay(File.Exists(ResultPreferencePath));
        telegram.Text=Profile.ValidExe(profile?.Telegram) ? profile!.Telegram : Profile.Detect();
        screen.Checked=profile?.Screen ?? true;
        captureAlerts.Checked=profile?.CaptureAlerts ?? true;
        sourceBox.Text=profile?.Source ?? DetectSource();
        missingProfile = loadError != null || (profile != null && !File.Exists(container.Text));
        drive.SelectedItem=profile?.Drive ?? drive.Items.Cast<string>().FirstOrDefault(x=>!Environment.GetLogicalDrives().Contains(x+@":\")) ?? "T";
        if (drive.SelectedIndex < 0) drive.SelectedIndex=0;
        container.TextChanged+=(_,_)=>{ if (!changingSelection) { missingProfile=false; SyncMounts(true); } };
        telegram.TextChanged+=(_,_)=> { sourceBox.Text=DetectSource(); RefreshState(); };
        drive.SelectionChangeCommitted+=(_,_)=>SaveOrWarn();
        screen.CheckedChanged+=ChangeCapture;
        captureAlerts.CheckedChanged+=ChangeCapture;
        timer.Tick+=MonitorClient;
        watch.Tick+=(_,_)=>{ if (!busy) SyncMounts(); };
        Activated+=(_,_)=>{ if (!busy) SyncMounts(); };
        Resize+=(_,_)=>{ if (resident && WindowState==FormWindowState.Minimized) Hide(); };
        FormClosing+=OnClose;
        // Close() disposes a never-shown form without raising FormClosed.
        Disposed+=StopTray;
        SelectPage(Section.Files);
        SyncMounts(true, !testing && profile==null && loadError==null);
        watch.Start();
        if (loadError != null) info.Text=loadError;
    }

    string DetectSource()
    {
        try { return Vault.Locate(telegram.Text) ?? ""; }
        catch (IOException) { return ""; }
    }

    void SaveProfile()
    {
        if (testing || missingProfile || drive.SelectedIndex<0 || !File.Exists(container.Text)) return;
        new Profile(telegram.Text,container.Text,drive.Text,screen.Checked,
            string.IsNullOrEmpty(sourceBox.Text) || sourceBox.Text == DetectSource() ? null : sourceBox.Text,
            captureAlerts.Checked).Save();
    }
    void SaveOrWarn()
    {
        try { SaveProfile(); }
        catch(Exception ex) { MessageBox.Show("无法保存设置。\n"+ex.Message,"TG-Guard"); }
    }

    Button Picker(Panel parent,TextBox box,string caption,string filter,int x,int y,int width) =>
        ActionButton(parent,caption,x,y,width,() =>
        {
            using var dialog = new OpenFileDialog { Filter=filter, RestoreDirectory=true, AddToRecent=false };
            if (dialog.ShowDialog(this)==DialogResult.OK)
            {
                box.Text=dialog.FileName;
                missingProfile=false;
                SaveProfile();
                if (!testing && box==telegram) GuardLinks.SyncPrivileges(Environment.ProcessPath!,telegram.Text);
            }
            return Task.CompletedTask;
        });

    Task SelectSource()
    {
        using var folder=new FolderBrowserDialog { Description=UiText.ChooseSource,UseDescriptionForTitle=true,AddToRecent=false };
        if (folder.ShowDialog(this)==DialogResult.OK)
        {
            if (!Path.GetFileName(folder.SelectedPath).Equals("tdata",StringComparison.OrdinalIgnoreCase))
                throw new IOException("请选择 tdata 目录。");
            Import.CheckPath(folder.SelectedPath);
            sourceBox.Text=folder.SelectedPath;
            SaveProfile();
        }
        return Task.CompletedTask;
    }

    Task NewContainer()
    {
        using var dialog=new SaveFileDialog { Filter="VeraCrypt|*.hc", FileName="TG-Guard.hc",
            RestoreDirectory=true, AddToRecent=false, OverwritePrompt=false };
        if (dialog.ShowDialog(this)==DialogResult.OK)
        {
            if (File.Exists(dialog.FileName)) throw new IOException("此文件已存在，请使用新名称。");
            container.Text=dialog.FileName;
            missingProfile=false;
        }
        return Task.CompletedTask;
    }

    void SyncMounts(bool redraw = false, bool startup = false)
    {
        var prior = vault;
        var priorError = scanError;
        try
        {
            var mounts = Vault.ReadMounts();
            var snapshot = string.Join('\0',mounts.Select(x => $"{x.Key}:{x.Value}"));
            if (lastSnapshot != snapshot || redraw || priorError != null)
            {
                otherVolumes.Clear();
                foreach (var (letter,path) in mounts)
                {
                    if (letter < 'D' || path.Length < 3 || path[1] != ':' || path[2] != '\\') continue;
                    if (path.Equals(container.Text,StringComparison.OrdinalIgnoreCase)
                        || (Directory.Exists($@"{letter}:\TG-Guard\Desktop") && Directory.Exists($@"{letter}:\TG-Guard\Archive")))
                        otherVolumes[letter] = path;
                }
                lastSnapshot = snapshot;
                redraw = true;
            }
            if (startup && !File.Exists(container.Text) && otherVolumes.Count == 1)
            {
                changingSelection = true;
                try { container.Text = otherVolumes.Values.Single(); }
                finally { changingSelection = false; }
            }
            var actual = Vault.FindMounted(container.Text,mounts);
            if (actual != null)
            {
                drive.SelectedItem = actual.Letter.ToString();
                if (prior?.Owned != true || prior.Letter != actual.Letter ||
                    !prior.Container.Equals(actual.Container,StringComparison.OrdinalIgnoreCase))
                {
                    vault = actual;
                    info.Text = $"检测到已挂载的加密卷 {actual.Letter}:，启动新会话前会先正常卸载，再验证密码。";
                    redraw = true;
                }
            }
            else
            {
                if (prior?.Owned == true) redraw = true;
                vault = null;
            }
            if (priorError != null && actual != null) info.Text = $"已重新核实挂载状态，当前盘符 {actual.Letter}:。";
            if (manualUnlock is { } grant && (vault!=grant.Volume || vault.MountIdentity()!=grant.Id))
            {
                manualUnlock=null;
                redraw=true;
            }
            scanError = null;
        }
        catch (Exception ex) { manualUnlock=null; scanError = ex.Message; }
        if (redraw || priorError != scanError) RefreshState();
        else RefreshCapacity();
    }

    void ChooseMounted()
    {
        SyncMounts(true);
        if (busy || unlocked || scanError != null || otherVolumes.Count == 0) return;
        var menu = new ContextMenuStrip();
        foreach (var (letter,path) in otherVolumes)
            menu.Items.Add($"{letter}:   {path.Replace("&","&&")}", null, (_,_) => { container.Text = path; SaveOrWarn(); });
        menu.Closed += (_,_) => menu.Dispose();
        menu.Show(mounted,0,mounted.Height);
    }



    void RefreshState()
    {
        moduleTimer.Interval=unlocked || client!=null || busy ? 250 : 2000;
        bool ready = !busy && scanError==null;
        bool hasContainer=File.Exists(container.Text);
        state.Text = busy ? "处理中…" : scanError!=null ? "挂载状态未知" :
            unlocked ? $"已解锁    {vault!.Letter}:" : missingProfile ? "找不到容器文件" :
            hasContainer ? "当前容器未挂载" : "待创建加密卷";
        Text = $"TG-Guard  {VersionText}   /   {state.Text}" + (IsHandleCreated && CurrentMode==Failed ? "   /   防截屏未生效" : "");
        state.ForeColor=scanError!=null || missingProfile ? Color.Firebrick : unlocked ? Ui.Warning :
            hasContainer ? Ui.Accent : Ui.Muted;
        mounted.Text=$"切换加密卷 ({otherVolumes.Count})";
        mounted.Visible=ready && !unlocked && client==null && otherVolumes.Count!=0;
        foreach (var setting in settings) setting.Enabled=!busy && !unlocked && client==null;
        screen.Enabled=!busy;
        captureAlerts.Enabled=!busy && screen.Checked;
        RefreshNoticeStatus();
        shortcuts.Enabled=!busy;
        emergencyButton.Enabled=!busy && (client!=null || unlocked || pendingExpansion!=null);
        exitAfterLock.Enabled=notifyCompletion.Enabled=!busy;
        startupButton.Enabled=!busy;
        exitNoticeButton.Enabled=!busy;
        if (scanError!=null) info.Text=$"无法确认是否已上锁，将自动复查。\n{scanError}";
        else if (!busy && client!=null && !unlocked) info.Text="Telegram 仍在运行，但未检测到所选卷，请退出并检查 VeraCrypt。";
        else if (ready && !unlocked && client==null)
        {
            info.Text=missingProfile?UiText.MissingContainer:
                otherVolumes.Count>0?"点击右上角的「切换加密卷」，可选择已挂载的加密卷。":
                !hasContainer?"首次加密时，请确认会话目录并设置加密卷密码。":"只想查看文件时，点击「仅解锁」即可，无需启动 Telegram。";
        }
        setup.Text=hasContainer?"仅解锁":"创建加密卷";
        launch.Text=client!=null?"Telegram 运行中":manualUnlock!=null && unlocked?UiText.Launch:
            !hasContainer?UiText.CreateAndLaunch:UiText.UnlockLaunch;
        RefreshProcessControls();
        setup.Enabled=ready && !protectionIncident && !unlocked && client==null && !missingProfile;
        launch.Enabled=ready && !protectionIncident && client==null && !missingProfile;
        if (protectionIncident) info.Text="进程防护已暂停解锁。请确认 Telegram 已关闭、加密卷已上锁。";
        inspect.Enabled=close.Enabled=data.Enabled=archive.Enabled=unlocked && ready && client==null;
        open.Enabled=unlocked && ready;
        if (client==null) protection.Text=screen.Checked?UiText.Standby:"已关闭";
        folderInfo.Text=container.Text;
        RefreshCapacity();
        UpdateTray();
    }

    async Task Perform(Func<Task> work)
    {
        if (busy) return;
        busy=true;
        RefreshState();
        try { await work(); }
        catch (OperationCanceledException) { }
        catch (Exception ex)
        {
            info.Text=ex.Message;
            if (!emergencyPending && !protectionIncident)
                MessageBox.Show(Visible?this:null,ex.Message,"TG-Guard",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }
        finally
        {
            busy=false;
            SyncMounts(true);
            if (emergencyPending) await EmergencyAsync();
        }
    }

    (Vault Volume,int Id)? manualUnlock;
    Task Unlock() => Authenticate(false);

    async Task Authenticate(bool launchAfter)
    {
        if (protectionIncident) throw new OperationCanceledException();
        RequireStopped();
        SyncMounts();
        if (scanError!=null) throw new IOException(scanError);
        if (missingProfile) throw new IOException(UiText.MissingContainer);
        // An existing mount is not proof of authentication for this launch.
        if (unlocked)
        {
            if (!launchAfter) return;
            await Lock();
            if (unlocked) throw new OperationCanceledException();
        }
        var create=!File.Exists(container.Text);
        var source=sourceBox.TextLength==0?null:sourceBox.Text;
        if (source!=null && container.Text.StartsWith(Path.TrimEndingDirectorySeparator(source)+@"\",StringComparison.OrdinalIgnoreCase))
            throw new IOException("请将容器文件保存在 tdata 目录之外。");
        var (estimate,large)=create && source!=null?await Task.Run(()=>Import.Estimate(source)):(0L,false);
        if (estimate>64000) throw new IOException("会话目录过大，请改用更大的现有 NTFS 加密卷。");
        if (drive.SelectedItem is not string selected) throw new IOException("请先在文件加密设置中选择挂载盘符。");
        var candidate=new Vault(container.Text,selected[0]);
        if (emergencyPending) throw new OperationCanceledException();
        using var dialog=new UnlockDialog(create,source,estimate,telegram.Text,container.Text,launchAfter,large);
        int verifiedId=0;
        int imported=0;
        dialog.Verify=async (secret,capacity)=>
        {
            if (protectionIncident || emergencyPending) throw new OperationCanceledException();
            RequireStopped();
            if (create && Path.GetDirectoryName(container.Text)==Profile.DirectoryPath)
                Directory.CreateDirectory(Profile.DirectoryPath);
            if (create && new DriveInfo(Path.GetPathRoot(container.Text)!).AvailableFreeSpace<capacity*1048576L)
                throw new IOException("磁盘空间不足，请调整容量或更换位置。");
            vault=candidate;
            var progress=new Progress<string>(s=>{ if (!dialog.IsDisposed) dialog.Progress(s); });
            await candidate.Unlock(secret,capacity,dialog.ExFat,CreationProgress(capacity,progress));
            if (create && source!=null && !emergencyPending)
            {
                dialog.Progress("正在导入并校验 tdata，请勿启动 Telegram…");
                int id=candidate.MountIdentity();
                try
                {
                    imported=await Task.Run(()=>Import.Copy(source,candidate.Data,()=>{
                        RequireStopped();
                        candidate.CheckMigration(id,false);
                    },()=>emergencyPending));
                    dialog.Progress("正在重新挂载新卷，确认密码和文件可用…");
                    await candidate.Lock();
                    if (emergencyPending) throw new OperationCanceledException();
                    await candidate.Unlock(secret);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    throw new IOException("导入或重新挂载失败，已保留原 tdata。\n"+ex.Message,ex);
                }
            }
            verifiedId=candidate.MountIdentity();
        };
        var result=Visible?dialog.ShowDialog(this):dialog.ShowDialog();
        if (dialog.Failure!=null) throw dialog.Failure;
        if (result==DialogResult.Retry) ShowSettings();
        if (emergencyPending || result!=DialogResult.OK || !candidate.Owned) throw new OperationCanceledException();
        if (imported>0 && !testing) SaveProfile();
        else SaveOrWarn();
        if (dialog.CreateLinks && !testing)
        {
            try { Profile.CreateLinks(telegram:telegram.Text); }
            catch (Exception ex) { MessageBox.Show(ex.Message+"\n可从启动与托盘页面重试。","TG-Guard"); }
        }
        if (imported>0 && source!=null)
        {
            if (await ConfirmSourceCleanup(source,candidate,verifiedId,imported))
            {
                sourceBox.Clear();
                SaveOrWarn();
                info.Text="已校验加密副本，原 tdata 已覆盖并删除。";
            }
            else info.Text="已保留原 tdata。";
        }
        else if (!create && source!=null && !Directory.Exists(candidate.Data) && MessageBox.Show(Visible?this:null,
            $"卷内没有会话。将以下目录复制进加密卷并校验？\n{source}","匹配到 tdata",MessageBoxButtons.YesNo)==DialogResult.Yes)
        {
            info.Text="正在导入并校验 tdata，请勿启动 Telegram…";
            using var progress=new ProtectedForm { Text="TG-Guard",StartPosition=FormStartPosition.CenterScreen,
                FormBorderStyle=FormBorderStyle.FixedDialog,ClientSize=new Size(430,105),ControlBox=false,BackColor=Color.White };
            Ui.Label(progress,info.Text,24,15,390,35);
            Ui.At(progress,new ProgressBar { Style=ProgressBarStyle.Marquee },24,64,382,7);
            progress.Show();
            int count=await Task.Run(()=>Import.Copy(source,candidate.Data,()=>{RequireStopped();candidate.Prepare();},()=>emergencyPending));
            info.Text=$"已导入并校验 {count} 个文件。原件仍在 {source}";
        }
        else info.Text=$"会话目录  {candidate.Data}\n下载目录  {candidate.Downloads}    导出目录  {candidate.Archive}";
        if (!launchAfter && candidate.MountIdentity()==verifiedId)
            manualUnlock=(candidate,verifiedId);
    }

    async Task Lock()
    {
        if (vault == null) return;
        RequireStopped();
        try { await vault.Lock(); }
        catch (VolumeBusyException) { if (!emergencyPending) ShowUsage(true); }
        if (!unlocked) info.Text = UiText.Locked;
    }

    void ShowUsage(bool pending)
    {
        if (WindowState == FormWindowState.Minimized) WindowState = FormWindowState.Normal;
        using var dialog = new UsageDialog(vault!,pending);
        if (Visible) dialog.ShowDialog(this); else { dialog.StartPosition=FormStartPosition.CenterScreen; dialog.ShowDialog(); }
        if (!unlocked) info.Text = UiText.Locked;
        else if (pending) info.Text = UiText.StillMounted+"请关闭占用程序，再点击「卸载并上锁」。";
    }

    internal static void RequireStopped()
    {
        var processes = Process.GetProcessesByName("Telegram");
        foreach (var process in processes) process.Dispose();
        if (processes.Length != 0) throw new IOException(UiText.ExitTelegram);
    }

    async Task ImportFolder(bool isData)
    {
        RequireStopped();
        using var folder = new FolderBrowserDialog
        {
            Description = isData ? UiText.ChooseSource : "选择导出的聊天或附件所在的文件夹",
            UseDescriptionForTitle = true, ShowNewFolderButton = false, AddToRecent = false,
            InitialDirectory = isData ? Path.GetDirectoryName(telegram.Text) ?? "" :
                Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads")
        };
        if (folder.ShowDialog(this) != DialogResult.OK) return;
        var source = folder.SelectedPath;
        var name = Path.GetFileName(source);
        if (string.IsNullOrEmpty(name) || (isData && !name.Equals("tdata", StringComparison.OrdinalIgnoreCase)))
            throw new IOException("请选中对应的子文件夹。");
        var v = vault!;
        var dest = isData ? v.Data : Path.Combine(v.Archive, name);
        if (MessageBox.Show(this, $"将复制整个目录并校验，原件会保留。\n\n{source}\n→ {dest}\n\n继续导入？",
            "导入到加密卷", MessageBoxButtons.OKCancel) != DialogResult.OK) return;
        info.Text = "正在复制并校验，请勿启动 Telegram 或修改源目录…";
        int n=await Task.Run(()=>Import.Copy(source,dest,()=>{RequireStopped();v.Prepare();},()=>emergencyPending));
        info.Text = $"已校验 {n} 个文件，保存至 {dest}。\n确认能正常使用后，请清理原始明文目录。";
    }

    // External open requests still require authentication. Only the main button
    // can reuse the exact mount authenticated by the local unlock dialog.
    Task Launch()=>Launch(false);

    async Task Launch(bool fromMain)
    {
        if (protectionIncident) throw new OperationCanceledException();
        RequireStopped();
        if (!File.Exists(telegram.Text) || !Path.GetFileName(telegram.Text).Equals("Telegram.exe", StringComparison.OrdinalIgnoreCase))
            throw new IOException(UiText.ChooseTelegram+"。");
        // Windows opens the image in the caller's context. The child still uses a limited token.
        if (!FileProtection.CanRun(telegram.Text))
        {
            SelectPage(Section.Permissions);
            ShowSettings();
            throw new IOException("当前 TG-Guard 无权读取或运行 Telegram.exe。\n\n请从托盘退出后，使用管理员启动入口重新打开，或将 Telegram 切换到推荐权限。");
        }
        var prior=vault;
        try
        {
            var grant=fromMain ? manualUnlock : null;
            if (grant is { } ticket)
            {
                if (vault!=ticket.Volume || ticket.Volume.MountIdentity()!=ticket.Id)
                    throw new IOException("挂载已变化，请重新解锁。");
            }
            else await Authenticate(true);
            if (emergencyPending) throw new OperationCanceledException();
            vault!.Prepare();
            if (!Directory.Exists(vault.Data))
            {
                info.Text = "卷内尚无 tdata。请导入已有会话，或再次启动并选择新登录。";
                if (MessageBox.Show(Visible?this:null, "卷内没有 tdata。要创建空白会话并重新登录吗？\n选“否”可返回导入已有 tdata。",
                    "新会话", MessageBoxButtons.YesNo, MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) != DialogResult.Yes) throw new OperationCanceledException();
                Directory.CreateDirectory(vault.Data);
            }
            if (emergencyPending) throw new OperationCanceledException();
            RequireStopped();
            if (grant is { } current && (vault!=current.Volume || current.Volume.MountIdentity()!=current.Id))
                throw new IOException("挂载已变化，请重新解锁。");
            vault.Prepare();
#if DEBUG
            if (testing) client = StartMock(vault);
            else
#endif
            client = StartClient(telegram.Text, vault, screen.Checked);
            injectionEvents?.Track(client);
            manualUnlock=null;
            ClearAlerts();
            StartCapture();
            timer.Start();
            if (resident) Hide();
            info.Text = $"会话目录  {vault.Data}。退出 Telegram 后自动上锁。\n请将下载路径设为 {vault.Downloads}，并将导出保存至 {vault.Archive}。";
        }
        catch
        {
            // If unlock succeeded but importing or launching failed, release this new mount.
            if (!emergencyPending && unlocked && client == null && scanError==null && !ReferenceEquals(prior,vault)) await Lock();
            throw;
        }
    }

    internal static Process StartClient(string executable, Vault vault, bool protectWindow=false)
    {
        var start = new ProcessStartInfo(executable) { WorkingDirectory = vault.Work, UseShellExecute = false };
        // Only a client built with the optional source integration reads this flag.
        start.Environment["TG_GUARD_WINDOW_PROTECTION"]=protectWindow ? "1" : "0";
        start.ArgumentList.Add("-workdir");
        start.ArgumentList.Add(vault.Work);
        return LaunchPrivileges.StartClient(start);
    }

    void ClearAlerts()
    {
        captureHistory.Items.Clear();
        captureHistory.Items.Add(UiText.NoAlerts);
    }

    async Task TestCapture(Button button)
    {
        // WindowFromPoint skips disabled controls. Keep the test pixel identifiable.
        if (button.Text=="自测中…") return;
        button.Text="自测中…";
        try
        {
            using var temporary=guard?.Monitor==null ? new CaptureWatch(()=>false,_=>{}) : null;
            var listener=temporary ?? guard!.Monitor!;
            var result=await listener.ProbeAsync(button);
            if (!IsDisposed) NotifyCapture(new("截图自测",result));
        }
        catch (Exception ex)
        {
            if (!IsDisposed) NotifyCapture(new("自测未完成",ex.Message));
        }
        finally
        {
            if (!button.IsDisposed) button.Text="截图自测";
        }
    }

    void NotifyCapture(CaptureNotice notice)
    {
        if (captureHistory.Items.Count==1 && (string)captureHistory.Items[0]! == UiText.NoAlerts) captureHistory.Items.Clear();
        captureHistory.Items.Insert(0,$"{DateTime.Now:HH:mm:ss}   {notice.Display}");
        if (captureHistory.Items.Count>30) captureHistory.Items.RemoveAt(30);
        ShowNotification("TG-Guard  ·  "+notice.Kind,notice.Details,ToolTipIcon.Warning,true);
    }

    void RefreshNoticeStatus()
    {
        captureStatus.Text=!screen.Checked ? "请先开启 Telegram 防截屏" : !captureAlerts.Checked ? "已关闭"
            : client==null ? UiText.Standby
            : guard?.NoticeStatus ?? "捕获事件未连接";
    }

    void StartCapture()
    {
        guard?.Dispose();
        guard=null;
        if (client==null || !screen.Checked)
        {
            protection.Text=client==null ? "已关闭" : "跟随遮挡已关闭 · 客户端原生设置重启后生效";
            return;
        }
        try
        {
            guard=new ScreenGuard(captureAlerts.Checked ? NotifyCapture : null);
            protection.Text=guard.Update(client.Id);
            RefreshNoticeStatus();
        }
        catch (Exception ex) { CaptureFailed(ex); }
    }

    void ChangeCapture(object? sender,EventArgs args)
    {
        StartCapture();
        SaveOrWarn();
        RefreshState();
    }

    void CaptureFailed(Exception ex)
    {
        guard?.Dispose();
        guard=null;
        protection.Text="防截屏未生效 · "+ex.Message;
        RefreshNoticeStatus();
        NotifyCapture(new("防截屏未生效",ex.Message));
    }

    async void MonitorClient(object? sender, EventArgs args)
    {
        if (client == null) return;
        if (!client.HasExited)
        {
            if (guard != null)
                try { protection.Text = guard.Update(client.Id); RefreshNoticeStatus(); }
                catch (Exception ex) { CaptureFailed(ex); }
            return;
        }
        if (busy) return;
        timer.Stop();
        guard?.Dispose();
        guard = null;
        client.Dispose();
        client = null;
        injectionEvents?.Track(null);
        await Perform(Lock);
    }


}
