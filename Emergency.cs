using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;

namespace TgGuard;

internal sealed class EmergencyKey : NativeWindow, IDisposable
{
    [DllImport("user32.dll",SetLastError=true)]
    static extern bool RegisterHotKey(IntPtr hwnd,int id,uint modifiers,uint key);
    [DllImport("user32.dll")]
    static extern bool UnregisterHotKey(IntPtr hwnd,int id);

    const int Id=0x471;
    readonly Action activate;
    readonly int chord;
    internal Keys KeysValue { get; }

    internal static bool Valid(Keys value)
    {
        var code=value & Keys.KeyCode;
        var modifiers=value & Keys.Modifiers;
        return (modifiers & (Keys.Control|Keys.Alt))!=0 &&
            (modifiers & ~(Keys.Control|Keys.Alt|Keys.Shift))==0 &&
            code is (>=Keys.A and <=Keys.Z) or (>=Keys.D0 and <=Keys.D9) or (>=Keys.F1 and <=Keys.F11);
    }

    internal static string Format(Keys value)
    {
        var code=value & Keys.KeyCode;
        var name=code is >=Keys.D0 and <=Keys.D9 ? code.ToString()[1..] : code.ToString();
        return (value.HasFlag(Keys.Control)?"Ctrl + ":"")+(value.HasFlag(Keys.Alt)?"Alt + ":"")+
            (value.HasFlag(Keys.Shift)?"Shift + ":"")+name;
    }

    internal EmergencyKey(Keys value,Action action)
    {
        if (!Valid(value)) throw new ArgumentException("请使用 Ctrl 或 Alt 搭配字母、数字或 F1 至 F11。");
        KeysValue=value;
        activate=action;
        int mods=(value.HasFlag(Keys.Alt)?1:0)|(value.HasFlag(Keys.Control)?2:0)|(value.HasFlag(Keys.Shift)?4:0);
        uint vk=(uint)(value&Keys.KeyCode);
        chord=mods|((int)vk<<16);
        CreateHandle(new CreateParams { Parent=new IntPtr(-3) });
        if (!RegisterHotKey(Handle,Id,(uint)mods|0x4000u,vk))
        {
            int code=Marshal.GetLastWin32Error();
            DestroyHandle();
            throw new Win32Exception(code,code==1409 ? "快捷键已被占用，请换一个组合。" : $"快捷键注册失败（{code}）。");
        }
    }

    protected override void WndProc(ref Message m)
    {
        if (m.Msg==0x0312 && m.WParam==Id && (m.LParam.ToInt64() & ~0x4000L)==chord) { activate(); return; }
        base.WndProc(ref m);
    }

#if DEBUG
    internal void SimulateMessage()
    {
        var msg=Message.Create(Handle,0x0312,Id,chord);
        WndProc(ref msg);
    }
#endif

    public void Dispose()
    {
        if (Handle==IntPtr.Zero) return;
        UnregisterHotKey(Handle,Id);
        DestroyHandle();
    }
}

internal sealed class ShortcutEditor : TextBox
{
    internal Keys Value { get; private set; }
    internal void Set(Keys value)
    {
        Value=value;
        Text=EmergencyKey.Format(value);
        SelectAll();
    }
    internal ShortcutEditor()
    {
        ReadOnly=true;
        BackColor=Color.White;
        TextAlign=HorizontalAlignment.Center;
        Font=Ui.Bold;
        AccessibleName="紧急上锁快捷键";
        Set(Keys.Control|Keys.Alt|Keys.F9);
    }
    protected override bool ProcessCmdKey(ref Message msg,Keys keyData)
    {
        if ((keyData&Keys.KeyCode) is Keys.Tab or Keys.Escape or Keys.Enter || keyData==(Keys.Alt|Keys.F4))
            return base.ProcessCmdKey(ref msg,keyData);
        if (EmergencyKey.Valid(keyData)) Set(keyData);
        return true;
    }
}

internal sealed partial class GuardForm
{
    readonly ShortcutEditor shortcutEditor=new();
    EmergencyKey? hotkey;
    Button emergencyButton=null!,disableKey=null!;
    readonly CheckBox showEmergencyResult=new() { Text="显示最近一次操作",Font=Ui.Bold,AutoCheck=false };
    readonly CheckBox exitAfterLock=new() { Text="上锁后退出 TG-Guard 并清理快捷方式",Font=Ui.Body,AutoCheck=false };
    readonly CheckBox notifyCompletion=new() { Text="紧急上锁完成后通知我",Font=Ui.Body,AutoCheck=false };
    EmergencyFinish emergencyFinish;
    Label keyStatus=null!,emergencyResult=null!,resultHint=null!;
    bool emergencyRunning;
    string? protectionReason;
    volatile bool emergencyPending;
    string PreferencesDirectory=>testing ? Path.GetDirectoryName(container.Text)! : Profile.DirectoryPath;
    string KeyPath=>Path.Combine(PreferencesDirectory,"emergency.key");
    string ResultPreferencePath=>Path.Combine(PreferencesDirectory,"show-emergency-result.enabled");

    void BuildEmergencyPage(Panel action,Panel keys,Panel status)
    {
        Ui.Label(action,"紧急上锁",20,15,275,36,Ui.Bold);
        emergencyButton=Ui.Button(action,"关闭 Telegram 并上锁",365,15,224,true);
        Ui.Label(action,"立即关闭由 TG-Guard 启动的 Telegram，卸载加密卷，不再询问。",20,58,570,32,Ui.Small,Ui.Muted);
        Ui.Caution(action,UiText.ForceRisk,96,36);
        Ui.At(action,exitAfterLock,22,147,565,32);
        Ui.Label(action,"删除桌面和开始菜单中的 TG-Guard 快捷方式，保留开机启动项。",44,179,543,32,Ui.Small,Ui.Muted);
        Ui.At(action,notifyCompletion,22,219,565,32);
        exitAfterLock.Click+=(_,_)=>ToggleEmergencyChoice(exitAfterLock);
        notifyCompletion.Click+=(_,_)=>ToggleEmergencyChoice(notifyCompletion);
        emergencyButton.BackColor=Color.Firebrick;
        emergencyButton.FlatAppearance.MouseOverBackColor=Color.DarkRed;
        emergencyButton.Click+=async (_,_)=>await EmergencyAsync();

        Ui.Label(keys,"全局快捷键",20,9,320,32,Ui.Bold);
        Ui.Label(keys,"点击输入框，按 Ctrl 或 Alt 搭配字母、数字或 F1 至 F11。",20,43,569,40,Ui.Small,Ui.Muted);
        Ui.At(keys,shortcutEditor,20,93,236,32);
        var save=Ui.Button(keys,"保存并启用",268,88,160,true);
        disableKey=Ui.Button(keys,"停用快捷键",440,88,145);
        disableKey.Enabled=false;
        keyStatus=Ui.Label(keys,"未启用 · 保存后，在托盘运行时也能紧急上锁",20,131,568,38,Ui.Small,Ui.Muted);
        save.Click+=(_,_)=>ChangeKey(shortcutEditor.Value);
        disableKey.Click+=(_,_)=>ChangeKey(Keys.None);
        Ui.At(status,showEmergencyResult,20,7,330,31);
        resultHint=Ui.Label(status,"仅在本页显示紧急上锁结果。上锁失败时始终提醒。",20,38,566,40,Ui.Small,Ui.Muted);
        emergencyResult=Ui.Label(status,"",20,38,566,45,Ui.Small,Ui.Muted);
        showEmergencyResult.Click+=(_,_)=>ToggleEmergencyResult();
    }

    string ChoicePath(CheckBox choice)=>Path.Combine(PreferencesDirectory,
        choice==exitAfterLock ? "emergency-exit-clean.enabled" : "emergency-notify.disabled");

    void LoadEmergencyChoices()
    {
        exitAfterLock.Checked=File.Exists(ChoicePath(exitAfterLock));
        notifyCompletion.Checked=!File.Exists(ChoicePath(notifyCompletion));
    }

    void ToggleEmergencyChoice(CheckBox choice)
    {
        if (busy || exiting) return;
        try
        {
            bool enable=!choice.Checked;
            var path=ChoicePath(choice);
            if (enable==(choice==exitAfterLock))
            {
                Directory.CreateDirectory(PreferencesDirectory);
                using (File.Open(path,FileMode.OpenOrCreate,FileAccess.Write)) { }
            }
            else if (File.Exists(path)) File.Delete(path);
            choice.Checked=enable;
        }
        catch (Exception ex)
        {
            MessageBox.Show(this,"未能保存紧急上锁选项。\n"+ex.Message,"TG-Guard",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }
    }

    void SetResultDisplay(bool enabled)
    {
        showEmergencyResult.Checked=enabled;
        emergencyResult.Text=enabled ? "暂无紧急上锁记录" : "";
        emergencyResult.ForeColor=Ui.Muted;
        emergencyResult.Visible=enabled;
        resultHint.Visible=!enabled;
    }

    void ToggleEmergencyResult()
    {
        bool enable=!showEmergencyResult.Checked;
        if (!enable) SetResultDisplay(false);
        try
        {
            // The empty marker stores only the preference, never a timestamp or result.
            if (enable)
            {
                Directory.CreateDirectory(PreferencesDirectory);
                using (File.Open(ResultPreferencePath,FileMode.OpenOrCreate,FileAccess.Write)) { }
                SetResultDisplay(true);
            }
            else File.Delete(ResultPreferencePath);
        }
        catch (Exception ex)
        {
            MessageBox.Show(this,"未能保存显示偏好，重启后请重新检查。\n"+ex.Message,"TG-Guard",
                MessageBoxButtons.OK,MessageBoxIcon.Warning);
        }
    }

    void DisplayEmergencyResult(string text,Color color)
    {
        if (!showEmergencyResult.Checked) return;
        emergencyResult.ForeColor=color;
        emergencyResult.Text=text;
    }

    void RestoreEmergencyKey()
    {
        try
        {
            if (!File.Exists(KeyPath)) return;
            if (!int.TryParse(File.ReadAllText(KeyPath),out int raw) || !EmergencyKey.Valid((Keys)raw))
                throw new IOException("已保存的快捷键无效，请重新设置。");
            shortcutEditor.Set((Keys)raw);
            RegisterKey((Keys)raw,false);
        }
        catch (Exception ex)
        {
            disableKey.Enabled=true;
            keyStatus.ForeColor=Color.Firebrick;
            keyStatus.Text="未启用 · "+ex.Message;
            ShowNotification("紧急快捷键未启用",ex.Message,ToolTipIcon.Warning);
        }
    }

    void ChangeKey(Keys value)
    {
        try { RegisterKey(value,true); }
        catch (Exception ex)
        {
            keyStatus.ForeColor=Color.Firebrick;
            keyStatus.Text=ex.Message+(hotkey==null?"":"  仍生效："+EmergencyKey.Format(hotkey.KeysValue));
        }
    }

    void RegisterKey(Keys value,bool save)
    {
        // Keep the old working binding until both registration and persistence succeed.
        if (hotkey?.KeysValue!=value)
        {
            EmergencyKey? next=value==Keys.None ? null : new EmergencyKey(value,()=>_ = EmergencyAsync());
            try
            {
                if (save)
                {
                    if (value==Keys.None) { if (File.Exists(KeyPath)) File.Delete(KeyPath); }
                    else
                    {
                        Directory.CreateDirectory(Path.GetDirectoryName(KeyPath)!);
                        File.WriteAllText(KeyPath+".tmp",((int)value).ToString());
                        File.Move(KeyPath+".tmp",KeyPath,true);
                    }
                }
            }
            catch { next?.Dispose(); throw; }
            hotkey?.Dispose();
            hotkey=next;
        }
        disableKey.Enabled=hotkey!=null;
        keyStatus.ForeColor=hotkey==null ? Ui.Muted : Ui.Accent;
        keyStatus.Text=hotkey==null ? "未启用" : "已启用   "+EmergencyKey.Format(value)+"   ·   托盘运行时有效";
    }

    async Task StopManagedClient(Process target)
    {
        if (!target.HasExited)
        {
            try { target.Kill(); }
            catch (Exception ex) when ((ex is InvalidOperationException or Win32Exception) && target.HasExited) { }
            await target.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(4));
        }
        timer.Stop();
        injectionEvents?.Track(null);
        guard?.Dispose();
        guard=null;
        client=null;
        target.Dispose();
    }

    [DllImport("user32.dll")]
    static extern IntPtr GetActiveWindow();
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern int GetClassName(IntPtr window,System.Text.StringBuilder name,int capacity);
    [DllImport("user32.dll")]
    static extern IntPtr GetDlgItem(IntPtr window,int id);
    [DllImport("user32.dll",CharSet=CharSet.Unicode)]
    static extern bool PostMessage(IntPtr window,uint message,IntPtr wParam,IntPtr lParam);

    // Only dismiss a native dialog on our UI thread. A Yes/No box ignores WM_CLOSE.
    static void CancelNativePrompt()
    {
        var dialog=GetActiveWindow();
        var name=new System.Text.StringBuilder(32);
        if (dialog==IntPtr.Zero || GetClassName(dialog,name,name.Capacity)==0 || name.ToString()!="#32770") return;
        const uint CloseMessage=0x10,CommandMessage=0x111;
        const int No=7;
        var decline=GetDlgItem(dialog,No);
        if (decline!=IntPtr.Zero) PostMessage(dialog,CommandMessage,No,decline);
        else PostMessage(dialog,CloseMessage,IntPtr.Zero,IntPtr.Zero);
    }

    async Task EmergencyAsync()
    {
        if (emergencyRunning || exiting) return;
        CancelNativePrompt();
        if (busy)
        {
            // Finish any active file write before dismount. Cancel a pending launch.
            emergencyPending=true;
            Application.OpenForms.Cast<Form>().FirstOrDefault(f=>f.Text=="TG-Guard  /  首次加密完成")?.Close();
            Application.OpenForms.OfType<UsageDialog>().FirstOrDefault()?.ReturnForEmergency();
            Application.OpenForms.OfType<UnlockDialog>().FirstOrDefault()?.ReturnForEmergency();
            return;
        }
        emergencyPending=false;
        emergencyRunning=busy=true;
        RefreshState();
        DisplayEmergencyResult("正在检查 Telegram 和加密卷…",Ui.Muted);
        bool success=false;
        bool hadSession=false;
        string result;
        try
        {
            // Pin the mount before waiting for the managed client. A failed stop
            // must not skip the dismount, and a remounted drive is a new target.
            var target=client;
            string path=container.Text;
            Vault? selected=null;
            int? mountId=null;
            string? volumeError=null;
            string? clientError=null;
            try
            {
                selected=Vault.FindMounted(path);
                mountId=selected?.MountIdentity();
            }
            catch (Exception ex) { volumeError=ex.Message; }
            hadSession=target!=null || selected!=null;
            if (target!=null)
            {
                try { await StopManagedClient(target); }
                catch (Exception ex) { clientError="未能确认 Telegram 已退出。"+ex.Message; }
            }
            if (selected!=null && mountId is int id)
            {
                try { await selected.ForceLock(id); }
                catch (Exception ex) { volumeError=ex.Message; }
            }
            if (pendingExpansion!=null)
            {
                if (Vault.FindMounted(pendingExpansion)!=null)
                    throw new IOException("扩容临时卷仍处于挂载状态，请在 VeraCrypt 中检查。"+pendingExpansion);
                pendingExpansion=null;
            }
            if (volumeError!=null) throw new IOException(clientError+"上锁失败。"+volumeError);
            if (Vault.FindMounted(path)!=null) throw new IOException("驱动仍报告当前卷已挂载。");
            if (clientError!=null) throw new IOException(UiText.Locked+clientError);
            success=true;
            result=(target!=null?"Telegram 已退出。":"没有由 TG-Guard 启动的 Telegram。")+
                (selected==null?"当前容器未挂载。":UiText.Locked);
        }
        catch(Exception ex) { result="未能确认紧急上锁结果。"+ex.Message; }
        finally { emergencyRunning=busy=false; SyncMounts(true); }
        if (scanError!=null || unlocked)
        {
            if (success) result=scanError!=null ? "挂载状态未知，请检查 VeraCrypt。" : UiText.StillMounted;
            success=false;
        }
        DisplayEmergencyResult($"{DateTime.Now:HH:mm:ss}   {result}",success ? Ui.Accent : Color.Firebrick);
        if (!success)
        {
            ShowNotification("紧急上锁未完成",result,ToolTipIcon.Warning);
            if (protectionIncident)
            {
                lastProcessAlert.Text=result;
                SelectPage(Section.Processes);
                ShowSettings();
            }
            return;
        }
        if (protectionIncident)
        {
            try
            {
                if (!testing) EmergencyCompletion.Notify(protectionReason+"\nTelegram 已退出，加密卷已卸载。TG-Guard 即将退出。",true,nonBlocking:true);
            }
            finally
            {
                exiting=true;
                Close();
            }
            return;
        }
        if (hadSession && exitAfterLock.Checked)
        {
            emergencyFinish=notifyCompletion.Checked ? EmergencyFinish.CleanAndNotify : EmergencyFinish.Clean;
            exiting=true;
            Close();
            return;
        }
        if (notifyCompletion.Checked)
            ShowNotification(hadSession?UiText.EmergencyDone:"无需紧急上锁",result,ToolTipIcon.Info);
    }
}
