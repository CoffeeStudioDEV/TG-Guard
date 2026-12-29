#if DEBUG
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace TgGuard;

internal sealed partial class GuardForm
{
    internal void TestDetectionOptions()
    {
        if (!testing || !localDetection.Visible) throw new InvalidOperationException();
        void Check(bool local,bool sysmon)
        {
            RefreshState();
            bool any=local || sysmon;
            if (localDetection.Checked!=local || sysmonDetection.Checked!=sysmon ||
                moduleStatus.Visible!=local || sysmonStatus.Visible!=sysmon ||
                moduleTimer.Enabled!=local || (moduleScan!=null)!=local ||
                GuardLinks.AdminEnabled(ProtectionDirectory)!=sysmon ||
                ((!sysmon || !LaunchPrivileges.Elevated) && injectionEvents!=null) ||
                (sysmon && !LaunchPrivileges.Elevated && sysmonStatus.Text!=UiText.Restart) ||
                lockOnDll.Enabled!=any || autoLockOnAlert.Enabled!=any || lockHint.Visible==any)
                throw new IOException($"Incorrect detection state for local={local}, Sysmon={sysmon}");
        }
        Check(true,false);
        if (!lockOnDll.Checked || autoLockOnAlert.Checked) throw new IOException("Wrong lock defaults");
        InvokeOnClick(autoLockOnAlert,EventArgs.Empty);
        InvokeOnClick(sysmonDetection,EventArgs.Empty);
        Check(true,true);
        Samples.Capture(this,"process-settings-both");
        InvokeOnClick(localDetection,EventArgs.Empty);
        Check(false,true);
        using (var saved=new GuardForm(container.Text))
            if (saved.localDetection.Checked || !saved.sysmonDetection.Checked || !saved.autoLockOnAlert.Checked)
                throw new IOException("Sysmon-only preference lost");
        InvokeOnClick(sysmonDetection,EventArgs.Empty);
        Check(false,false);
        if (lockOnDll.Checked || autoLockOnAlert.Checked) throw new IOException("Inactive lock choices shown");
        Samples.Capture(this,"process-settings-off");
        using (var reopened=new GuardForm(container.Text))
        {
            reopened.StartProcessProtection();
            if (reopened.DetectionSelected || reopened.moduleTimer.Enabled || reopened.injectionEvents!=null ||
                reopened.lockOnDll.Enabled || reopened.autoLockOnAlert.Enabled)
                throw new IOException("Disabled detection restarted");
        }
        InvokeOnClick(localDetection,EventArgs.Empty);
        Check(true,false);
        if (!lockOnDll.Checked || !autoLockOnAlert.Checked) throw new IOException("Lock choices lost");
        InvokeOnClick(autoLockOnAlert,EventArgs.Empty);
        Console.WriteLine("PASS independent detection, Sysmon launch preference, disabled restart and lock choices");
    }

    internal void TestResultDisplay()
    {
        if (!testing || !showEmergencyResult.Visible) throw new InvalidOperationException();
        const string sample="12:34:56   紧急操作样本";
        void CheckOff()
        {
            DisplayEmergencyResult(sample,Color.Firebrick);
            if (showEmergencyResult.Checked || emergencyResult.Visible || emergencyResult.Text!="" ||
                !resultHint.Visible || File.Exists(ResultPreferencePath))
                throw new IOException("Hidden result was retained");
        }
        CheckOff();
        ToggleEmergencyResult();
        DisplayEmergencyResult(sample,Ui.Accent);
        if (!emergencyResult.Visible || resultHint.Visible || emergencyResult.Text!=sample ||
            new FileInfo(ResultPreferencePath).Length!=0) throw new IOException("Result display failed");
        using (var reopened=new GuardForm(container.Text))
            if (!reopened.showEmergencyResult.Checked || reopened.emergencyResult.Text.Contains(sample))
                throw new IOException("Preference did not round trip");
        ToggleEmergencyResult();
        CheckOff();
        ToggleEmergencyResult();
        if (emergencyResult.Text.Contains(sample)) throw new IOException("Stale result");
        ToggleEmergencyResult();
        CheckOff();
        Console.WriteLine("PASS emergency display default, opt-in, restart, clear and re-enable");
        if (exitAfterLock.Checked || !notifyCompletion.Checked) throw new IOException("Incorrect emergency defaults");
        ToggleEmergencyChoice(exitAfterLock);
        ToggleEmergencyChoice(notifyCompletion);
        using (var reopened=new GuardForm(container.Text))
            if (!reopened.exitAfterLock.Checked || reopened.notifyCompletion.Checked || reopened.showEmergencyResult.Checked)
                throw new IOException("Emergency preferences did not round trip");
        ToggleEmergencyChoice(exitAfterLock);
        ToggleEmergencyChoice(notifyCompletion);
        Console.WriteLine("PASS independent emergency choices and persistence");
        TestEmergencyLinks(PreferencesDirectory);
    }

    void TestEmergencyLinks(string root)
    {
        var exe=Environment.ProcessPath!;
        var launch=Path.Combine(root,"Telegram (TG-Guard).lnk");
        var settings=Path.Combine(root,"TG-Guard 设置.lnk");
        GuardLinks.Create(exe,root,false);
        if (!StartupEntry.Configure(true,root)) throw new IOException("Missing test startup link");
        string startup=Path.Combine(root,"TG-Guard.lnk");
        foreach (bool enable in new[] {true,false})
        {
            GuardLinks.ConfigureAdmin(exe,root,root,enable);
            if (GuardLinks.AdminEnabled(root)!=enable || GuardLinks.RunsAsAdmin(launch)!=enable ||
                GuardLinks.RunsAsAdmin(settings)!=enable || GuardLinks.RunsAsAdmin(startup) ||
                !StartupEntry.Configure(null,root))
                throw new IOException("Incorrect UAC shortcut flags");
            GuardLinks.Create(exe,root,false);
            if (GuardLinks.RunsAsAdmin(launch)!=enable) throw new IOException("Lost elevation flag");
        }
        Console.WriteLine("PASS admin shortcut enable, repair, disable and tray startup");
        dynamic shell=Activator.CreateInstance(Type.GetTypeFromProgID("WScript.Shell",true)!)!;
        File.Delete(launch);
        var original=File.ReadAllBytes(startup);
        using (File.Open(startup,FileMode.Open,FileAccess.Read,FileShare.Read))
        {
            try { GuardLinks.Create(exe,root,false); }
            catch (IOException ex) when (ex.Message.Contains("开机启动")) { }
            if (!File.Exists(launch) || GuardLinks.RunsAsAdmin(launch) ||
                !original.SequenceEqual(File.ReadAllBytes(startup)))
                throw new IOException("Locked startup entry prevented desktop creation");
            // Exercise the checkbox and reload with a locked Startup link and
            // a missing desktop entry, independent of the installed Telegram ACL.
            File.Delete(launch);
            telegram.Text="";
            foreach (bool enable in new[] {true,false})
            {
                ToggleSysmon();
                using var reopened=new GuardForm(container.Text);
                if (sysmonDetection.Checked!=enable || reopened.sysmonDetection.Checked!=enable ||
                    GuardLinks.RunsAsAdmin(launch)!=enable || GuardLinks.RunsAsAdmin(settings)!=enable ||
                    !original.SequenceEqual(File.ReadAllBytes(startup)))
                    throw new IOException("Startup lock affected Sysmon selection or launch flags");
            }
        }
        Console.WriteLine("PASS locked Startup link, checkbox on/off, reload and desktop repair");
        using (File.Open(settings,FileMode.Open,FileAccess.Read,FileShare.Read))
        {
            ToggleSysmon();
            if (!sysmonDetection.Checked || !GuardLinks.AdminEnabled(root) || !GuardLinks.RunsAsAdmin(launch) ||
                GuardLinks.RunsAsAdmin(settings)) throw new IOException("Start menu conflict blocked the checkbox");
            ToggleSysmon();
            if (sysmonDetection.Checked || GuardLinks.AdminEnabled(root) || GuardLinks.RunsAsAdmin(launch))
                throw new IOException("Could not disable admin launch");
        }
        Console.WriteLine("PASS locked Start menu link, checkbox and desktop updates");
        dynamic other=shell.CreateShortcut(launch);
        other.TargetPath=Path.Combine(root,"other","TG-Guard.exe");
        other.Save();
        dynamic changed=shell.CreateShortcut(settings);
        changed.Arguments="--tray";
        changed.Save();
        void Silent(EmergencyFinish action)=>EmergencyCompletion.Complete(action,root,
            (_,_)=>throw new IOException("Unexpected notification"));
        EmergencyCompletion.Finish(EmergencyFinish.Clean,null,false,Silent);
        if (!File.Exists(launch) || !File.Exists(settings)) throw new IOException("Unrelated links removed");
        try
        {
            GuardLinks.ConfigureAdmin(exe,root,root,true);
            throw new InvalidOperationException("Changed foreign shortcuts");
        }
        catch (IOException) { }
        if (!GuardLinks.AdminEnabled(root) || (string)shell.CreateShortcut(launch).TargetPath!=(string)other.TargetPath)
            throw new IOException("Preference lost or foreign shortcut overwritten");
        try { GuardLinks.ConfigureAdmin(exe,root,root,false); }
        catch (IOException) { }
        if (GuardLinks.AdminEnabled(root)) throw new IOException("Foreign shortcut blocked disabling admin launch");
        File.Delete(launch);
        try { GuardLinks.Create(exe,root,false); }
        catch (IOException ex) when (ex.Message.Contains("开始菜单")) { }
        if (!File.Exists(launch) || (string)shell.CreateShortcut(settings).Arguments!="--tray")
            throw new IOException("Start menu conflict prevented desktop creation");
        File.Delete(launch);
        File.Delete(settings);
        GuardLinks.Create(exe,root,false);
        Silent(EmergencyFinish.None);
        if (!File.Exists(launch) || !File.Exists(settings)) throw new IOException("Cleanup ran without opt-in");
        Silent(EmergencyFinish.Clean);
        if (File.Exists(launch) || File.Exists(settings) || !StartupEntry.Configure(null,root))
            throw new IOException("Link cleanup failed");
        StartupEntry.Configure(false,root);
        Console.WriteLine("PASS optional silent cleanup preserves foreign targets, modified arguments and startup link");
    }

    static async Task<InjectionAlert> ObserveSampleDll(Stopwatch clock)
    {
        var pending=new TaskCompletionSource<InjectionAlert>(TaskCreationOptions.RunContinuationsAsynchronously);
        string name=$"sample-{Guid.NewGuid():N}.dll";
        string file=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..",name));
        using var events=new InjectionEvents(alert=>
        {
            if (alert.Pid==Environment.ProcessId && alert.Message.Contains(name,StringComparison.OrdinalIgnoreCase))
                pending.TrySetResult(alert);
        },reason=>pending.TrySetException(new IOException(reason)));
        File.Copy(Path.Combine(AppContext.BaseDirectory,"tgcore.dll"),file);
        try
        {
            clock.Restart();
            var handle=NativeLibrary.Load(file);
            try
            {
                var alert=await pending.Task.WaitAsync(TimeSpan.FromSeconds(15));
                Console.WriteLine($"DLL load to Sysmon alert: {clock.ElapsedMilliseconds} ms, {alert.Message}");
                if (!alert.HighConfidence || !alert.ExternalDll) throw new IOException("Sample DLL classification");
                return alert;
            }
            finally { NativeLibrary.Free(handle); }
        }
        finally { File.Delete(file); }
    }

    internal static int TestEmergency(bool security=false,bool liveSysmon=false,bool localDll=false)
    {
        ApplicationConfiguration.Initialize();
        var letter="UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\"));
        var dir=Directory.CreateTempSubdirectory("TGGuard-Emergency-");
        var path=Path.Combine(dir.FullName,"sample.hc");
        var key=Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        var owner=new Vault(path,letter);
        int result=1;
        try
        {
            if (StartupEntry.Configure(null,dir.FullName) || !StartupEntry.Configure(true,dir.FullName) ||
                !StartupEntry.Configure(null,dir.FullName) || StartupEntry.Configure(false,dir.FullName) ||
                StartupEntry.Configure(null,dir.FullName)) throw new IOException("Shortcut did not round trip");
            Console.WriteLine("PASS temporary Startup shortcut --tray");
            owner.Unlock(key,32).GetAwaiter().GetResult();
            var file=Path.Combine(owner.Work,"saved.txt");
            File.WriteAllText(file,"TG-Guard sample");
            using var form=new GuardForm(path);
            form.StartTray([]);
            var reactionTime=new Stopwatch();
            Process? clientProbe=null;
            string sample=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..",$"outside-{Guid.NewGuid():N}.dll"));
            IntPtr module=IntPtr.Zero;
            using var openSample=localDll ? File.OpenRead(file) : null;
            using var timeout=new System.Windows.Forms.Timer { Interval=6000 };
            timeout.Tick+=(_,_)=>{
                Console.Error.WriteLine("No response: "+form.moduleStatus.Text);
                form.exiting=true;
                form.Close();
            };
            form.PostToUi(async ()=>
            {
                try
                {
                    if (form.Visible || !form.unlocked || !form.emergencyButton.Enabled)
                        throw new IOException("Expected hidden tray with sample volume");
                    var combination=Keys.Control|Keys.Shift|Keys.Alt|Keys.F10;
                    form.RegisterKey(combination,true);
                    form.hotkey!.Dispose();
                    form.hotkey=null;
                    form.RestoreEmergencyKey();
                    if (form.hotkey?.KeysValue!=combination) throw new IOException("Restore binding failed");
                    var conflict=Keys.Control|Keys.Shift|Keys.Alt|Keys.F11;
                    using (var other=new EmergencyKey(conflict,()=>{}))
                    {
                        try { form.RegisterKey(conflict,true); throw new IOException("Occupied hotkey accepted"); }
                        catch (Win32Exception) { }
                    }
                    if (form.hotkey.KeysValue!=combination) throw new IOException("Lost previous binding");
                    Console.WriteLine("PASS registration, restore and conflict handling");
                    if (liveSysmon)
                    {
                        using var log=new System.Diagnostics.Eventing.Reader.EventLogReader("Microsoft-Windows-Sysmon/Operational");
                        var totals=new Dictionary<int,int>();
                        for (int i=0;i<1000;i++)
                        {
                            using var entry=log.ReadEvent();
                            if (entry==null) break;
                            totals[entry.Id]=totals.GetValueOrDefault(entry.Id)+1;
                        }
                        Console.WriteLine("Sysmon event counts: "+string.Join(", ",totals));
                        await ObserveSampleDll(new Stopwatch());
                    }
                    var start=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"TG-Guard.exe"))
                        { UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=owner.Work };
                    start.ArgumentList.Add("--self-test");
                    start.ArgumentList.Add(liveSysmon ? "dll-client" : "emergency-client");
                    var p=LaunchPrivileges.StartClient(start);
                    form.client=p;
                    using var observer=Process.GetProcessById(p.Id);
                    observer.EnableRaisingEvents=true;
                    if (liveSysmon)
                    {
                        if (!LaunchPrivileges.Elevated || !OpenProcessToken(p.Handle,10,out var token))
                            throw new IOException("Expected elevated guard and readable sample client token");
                        using (token)
                        using (var identity=new System.Security.Principal.WindowsIdentity(token.DangerousGetHandle()))
                        {
                            if (new System.Security.Principal.WindowsPrincipal(identity).IsInRole(
                                System.Security.Principal.WindowsBuiltInRole.Administrator))
                                throw new IOException("Sample client elevated");
                        }
                        Console.WriteLine("PASS elevated guard and standard user client");
                        var observed=new TaskCompletionSource<InjectionAlert>(TaskCreationOptions.RunContinuationsAsynchronously);
                        using var events=new InjectionEvents(a=>
                        {
                            if (a.Pid==p.Id && a.ExternalDll && a.Message.EndsWith("tgcore.dll",StringComparison.OrdinalIgnoreCase))
                                observed.TrySetResult(a);
                        },reason=>observed.TrySetException(new IOException(reason)));
                        await Task.Delay(1500);
                        if (p.HasExited) throw new IOException($"Sample client exited early: {p.ExitCode}");
                        events.Track(p);
                        if (!(await observed.Task.WaitAsync(TimeSpan.FromSeconds(8))).HighConfidence)
                            throw new IOException("Unsigned module in managed client missed");
                        Console.WriteLine("PASS managed client volume access and early DLL event");
                    }
                    form.timer.Start();
                    if (localDll)
                    {
                        clientProbe=Process.GetProcessById(p.Id);
                        clientProbe.EnableRaisingEvents=true;
                        form.StartProcessProtection();
                        while (form.scanningModules) await Task.Delay(15);
                        if (form.moduleTimer.Interval!=250) throw new IOException("Fast checks not running: "+form.protectionReason+" "+form.moduleStatus.Text);
                        File.Copy(Path.Combine(AppContext.BaseDirectory,"tgcore.dll"),sample);
                        timeout.Start();
                        reactionTime.Start();
                        module=NativeLibrary.Load(sample);
                        return;
                    }
                    if (security)
                    {
                        var signal=new InjectionAlert(Environment.ProcessId,form.guardStarted,"模拟进程篡改告警",true);
                        if (!form.lockOnDll.Checked || form.sysmonDetection.Checked) throw new IOException("Wrong DLL defaults");
                        form.ToggleAutoLock(true);
                        await form.HandleProcessAlert(signal with { ExternalDll=true });
                        using (var saved=new GuardForm(path))
                            if (saved.lockOnDll.Checked) throw new IOException("DLL opt-out not saved");
                        form.ToggleAutoLock(true);
                        if (form.autoLockOnAlert.Checked) throw new IOException("Automatic lock must be opt-in");
                        await form.HandleProcessAlert(signal);
                        form.ToggleAutoLock();
                        using (var reopened=new GuardForm(path))
                            if (!reopened.autoLockOnAlert.Checked) throw new IOException("Missing opt-in");
                        await form.HandleProcessAlert(signal with { StartedUtc=DateTime.UnixEpoch });
                        await form.HandleProcessAlert(signal with { Pid=p.Id,StartedUtc=p.StartTime.ToUniversalTime(),HighConfidence=false });
                        if (form.exiting || form.protectionIncident || observer.HasExited || !form.unlocked)
                            throw new IOException("Unexpected emergency response");
                        form.ToggleEmergencyChoice(form.exitAfterLock);
                        var reaction=Stopwatch.StartNew();
                        using (var held=File.OpenRead(file))
                        {
                            if (liveSysmon)
                            {
                                form.ToggleAutoLock();
                                signal=await ObserveSampleDll(reaction);
                            }
                            await form.HandleProcessAlert(signal);
                        }
                        if (!form.exiting || !observer.HasExited || form.unlocked || Vault.FindMounted(path)!=null ||
                            form.emergencyFinish!=EmergencyFinish.None)
                            throw new IOException("Automatic response failed");
                        if (liveSysmon) Console.WriteLine($"DLL load to confirmed lock and exit request: {reaction.ElapsedMilliseconds} ms");
                        Console.WriteLine("PASS opt-in, no stale or low-risk trigger, managed sample exit, busy-volume lock, no link cleanup");
                        result=0;
                        return;
                    }
                    using (var held=File.OpenRead(file))
                    {
                        form.hotkey.SimulateMessage();
                        var clock=Stopwatch.StartNew();
                        while (form.emergencyRunning && clock.ElapsedMilliseconds<15000) await Task.Delay(30);
                        if (form.busy || form.client!=null || !observer.HasExited || form.unlocked ||
                            Vault.FindMounted(path)!=null) throw new IOException("Hotkey failed: "+form.emergencyResult.Text);
                    }
                    Console.WriteLine("PASS hidden hotkey handler, mock exit and busy volume forced dismount");
                    await owner.Unlock(key);
                    if (File.ReadAllText(file)!="TG-Guard sample") throw new IOException("Saved data mismatch");
                    form.SyncMounts(true);
                    form.RegisterKey(Keys.None,true);
                    if (form.hotkey!=null || File.Exists(form.KeyPath)) throw new IOException("Binding not removed");
                    using var verify=new EmergencyKey(combination,()=>{});
                    form.ToggleEmergencyChoice(form.exitAfterLock);
                    await form.EmergencyAsync();
                    if (form.unlocked || Vault.FindMounted(path)!=null || !form.exiting ||
                        form.emergencyFinish!=EmergencyFinish.CleanAndNotify)
                        throw new IOException("Idle lock or emergency exit failed");
                    Console.WriteLine("PASS saved file, normal dismount, hotkey removal and opt-in exit");
                    result=0;
                }
                catch (Exception ex) { Console.Error.WriteLine(ex); }
                finally
                {
                    if (module==IntPtr.Zero)
                    {
                        form.exiting=true;
                        if (!form.IsDisposed) form.Close();
                    }
                }
            });
            try
            {
                form.RunTrayLoop("--tray");
                if (clientProbe!=null && form.protectionReason?.Contains(sample,StringComparison.OrdinalIgnoreCase)==true &&
                    form.exiting && clientProbe.HasExited && !form.unlocked && Vault.FindMounted(path)==null)
                {
                    Console.WriteLine($"PASS scheduled local check, client exit and busy-volume lock in {reactionTime.ElapsedMilliseconds} ms");
                    result=0;
                }
            }
            finally
            {
                clientProbe?.Dispose();
                if (module!=IntPtr.Zero) NativeLibrary.Free(module);
                if (localDll && reactionTime.IsRunning) File.Delete(sample);
            }
            return result;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(key);
            if (owner.StillMounted()) owner.Lock().GetAwaiter().GetResult();
            if (Vault.FindMounted(path)==null) dir.Delete(true);
        }
    }
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern bool OpenProcessToken(IntPtr process,uint access,out Microsoft.Win32.SafeHandles.SafeAccessTokenHandle token);
}
#endif
