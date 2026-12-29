#if DEBUG
using System.Diagnostics;
using System.Security.Cryptography;
using System.Runtime.InteropServices;

namespace TgGuard;

internal static class Samples
{
    internal static int Test(string test)
    {
        try
        {
            if (test=="core") return CoreLibrary.TestLoad();
            if (test=="launch-modes")
            {
                FileProtection.TestLaunchModes();
                string name=@"Local\TG-Guard-Sample-"+Guid.NewGuid().ToString("N");
                using var primary=GuardForm.OpenInstance(name,true,out bool created);
                using var same=GuardForm.OpenInstance(name,false,out bool createdAgain);
                using var other=GuardForm.OpenInstance(name,true,out _);
                if (primary==null || !created || same==null || createdAgain || other!=null)
                    throw new IOException("Unexpected tray privilege handoff");
                Console.WriteLine("PASS same-level handoff, different-level restart required");
                return 0;
            }
            if (test=="access-child")
            {
                Thread.Sleep(500);
                if (LaunchPrivileges.Elevated) return 12;
                return FileProtection.CanRun(Environment.ProcessPath!) ? 10 : 11;
            }
            if (test=="access-parent") return TestClientAccess();
            if (test=="protection")
            {
                GuardProcessProtection.Test();
                InjectionEvents.Test();
                LocalModuleScan.Test();
                return 0;
            }
            if (test=="permissions") return NoticeSample.Run();
            if (test=="notice-companion") { Thread.Sleep(7000); return 0; }
            if (test == "screen") return ScreenTest();
            if (test == "formats") return FormatsTest().GetAwaiter().GetResult();
            if (test == "cleanup") return CleanupTest().GetAwaiter().GetResult();
            if (test == "grow-4g") return LargeVolumeTest().GetAwaiter().GetResult();
            if (test == "expand") return GuardForm.TestExpansion();
            if (test == "own-window") return GuardForm.TestOwnWindow();
            if (test == "capture-events") return CaptureEventTest();
            if (test == "motion") return MotionTest();
            if (test == "motion-client") return MotionClient();
            if (test == "notification") return GuardForm.TestWindowsNotice();
            if (test == "startup") return StartupTest();
            if (test == "shortcut") return GuardForm.TestShortcut();
            if (test == "gate") return GuardForm.TestGate();
            if (test == "emergency") return GuardForm.TestEmergency();
            if (test == "incident") return GuardForm.TestEmergency(true);
            if (test == "local-dll") return GuardForm.TestEmergency(localDll:true);
            if (test is "sysmon" or "notice-admin")
            {
                if (!LaunchPrivileges.Elevated) return 2;
                var log=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..","..","..","obj",
                    $"{test}-sample-{Guid.NewGuid():N}.log"));
                using var report=new StreamWriter(new FileStream(log,FileMode.CreateNew,FileAccess.Write,FileShare.Read)) { AutoFlush=true };
                Console.SetOut(report);
                Console.SetError(report);
                try { return test=="notice-admin" ? NoticeSample.TestExitActions() : GuardForm.TestEmergency(true,true); }
                catch (Exception ex) { report.WriteLine(ex); return 1; }
            }
            if (test == "emergency-client") { Thread.Sleep(30000); return 0; }
            if (test == "dll-client")
            {
                if (LaunchPrivileges.Elevated || !File.Exists("saved.txt") || File.ReadAllText("saved.txt")!="TG-Guard sample") return 2;
                CoreLibrary.EnsureLoaded();
                Thread.Sleep(30000);
                return 0;
            }
            if (test == "ui")
            {
                ApplicationConfiguration.Initialize();
                var sampleDir=Directory.CreateTempSubdirectory("TGGuard-UI-");
                using var form = new GuardForm(Path.Combine(sampleDir.FullName,"ui-sample.hc"));
                form.Show();
                form.StartProcessProtection();
                Application.DoEvents();
                using var prompt = new UnlockDialog(true, @"C:\Sample\tdata", 5012);
                var sample = "仅用于界面测试-123456";
                prompt.Shown += (_,_) =>
                {
                    Capture(prompt,"setup");
                    foreach (var field in prompt.Controls.OfType<TextBox>()) field.Text = sample;
                    prompt.AcceptButton!.PerformClick();
                };
                if (prompt.ShowDialog(form) != DialogResult.OK || prompt.Capacity < 5524
                    || Marshal.PtrToStringUni(prompt.Secret) != sample) return 8;
                Capture(form,"settings");
                var preview=form.Controls.OfType<Panel>().SelectMany(page=>page.Controls.OfType<Panel>())
                    .SelectMany(card=>card.Controls.OfType<Panel>()).SelectMany(field=>field.Controls.OfType<Ui.PathPreview>())
                    .Single(p=>p.Visible && p.AccessibleName==UiText.Container);
                var pathBox=preview.Parent!.Controls.OfType<TextBox>().Single();
                preview.Focus();
                Application.DoEvents();
                if (!pathBox.Focused || pathBox.Text!=Path.Combine(sampleDir.FullName,"ui-sample.hc"))
                    throw new IOException("Full container path unavailable");
                var tab=form.Controls.OfType<Panel>().SelectMany(p=>p.Controls.OfType<Button>()).Single(b=>b.Text=="防截屏");
                tab.Focus();
                if (!preview.Visible || pathBox.Visible) throw new IOException("Container preview not restored");
                Console.WriteLine("PASS path preview, focus and full read-only path");
                tab.PerformClick();
                Application.DoEvents();
                Capture(form,"capture-settings");
                foreach (var (title,name) in new[]{("进程防护","process-settings"),("权限管理","permissions-settings"),("启动与托盘","startup-settings"),("紧急情况","emergency-settings")})
                {
                    form.Controls.OfType<Panel>().SelectMany(p=>p.Controls.OfType<Button>()).Single(b=>b.Text==title).PerformClick();
                    Application.DoEvents();
                    if (!form.Controls.OfType<Label>().Any(l=>l.Text==title))
                        throw new IOException("Navigation title mismatch: "+title);
                    Capture(form,name);
                    if (name=="process-settings") form.TestDetectionOptions();
                }
                form.TestResultDisplay();
                sampleDir.Delete();
                using (var usage=new UsageDialog(new Vault(Path.Combine(AppContext.BaseDirectory,"ui-sample.hc"),'U'),false))
                {
                    usage.Show(form);
                    usage.Controls.OfType<Label>().Single(label=>label.Top<50).Text =
                        UiText.NoVisibleUsers;
                    var buttons=usage.Controls.OfType<Button>().ToArray();
                    var retry=buttons.Single(b=>b.Text=="重试上锁");
                    var force=buttons.Single(b=>b.Text=="强制上锁");
                    if (force.Left<=retry.Right || force.Top!=retry.Top || force.Right>usage.ClientSize.Width) return 33;
                    Capture(usage,"usage-settings");
                    usage.Close();
                }
                using var login = new UnlockDialog(false,null,0);
                login.Shown+=(_,_)=>{ Capture(login,"unlock");login.Close(); };
                login.ShowDialog(form);
                using var interrupted=new UnlockDialog(false,null,0);
                interrupted.Verify=async (_,_)=>{
                    await Task.Yield();
                    interrupted.ReturnForEmergency();
                    throw new UnauthorizedAccessException("模拟密码不正确");
                };
                interrupted.Shown+=(_,_)=>{
                    foreach (var field in interrupted.Controls.OfType<TextBox>()) field.Text=sample;
                    interrupted.AcceptButton!.PerformClick();
                };
                if (interrupted.ShowDialog(form)!=DialogResult.Abort) return 34;
                Console.WriteLine("PASS emergency interrupt while password verification fails");
                form.Close();
                return 0;
            }
            if (test=="force-lock") return ForceLockTest().GetAwaiter().GetResult();
            var root = Directory.CreateTempSubdirectory("TGGuard-");
            try
            {
                var source = Directory.CreateDirectory(Path.Combine(root.FullName, "tdata")).FullName;
                Directory.CreateDirectory(Path.Combine(source, "test"));
                File.WriteAllText(Path.Combine(source, "test", "chat.txt"), "TG-Guard 样本");
                File.WriteAllBytes(Path.Combine(source, "附件样本.dat"),RandomNumberGenerator.GetBytes(310000));
                if (Import.EstimateMiB(source) != 1) return 9;
                if (test == "busy") UsageTest(root.FullName).GetAwaiter().GetResult();
                else if (test == "volume") VolumeTest(root.FullName, source).GetAwaiter().GetResult();
                else
                {
                    var target = Path.Combine(root.FullName, "copy");
                    if (Import.CopyVerified(source, target, () => { }) != 2) return 2;
                    try { Import.CopyVerified(source, target, () => { }); return 3; }
                    catch (IOException) { }
                    var checks = 0;
                    try { Import.CopyVerified(source, target + "2", () => { if (++checks == 2) throw new IOException(); }); return 4; }
                    catch (IOException) { }
                    if (Directory.Exists(target + "2") || !File.Exists(Path.Combine(source, "test", "chat.txt"))) return 5;
                    int polls=0;
                    try { Import.CopyVerified(source,target+"3",()=>{},()=>++polls>=5); return 10; }
                    catch (OperationCanceledException) { }
                    if (Directory.Exists(target+"3") || new FileInfo(Path.Combine(source,"附件样本.dat")).Length!=310000) return 11;
                    Console.WriteLine("PASS emergency cancellation during copy, no partial directory published");
                    if (Vault.Locate(Path.Combine(root.FullName, "Telegram.exe")) != source) return 6;
                }
            }
            finally { root.Delete(true); }
            Console.WriteLine("PASS " + test);
            return 0;
        }
        catch (Exception ex) { Console.Error.WriteLine(ex); return 1; }
    }

    [DllImport("kernel32.dll",SetLastError=true)]
    static extern Microsoft.Win32.SafeHandles.SafeProcessHandle OpenProcess(int rights,bool inherit,int pid);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetExitCodeProcess(Microsoft.Win32.SafeHandles.SafeProcessHandle process,out int code);

    static int TestClientAccess()
    {
        if (!LaunchPrivileges.Elevated) return 2;
        string dir=AppContext.BaseDirectory;
        string id=Guid.NewGuid().ToString("N");
        string sample=Path.Combine(dir,"access-client-"+id+".exe");
        using var log=new StreamWriter(new FileStream(Path.Combine(dir,"access-"+id+".log"),
            FileMode.CreateNew,FileAccess.Write,FileShare.Read)) { AutoFlush=true };
        using (var source=File.OpenRead(Environment.ProcessPath!))
        using (var output=new FileStream(sample,FileMode.CreateNew,FileAccess.Write)) source.CopyTo(output);
        try
        {
            foreach (bool strict in new[]{false,true})
            {
                FileProtection.Apply([sample],strict);
                log.WriteLine($"strict={strict} parent={FileProtection.CanRun(sample)}");
                var start=new ProcessStartInfo(sample) { UseShellExecute=false,WorkingDirectory=dir };
                start.ArgumentList.Add("--self-test");
                start.ArgumentList.Add("access-child");
                using var process=LaunchPrivileges.StartClient(start);
                using var query=OpenProcess(0x1000,false,process.Id);
                if (query.IsInvalid) throw new System.ComponentModel.Win32Exception();
                if (!process.WaitForExit(12000)) return 8;
                if (!GetExitCodeProcess(query,out int code)) throw new System.ComponentModel.Win32Exception();
                log.WriteLine($"child exit={code} (10=normal/read, 11=normal/no read, 12=admin)");
                if (code!=(strict ? 11 : 10)) return 3;
            }
            return 0;
        }
        catch (System.ComponentModel.Win32Exception ex)
        {
            log.WriteLine($"Win32 {ex.NativeErrorCode}: {ex.Message}");
            return 4;
        }
        catch (Exception ex) { log.WriteLine(ex); return 1; }
        finally { File.Delete(sample); }
    }

    static async Task<int> LargeVolumeTest()
    {
        var root=Directory.CreateTempSubdirectory("TGGuard-LargeSample-");
        var secret=Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        var letter="UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\"));
        var v=new Vault(Path.Combine(root.FullName,"four.hc"),letter);
        try
        {
            if (new DriveInfo(Path.GetPathRoot(root.FullName)!).AvailableFreeSpace<18L<<30)
                throw new IOException("Insufficient headroom for sample");
            await v.Unlock(secret,4096);
            var disk=new DriveInfo(letter.ToString());
            if (disk.DriveFormat!="FAT32") throw new IOException(disk.DriveFormat);
            string file=Path.Combine(v.Downloads,"test.dat");
            File.WriteAllText(file,"large sample");
            Console.WriteLine($"FAT32: {disk.TotalSize} bytes");
            var growth=new VolumeExpansion(v,new Progress<string>(),()=>false,()=>{});
            var backup=await growth.Run(secret,8192,true,_=>true);
            if (new FileInfo(backup).Length!=4096L*1048576) throw new IOException("Backup missing");
            await v.Unlock(secret);
            if (disk.DriveFormat!="exFAT" || disk.TotalSize<7L<<30 || File.ReadAllText(file)!="large sample")
                throw new IOException("Incorrect contents after expansion");
            const long offset=(4L<<30)+123;
            using (var f=File.OpenWrite(file))
            {
                f.Position=offset;
                f.WriteByte(42);
                f.Flush(true);
            }
            await v.Lock();
            await v.Mount(secret,0,false,true);
            using (var f=File.OpenRead(file))
            {
                f.Position=offset;
                if (f.ReadByte()!=42 || f.Length!=offset+1) throw new IOException("Large file mismatch");
            }
            Console.WriteLine($"PASS 4 GiB to 8 GiB, {disk.DriveFormat} {disk.TotalSize} bytes, file >4 GiB remounted");
            return 0;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
            await v.Lock();
            if (!Vault.ReadMounts().Values.Any(p=>p.StartsWith(root.FullName,StringComparison.OrdinalIgnoreCase)))
                root.Delete(true);
        }
    }

    static async Task<int> CleanupTest()
    {
        var dir=Directory.CreateTempSubdirectory("TGGuard-CleanupTest-");
        var secret=Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        var v=new Vault(Path.Combine(dir.FullName,"sample.hc"),"UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\")));
        try
        {
            string src=Path.Combine(dir.FullName,"tdata");
            Directory.CreateDirectory(Path.Combine(src,"test"));
            string file=Path.Combine(src,"test","sample.bin");
            byte[] bytes=RandomNumberGenerator.GetBytes(600123);
            File.WriteAllBytes(file,bytes);
            File.WriteAllText(Path.Combine(src,"a.txt"),"keep");
            await v.Unlock(secret,32);
            int n=Import.Copy(src,v.Data,v.Prepare);
            await v.Lock();
            await v.Unlock(secret);
            int id=v.MountIdentity();
            File.WriteAllText(file,"modified");
            try { SourceCleanup.Run(src,v,id,n,()=>false); throw new Exception("Unexpected success"); }
            catch (IOException) { if (File.ReadAllText(file)!="modified" || File.ReadAllText(Path.Combine(src,"a.txt"))!="keep") throw; }
            File.WriteAllBytes(file,bytes);
            using (var held=File.OpenRead(file))
            {
                try { SourceCleanup.Run(src,v,id,n,()=>false); throw new Exception("Unexpected success"); }
                catch (IOException) { if (File.ReadAllText(Path.Combine(src,"a.txt"))!="keep") throw; }
            }
            SourceCleanup.Run(src,v,id,n,()=>false);
            if (Directory.Exists(src)) throw new Exception("Source remains");
            await v.Lock();
            await v.Unlock(secret);
            if (!File.ReadAllBytes(Path.Combine(v.Data,"test","sample.bin")).SequenceEqual(bytes)) throw new Exception("Mismatch");
            Console.WriteLine("PASS changed and occupied files refused, synthetic source removed, encrypted copy remounted and verified");
            return 0;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
            await v.Lock();
            if (Vault.FindMounted(v.Container)==null) dir.Delete(true);
        }
    }

    static async Task<int> FormatsTest()
    {
        var root=Directory.CreateTempSubdirectory("TGGuard-Formats-");
        var secret=Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        var letter="UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\"));
        try
        {
            foreach (bool exFat in new[]{false,true})
            {
                var v=new Vault(Path.Combine(root.FullName,$"sample-{exFat}.hc"),letter);
                try
                {
                    await v.Unlock(secret,64,exFat);
                    var drive=new DriveInfo(letter.ToString());
                    Console.WriteLine($"{drive.DriveFormat}, size={drive.TotalSize}, free={drive.AvailableFreeSpace}");
                    var file=Path.Combine(v.Archive,"Test-大附件.dat");
                    var bytes=RandomNumberGenerator.GetBytes(1350021);
                    File.WriteAllBytes(file,bytes);
                    await v.Lock();
                    await v.Mount(secret,0,false,true);
                    v.CheckMigration(v.MountIdentity(),true);
                    if (!File.ReadAllBytes(file).SequenceEqual(bytes)) throw new IOException("Remount mismatch");
                }
                finally { await v.Lock(); }
            }
            Console.WriteLine("PASS filesystem formats, Unicode filename, readonly remount");
            return 0;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
            if (!Vault.ReadMounts().Values.Any(p=>p.StartsWith(root.FullName,StringComparison.OrdinalIgnoreCase)))
                root.Delete(true);
        }
    }

    internal static void Capture(Form form,string name)
    {
        using var image = new Bitmap(form.Width,form.Height);
        form.DrawToBitmap(image,new Rectangle(Point.Empty,form.Size));
        image.Save(Path.Combine("obj",name+".png"),System.Drawing.Imaging.ImageFormat.Png);
    }

    static int StartupTest()
    {
        ApplicationConfiguration.Initialize();
        var root = Directory.CreateTempSubdirectory("TGGuard-Startup-");
        var path = Path.Combine(root.FullName,"sample.hc");
        var drive = "UVWXYZ".First(d => !Environment.GetLogicalDrives().Contains($@"{d}:\"));
        var owner = new Vault(path,drive);
        var secret = Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        int result = 1;
        try
        {
            owner.Unlock(secret,32).GetAwaiter().GetResult();
            using var form = new GuardForm(path);
            form.Shown += async (_,_) =>
            {
                try
                {
                    if (!form.Text.Contains($"已解锁    {drive}:") ||
                        !form.Controls.OfType<Panel>().SelectMany(page => page.Controls.OfType<Panel>())
                            .SelectMany(card => card.Controls.OfType<Button>()).Any(b => b.Enabled && b.Text=="卸载并上锁"))
                        throw new IOException("Startup did not recover active volume");
                    Console.WriteLine("Startup detected " + drive);
                    await owner.Lock();
                    await Task.Delay(2600);
                    if (!form.Text.Contains("当前容器未挂载")) throw new IOException("Stale after external unmount");
                    await owner.Unlock(secret);
                    await Task.Delay(2600);
                    if (!form.Text.Contains($"已解锁    {drive}:")) throw new IOException("Stale after external mount");
                    Console.WriteLine("PASS external unmount and remount");
                    result = 0;
                }
                catch (Exception ex) { Console.Error.WriteLine(ex); }
                finally
                {
                    try { await owner.Lock(); }
                    catch (Exception ex) { Console.Error.WriteLine(ex); result=1; }
                    form.Dispose();
                }
            };
            Application.Run(form);
            return result;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
            if (!owner.Owned) root.Delete(true);
        }
    }

    static async Task<int> ForceLockTest()
    {
        char letter="UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\"));
        var temp=Directory.CreateTempSubdirectory("TGGuard-ForceTest-");
        var vault=new Vault(Path.Combine(temp.FullName,"sample.hc"),letter);
        var secret=Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        try
        {
            await vault.Unlock(secret,32);
            var stale=vault.MountIdentity();
            await vault.Lock();
            await vault.Unlock(secret);
            var current=vault.MountIdentity();
            if (current==stale) throw new IOException("Mount ID did not change");
            try { await vault.ForceLock(stale); throw new InvalidOperationException("Accepted stale confirmation"); }
            catch (IOException ex) when (ex.Message.Contains("挂载实例")) { }
            var sample=Path.Combine(vault.Work,"saved.txt");
            File.WriteAllText(sample,"TG-Guard test data");
            using (var held=File.OpenRead(sample))
            {
                try { await vault.Lock(); throw new IOException("Ordinary lock ignored open file"); }
                catch (VolumeBusyException) { }
                if (held.ReadByte()!='T' || vault.MountIdentity()!=current) return 30;
                await vault.ForceLock(current);
                if (vault.Owned || Vault.FindMounted(vault.Container)!=null || Directory.Exists(vault.Root)) return 31;
            }
            await vault.Unlock(secret);
            if (File.ReadAllText(sample)!="TG-Guard test data") return 32;
            await vault.Lock();
            Console.WriteLine($"PASS {letter}: stale confirmation refused, normal lock refused, force lock verified, saved file verified after remount");
            return 0;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(secret);
            if (vault.Owned) await vault.Lock();
            if (Vault.FindMounted(vault.Container)==null) temp.Delete(true);
        }
    }

    static async Task UsageTest(string root)
    {
        var letter = "UVWXYZ".First(d => !Environment.GetLogicalDrives().Contains($@"{d}:\"));
        var vault = new Vault(Path.Combine(root, "busy.hc"), letter);
        var secret = Marshal.StringToHGlobalUni(Convert.ToHexString(RandomNumberGenerator.GetBytes(24)));
        try
        {
            await vault.Unlock(secret, 32);
            using (var file = File.Create(Path.Combine(vault.Work,"held.txt")))
            {
                file.WriteByte(123);
                file.Flush(true);
                try
                {
                    await vault.Lock();
                    throw new IOException("Dismounted while a test file was open");
                }
                catch (VolumeBusyException) { }
                var attached = Vault.FindMounted(Path.Combine(root,"busy.hc"))
                    ?? throw new IOException("Could not rediscover the test volume");
                if (Vault.FindMounted(Path.Combine(root,"other.hc")) != null) throw new IOException("Wrong match");
                var report = await attached.Inspect();
                if (!vault.Owned || !report.Users.Any(p => p.Pid == Environment.ProcessId && p.Handles > 0))
                    throw new IOException("Expected test PID not found");
                Console.WriteLine($"Detected holder {Environment.ProcessId}, incomplete={report.Incomplete}");
                file.Position=0;
                if (file.ReadByte()!=123) throw new IOException("Probe changed data");
            }
            await vault.Lock();
            if (vault.Owned || Directory.Exists(vault.Root)) throw new IOException("Expected normal dismount");
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(secret); await vault.Lock(); }
    }

    static async Task VolumeTest(string root, string source)
    {
        var path = Path.Combine(root, "sample.hc");
        var password = Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var secret = Marshal.StringToHGlobalUni(password);
        var vault = new Vault(path, 'T');
        try
        {
            await vault.Unlock(secret, 512);
            Import.Copy(Vault.Locate(Path.Combine(root,"Telegram.exe"))!, vault.Data, vault.Prepare);
            Import.Copy(source, Path.Combine(vault.Archive, "export"), vault.Prepare);
            await vault.Lock();
            var start = new ProcessStartInfo(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
                "VeraCrypt", "VeraCrypt.exe")) { UseShellExecute = false };
            foreach (var arg in new[] { "/q", "/s", "/v", path, "/l", "T", "/p", password, "/c", "n", "/h", "n" })
                start.ArgumentList.Add(arg);
            using var child = Process.Start(start)!;
            await child.WaitForExitAsync();
            if (child.ExitCode != 0) throw new IOException("Official VeraCrypt could not open the sample.");
            vault.Prepare();
            if (!File.ReadAllBytes(Path.Combine(source,"附件样本.dat")).SequenceEqual(
                File.ReadAllBytes(Path.Combine(vault.Archive,"export","附件样本.dat")))) throw new IOException("Attachment mismatch");
            await vault.ReleaseSample();
            await vault.Unlock(secret);
            using var mock = GuardForm.StartClient(Path.Combine(AppContext.BaseDirectory, "TG-Guard.exe"), vault);
            await mock.WaitForExitAsync();
            if (mock.ExitCode != 0) throw new IOException("Sample client could not load the mounted profile.");
            foreach (var folder in new[] { vault.Data, Path.Combine(vault.Archive, "export") })
                if (File.ReadAllText(Path.Combine(folder, "test", "chat.txt")) != "TG-Guard 样本")
                    throw new IOException("Sample mismatch");
        }
        finally { Marshal.ZeroFreeGlobalAllocUnicode(secret); await vault.Lock(); }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern IntPtr WindowFromPoint(Point point);

    [DllImport("user32.dll")] static extern bool SetWindowDisplayAffinity(IntPtr window,uint mode);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window,out Rectangle rect);

    static int MotionClient()
    {
        ApplicationConfiguration.Initialize();
        using var form=new Form { FormBorderStyle=FormBorderStyle.None, TopMost=true,
            StartPosition=FormStartPosition.Manual, Bounds=new Rectangle(120,150,300,180),
            BackColor=Color.Magenta, Text="TG-Guard 移动测试" };
        if (Environment.GetEnvironmentVariable("TG_GUARD_WINDOW_PROTECTION")=="1"
            && !SetWindowDisplayAffinity(form.Handle,1)) return 26;
        form.Show();
        for (int frame=0;frame<160;frame++)
        {
            if (frame>=40 && frame<140)
                form.Left+=((frame-40)/10%2==0 ? 22 : -22);
            Application.DoEvents();
            Thread.Sleep(14);
        }
        return 0;
    }

    static int MotionTest()
    {
        ApplicationConfiguration.Initialize();
        foreach (bool native in new[]{false,true})
        {
            var start=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"TG-Guard.exe"),
                "--self-test motion-client") { UseShellExecute=false };
            start.Environment["TG_GUARD_WINDOW_PROTECTION"]=native ? "1" : "0";
            using var sample=Process.Start(start)!;
            using var guard=new ScreenGuard();
            IntPtr window=0;
            var clock=Stopwatch.StartNew();
            while (!sample.HasExited && clock.ElapsedMilliseconds<4000 && window==0)
            {
                Thread.Sleep(10);
                sample.Refresh();
                window=sample.MainWindowHandle;
            }
            if (window==0) return 27;
            Console.WriteLine(guard.Update(sample.Id));
            int lastX=120,moves=0,misses=0,readings=0,leaks=0;
            using var pixel=new Bitmap(1,1);
            using var graphics=Graphics.FromImage(pixel);
            while (!sample.HasExited && clock.ElapsedMilliseconds<10000)
            {
                Application.DoEvents();
                if (!GetWindowRect(window,out var raw)) break;
                // Win32 RECT fields are left, top, right and bottom.
                var rect=Rectangle.FromLTRB(raw.X,raw.Y,raw.Width,raw.Height);
                if (rect.X!=lastX)
                {
                    moves++;
                    Application.DoEvents();
                    var overlay=Application.OpenForms.Cast<Form>().FirstOrDefault(f=>f.GetType().Name=="Shield");
                    if (native ? guard.NativeCount!=1 || overlay!=null : overlay==null || !overlay.Bounds.Contains(rect))
                        misses++;
                    var point=new Point(rect.X>lastX ? rect.Right-5 : rect.Left+5,rect.Top+90);
                    if (WindowFromPoint(point)==window)
                    {
                        graphics.CopyFromScreen(point,Point.Empty,pixel.Size);
                        var color=pixel.GetPixel(0,0);
                        readings++;
                        if (color.R>180 && color.B>180 && color.G<50) leaks++;
                    }
                    lastX=rect.X;
                }
                Thread.Sleep(2);
            }
            Console.WriteLine($"Native={native}, observed moves={moves}, mismatches={misses}, magenta pixels={leaks}/{readings}");
            // The test HWND can be destroyed just before process teardown completes.
            if (!sample.WaitForExit(2000) || sample.ExitCode!=0 || moves<40 || readings<40 || misses!=0 || leaks!=0) return 28;
        }
        return 0;
    }

    static int CaptureEventTest()
    {
        ApplicationConfiguration.Initialize();
        using var context=new WindowsFormsSynchronizationContext();
        SynchronizationContext.SetSynchronizationContext(context);
        var notices=new List<CaptureNotice>();
        using var monitor=new CaptureWatch(()=>true,notices.Add);
        var clock=Stopwatch.StartNew();
        while (monitor.Status.Contains("连接") && clock.ElapsedMilliseconds<5000)
        {
            Application.DoEvents();
            Thread.Sleep(10);
        }
        Console.WriteLine(monitor.Status);
        if (!monitor.Status.Contains("监听")) return 12;
        foreach (var (mode,expected) in new[]{("draw",""),("gdi","GDI"),("quick","GDI"),
                ("stretch","GDI"),("dxgi","DXGI"),("wgc","WGC")})
        {
            clock.Restart();
            using var sample=Process.Start(new ProcessStartInfo(Path.GetFullPath("obj/probe/CustomWindow.exe"),mode)
                { UseShellExecute=false,CreateNoWindow=true })!;
            while ((!sample.HasExited || clock.ElapsedMilliseconds<1800) && clock.ElapsedMilliseconds<14000)
            {
                Application.DoEvents();
                Thread.Sleep(10);
            }
            var matches=notices.Where(n=>n.Pid==sample.Id).ToList();
            Console.WriteLine($"{mode} PID {sample.Id} events={matches.Count}");
            foreach(var notice in matches) Console.WriteLine(notice.Display);
            if (!sample.HasExited || sample.ExitCode!=0 || matches.Count!=(expected=="" ? 0 : 1)
                || matches.Any(n=>n.Source!=expected || n.Display.Contains("PID") || n.Display.Contains("CustomWindow")))
                return 13;
        }
        return 0;
    }

    static int ScreenTest()
    {
        ApplicationConfiguration.Initialize();
        using var form = new Form { Text = "TG-Guard 纯色测试", Width = 380, Height = 260,
            TopMost = true, StartPosition = FormStartPosition.Manual, Location = new Point(100,100),
            BackColor = Color.Magenta };
        form.Paint += (_, e) => e.Graphics.Clear(Color.Magenta);
        using var guard = new ScreenGuard();
        form.Show();
        form.Activate();
        form.Refresh();
        Color Pixel(int x=140,int y=120)
        {
            for (var i = 0; i < 25; i++)
            {
                Application.DoEvents();
                Thread.Sleep(25);
            }
            using var pixel = new Bitmap(1, 1);
            using var g = Graphics.FromImage(pixel);
            var point = form.PointToScreen(new Point(x, y));
            if (WindowFromPoint(point) != form.Handle) throw new IOException("Test point outside sample window.");
            g.CopyFromScreen(point, Point.Empty, pixel.Size);
            return pixel.GetPixel(0, 0);
        }
        var before = Pixel();
        guard.Update(Environment.ProcessId);
        var during = Pixel();
        var right=Pixel(form.ClientSize.Width-23,form.ClientSize.Height-20);
        var left=Pixel(23,form.ClientSize.Height-20);
        if (Application.OpenForms.Count!=2) return 17;
        var bounds = Application.OpenForms.Cast<Form>().Single(f=>f.GetType().Name=="Shield").Bounds;
        if (bounds.Width > form.Width || bounds.Height > form.Height) return 15;
        // No calls to Update during the drag. The location hook must move the shield.
        var shield=Application.OpenForms.Cast<Form>().Single(f=>f.GetType().Name=="Shield");
        double worst=0;
        for (int step=0;step<30;step++)
        {
            int delta=step<20 ? 12 : -12;
            var prior=shield.Bounds;
            var clock=Stopwatch.StartNew();
            form.Left+=delta;
            do { Application.DoEvents(); Thread.Sleep(1); }
            while (shield.Bounds==prior && clock.ElapsedMilliseconds<100);
            worst=Math.Max(worst,clock.Elapsed.TotalMilliseconds);
            if (!shield.Bounds.Contains(form.RectangleToScreen(form.ClientRectangle)) || shield.Bounds==prior)
                throw new IOException($"Shield lag at {step}: {shield.Bounds} window {form.Bounds}");
            Thread.Sleep(8);
        }
        var moved=Pixel(295,95);
        Console.WriteLine($"30 event-driven moves, slowest observed update {worst:F1} ms.");
        if (shield.Bounds!=new Rectangle(bounds.X+120,bounds.Y,bounds.Width,bounds.Height)) return 20;
        var active = guard.Count;
        guard.Dispose();
        var after = Pixel();
        using var follow = new ScreenGuard();
        // Sample client sets the affinity on its own window, just as a native client would.
        form.Opacity=0.99;
        if (!SetWindowDisplayAffinity(form.Handle,1)) return 21;
        Console.WriteLine(follow.Update(Environment.ProcessId));
        if (follow.NativeCount!=1 || follow.Count!=0) return 22;
        form.Left-=100;
        var direct=Pixel(24,90);
        if (direct.R+direct.G+direct.B>=30 || follow.Count!=0) return 23;
        if (!SetWindowDisplayAffinity(form.Handle,0)) return 24;
        follow.Update(Environment.ProcessId);
        if (follow.Count!=1 || follow.NativeCount!=0) return 25;
        form.Hide();
        follow.Update(Environment.ProcessId);
        Console.WriteLine($"Test: {before} -> {during} -> {after}. Window {bounds}, corners {left} {right}, moved {moved}. Overlays {active} -> {follow.Count}");
        if (before.R < 200 || before.B < 200 || after.R < 200 || after.B < 200 || active != 1 || follow.Count != 0) return 10;
        if (left.R+left.G+left.B>=30 || right.R+right.G+right.B>=30 || moved.R+moved.G+moved.B>=30) return 16;
        return during.R + during.G + during.B < 30 ? 0 : 11;
    }
}
#endif
