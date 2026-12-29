#if DEBUG
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace TgGuard;

internal sealed partial class GuardForm
{
    internal static int TestExpansion()
    {
        ApplicationConfiguration.Initialize();
        var folder=Directory.CreateTempSubdirectory("TGGuard-Expand-");
        var path=Path.Combine(folder.FullName,"demo.hc");
        char letter="UVWXYZ".First(d=>!Environment.GetLogicalDrives().Contains($@"{d}:\"));
        string password=Convert.ToHexString(RandomNumberGenerator.GetBytes(24));
        var key=Marshal.StringToHGlobalUni(password);
        var wrong=Marshal.StringToHGlobalUni("wrong-test-password");
        var original=new Vault(path,letter);
        int exit=1;
        try
        {
            original.Unlock(key,32).GetAwaiter().GetResult();
            using var form=new GuardForm(path);
            form.Shown+=async (_,_)=>{
                try
                {
                    if (!form.expand.Enabled || !form.capacityText.Text.Contains("剩余")) throw new IOException("Missing volume statistics");
                    var initial=form.capacityText.Text;
                    var bytes=RandomNumberGenerator.GetBytes(4132051);
                    string attachment=Path.Combine(original.Archive,"中文附件.bin");
                    string other=Path.Combine(Path.GetPathRoot(original.Root)!,"other.txt");
                    Directory.CreateDirectory(original.Data);
                    Directory.CreateDirectory(Path.Combine(original.Downloads,"空目录"));
                    File.WriteAllBytes(attachment,bytes);
                    File.WriteAllText(Path.Combine(original.Data,"sample.txt"),"sample");
                    File.WriteAllText(other,"root file");
                    await Task.Delay(2300);
                    if (form.capacityText.Text==initial || form.capacityFill.Width<=0) throw new IOException("No live update");
                    Samples.Capture(form,"capacity");
                    if (WarningBand(79.99)!=0 || WarningBand(80)!=80 || WarningBand(90)!=90 || WarningBand(95)!=95)
                        throw new IOException("Incorrect capacity thresholds");
                    var progress=new Progress<string>(s=>{ if (!s.Contains('%')) Console.WriteLine(s); });
                    var first=new VolumeExpansion(original,progress,()=>false,()=>{});
                    var id=original.MountIdentity();
                    try { await first.Run(key,32,false,_=>true); throw new Exception("Accepted shrink"); }
                    catch (IOException) { if (original.MountIdentity()!=id) throw; }
                    using (var held=File.OpenRead(other))
                    {
                        try { await first.Run(key,64,true,_=>true); throw new Exception("Bypassed open handle"); }
                        catch (VolumeBusyException) { if (held.ReadByte()!='r') throw; }
                    }
                    try { await first.Run(wrong,64,true,_=>true); throw new Exception("Accepted wrong password"); }
                    catch (UnauthorizedAccessException) { if (File.Exists(first.Target.Container)) throw; }
                    try { await first.Run(key,64,true,n=>n<4); throw new Exception("Cancellation ignored"); }
                    catch (OperationCanceledException)
                    {
                        if (File.Exists(first.Target.Container) || original.Owned || first.Target.Owned) throw;
                    }
                    Console.WriteLine("PASS size, busy volume, password, cancellation");
                    await original.Unlock(key);
                    // Simulate interruption after copying started, before the new file is published.
                    VolumeExpansion? interrupted=null;
                    void StopDuringTransfer()
                    {
                        if (interrupted?.Target.Owned==true && File.Exists(Path.Combine(interrupted.Target.Archive,"中文附件.bin")))
                            throw new OperationCanceledException();
                    }
                    interrupted=new VolumeExpansion(original,progress,()=>false,StopDuringTransfer);
                    try { await interrupted.Run(key,64,false,_=>true); throw new Exception("Did not interrupt migration"); }
                    catch (OperationCanceledException)
                    {
                        if (original.Owned || interrupted.Target.Owned || new FileInfo(path).Length!=32*1048576L)
                            throw new Exception("Unsafe interruption");
                    }
                    await original.Unlock(key);
                    if (!File.ReadAllBytes(attachment).SequenceEqual(bytes)) throw new IOException("Source changed");
                    Console.WriteLine("PASS interrupted migration, original file intact and both mounts closed");
                    var growth=new VolumeExpansion(original,progress,()=>false,()=>{});
                    form.busy=true;
                    using var dialog=new UnlockDialog(false,null,0,container:path,currentMiB:growth.CurrentMiB);
                    string? backup=null;
                    dialog.Verify=async (secret,amount)=>
                    {
                        backup=await growth.Run(secret,amount,dialog.ExFat,form.CreationProgress(amount,progress));
                    };
                    dialog.Shown+=(_,_)=>{
                        dialog.Controls.OfType<ComboBox>().Single().SelectedIndex=1;
                        Samples.Capture(dialog,"expand-dialog");
                        dialog.Controls.OfType<TextBox>().Single().Text=password;
                        dialog.AcceptButton!.PerformClick();
                    };
                    if (dialog.ShowDialog(form)!=DialogResult.OK || backup==null)
                        throw dialog.Failure ?? new Exception("Expansion dialog did not finish");
                    form.busy=false;
                    form.SyncMounts(true);
                    if (form.unlocked || form.expand.Enabled || form.capacityFill.Width!=0 || form.capacityText.Text.Contains("剩余"))
                        throw new IOException("Stale volume information");
                    foreach (string name in new[]{backup,path})
                    {
                        var mounted=new Vault(name,letter);
                        try
                        {
                            await mounted.Mount(key,0,false,true);
                            var disk=new DriveInfo(letter.ToString());
                            if ((name==path)!=(disk.DriveFormat=="exFAT") ||
                                new FileInfo(name).Length!=(name==path?512:32)*1048576L ||
                                !File.ReadAllBytes(attachment).SequenceEqual(bytes) ||
                                !Directory.Exists(Path.Combine(mounted.Downloads,"空目录")) ||
                                File.ReadAllText(other)!="root file" ||
                                File.ReadAllText(Path.Combine(mounted.Data,"sample.txt"))!="sample")
                                throw new IOException("Migration mismatch");
                            Console.WriteLine($"PASS {(name==path?"expanded":"backup")} {disk.DriveFormat} size={disk.TotalSize}");
                        }
                        finally { await mounted.Lock(); }
                    }
                    exit=0;
                }
                catch (Exception ex) { Console.Error.WriteLine(ex); }
                finally
                {
                    try { await original.Lock(); }
                    catch (Exception ex) { Console.Error.WriteLine(ex); exit=1; }
                    form.Dispose();
                }
            };
            Application.Run(form);
            return exit;
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(key);
            Marshal.ZeroFreeGlobalAllocUnicode(wrong);
            if (!Vault.ReadMounts().Values.Any(p=>p.StartsWith(folder.FullName,StringComparison.OrdinalIgnoreCase)))
                folder.Delete(true);
        }
    }
}
#endif
