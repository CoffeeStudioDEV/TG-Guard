using System.Diagnostics;
using System.Runtime.InteropServices;

namespace TgGuard;

internal sealed class LocalModuleScan
{
    readonly record struct Identity(int Pid, DateTime StartedUtc);
    readonly Identity self;
    readonly string[] roots;
    volatile bool stopped;
    HashSet<string> reported=new(StringComparer.OrdinalIgnoreCase);
    const int Limit=512;

    [DllImport(CoreLibrary.FileName,CharSet=CharSet.Unicode,ExactSpelling=true)]
    static extern int TgModuleRisk(string path);

    internal LocalModuleScan()
    {
        using var current=Process.GetCurrentProcess();
        self=Identify(current);
        var home=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
        var folders=new List<string> { Path.GetTempPath() };
        var local=Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        if (local.Length>0) folders.Add(Path.Combine(local,"Temp"));
        if (home.Length>0) folders.Add(Path.Combine(home,"Downloads"));
        roots=folders.Select(folder=>Path.TrimEndingDirectorySeparator(Path.GetFullPath(folder))+"\\").ToArray();
    }

    static Identity Identify(Process p)=>new(p.Id,p.StartTime.ToUniversalTime());

    internal void Stop()=>stopped=true;

    // Caller serializes scans. No reference to the UI's process object enters the worker.
    internal Task<IReadOnlyList<InjectionAlert>> ScanAsync(Process? client)
    {
        Identity? target=client!=null && !client.HasExited ? Identify(client) : null;
        return Task.Run<IReadOnlyList<InjectionAlert>>(()=>Scan(target));
    }

    static bool Relevant(string path,string[] folders)
    {
        if (!path.EndsWith(".dll",StringComparison.OrdinalIgnoreCase) || !Path.IsPathFullyQualified(path))
            return false;
        var full=Path.GetFullPath(path);
        return folders.Any(folder=>full.StartsWith(folder,StringComparison.OrdinalIgnoreCase));
    }

    List<InjectionAlert> Scan(Identity? target)
    {
        var alerts=new List<InjectionAlert>(2);
        var active=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Inspect(self,true);
        if (target.HasValue) Inspect(target.Value,false);
        reported=active;
        return alerts;

        void Inspect(Identity id,bool own)
        {
            if (stopped) return;
            Process process;
            try { process=Process.GetProcessById(id.Pid); }
            catch (ArgumentException) { return; }
            using (process)
            {
                try
                {
                    if (process.HasExited || Identify(process)!=id) return;
                    int count=0;
                    string? first=null;
                    var name=own ? "TG-Guard" : "Telegram";
                    string? guardImage=own ? Environment.ProcessPath : null;
#if DEBUG
                    // The isolated sample client runs a second copy of our debug build.
                    if (!own && process.MainModule?.FileName==Environment.ProcessPath) guardImage=Environment.ProcessPath;
#endif
                    foreach (ProcessModule module in process.Modules)
                    {
                        using var item=module;
                        if (stopped) return;
                        if (own && CoreLibrary.IsVerifiedModule(item.BaseAddress)) continue;
                        string path=item.FileName;
                        if (!InjectionEvents.IsExternalDll(path,guardImage)) continue;
                        string key=$"{id.Pid}/{id.StartedUtc.Ticks}/{item.BaseAddress}/{path}";
                        if (active.Count>=Limit || !active.Add(key) || reported.Contains(key)) continue;
                        int risk=path.StartsWith('\\') || new DriveInfo(Path.GetPathRoot(path)!).DriveType!=DriveType.Fixed
                            ? 0 : TgModuleRisk(path);
                        if (risk is 1 or 2)
                        {
                            string reason=risk==1 ? "未签名" : "签名无效";
                            alerts.Add(new(id.Pid,id.StartedUtc,$"{name} 加载了{reason}的 DLL  {path}",true,ExternalDll:true));
                            continue;
                        }
                        if (!Relevant(path,roots)) continue;
                        first ??= Path.GetFileName(path);
                        count++;
                    }
                    if (count==0 || process.HasExited) return;
                    var files=count==1 ? first : $"{first} 等 {count} 个 DLL";
                    alerts.Add(new(id.Pid,id.StartedUtc,$"{name} 从临时或下载目录加载了 {files}。请核对来源。",false));
                }
                catch (Exception ex) when ((ex is InvalidOperationException or System.ComponentModel.Win32Exception) && process.HasExited) { }
            }
        }
    }

#if DEBUG
    internal static void Test()
    {
        string[] folders=[@"C:\Sample\Temp\",@"C:\Sample\Downloads\",AppContext.BaseDirectory];
        if (!Relevant(@"c:\sample\TEMP\sub\file.DLL",folders) ||
            !Relevant(@"C:\Sample\Downloads\test.dll",folders) ||
            Relevant(@"C:\Sample\TempOther\x.dll",folders) ||
            Relevant(@"C:\Sample\Temp\..\x.dll",folders) ||
            Relevant(@"C:\Sample\Temp\file.dll.txt",folders) ||
            !Relevant(Path.Combine(AppContext.BaseDirectory,"tgcore.dll"),folders))
            throw new IOException("Local DLL directory classification failed");
        Console.WriteLine("PASS local DLL path boundaries and same-name DLL classification");
        using var self=Process.GetCurrentProcess();
        var scanner=new LocalModuleScan();
        var baseline=scanner.ScanAsync(null).GetAwaiter().GetResult();
        if (baseline.Any(a=>a.HighConfidence)) throw new IOException("Unexpected DLL in sample baseline: "+baseline[0].Message);
        string sample=Path.GetFullPath(Path.Combine(AppContext.BaseDirectory,"..",$"local-{Guid.NewGuid():N}.dll"));
        File.Copy(Path.Combine(AppContext.BaseDirectory,"tgcore.dll"),sample);
        try
        {
            var handle=NativeLibrary.Load(sample);
            try
            {
                var clock=Stopwatch.StartNew();
                var added=scanner.ScanAsync(null).GetAwaiter().GetResult();
                if (!added.Any(a=>a.HighConfidence && a.ExternalDll && a.Message.Contains(sample,StringComparison.OrdinalIgnoreCase)))
                    throw new IOException("Missing local sample, verdict "+TgModuleRisk(sample));
                if (scanner.ScanAsync(null).GetAwaiter().GetResult().Any(a=>a.Message.Contains(sample,StringComparison.OrdinalIgnoreCase)))
                    throw new IOException("Repeated local sample");
                Console.WriteLine($"PASS local unsigned DLL outside temp, scan and dedup in {clock.ElapsedMilliseconds} ms");
            }
            finally { NativeLibrary.Free(handle); }
        }
        finally { File.Delete(sample); }
        scanner.ScanAsync(self).GetAwaiter().GetResult();
        Console.WriteLine("PASS live module enumeration");
    }
#endif
}
