using System.ComponentModel;
using System.Diagnostics;
using System.Diagnostics.Eventing.Reader;
using System.Globalization;
using System.Xml;
using System.Xml.Linq;

namespace TgGuard;

internal sealed record InjectionAlert(int Pid, DateTime StartedUtc, string Message, bool HighConfidence,
    bool ExternalDll=false);

internal sealed class InjectionEvents : IDisposable
{
    const string Channel="Microsoft-Windows-Sysmon/Operational";
    const string Filter="*[System[Provider[@Name='Microsoft-Windows-Sysmon'] and (EventID=7 or EventID=8 or EventID=25) "+
        "and TimeCreated[timediff(@SystemTime)<=60000]]";
    sealed record Target(int Pid, DateTime StartedUtc, string Image, string Name);

    readonly HashSet<InjectionAlert> recentLoads=[];
    long clearRecentAfter;
    readonly Target guard;
    readonly DateTime? enabledSinceUtc;
    readonly Action<InjectionAlert> onAlert;
    readonly Action<string> onError;
    readonly EventLogWatcher watcher;
    EventLogWatcher? clientWatcher;
    volatile Target? client;
    volatile bool disposed;

    internal InjectionEvents(Action<InjectionAlert> onAlert,Action<string> onError,DateTime? enabledSinceUtc=null)
    {
        this.onAlert=onAlert;
        this.onError=onError;
        this.enabledSinceUtc=enabledSinceUtc;
        using var current=Process.GetCurrentProcess();
        guard=new Target(current.Id,current.StartTime.ToUniversalTime(),Environment.ProcessPath!,"TG-Guard");
        try
        {
            using var config=new EventLogConfiguration(Channel);
            if (!config.IsEnabled) throw new InvalidOperationException("Sysmon 事件通道未开启。");
            // A watcher can be created successfully and report access denied later.
            using var accessCheck=new EventLogReader(Channel);
            watcher=Subscribe(guard.Pid);
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            watcher?.Dispose();
            string reason=ex switch
            {
                EventLogNotFoundException => "未找到 Sysmon 事件通道。",
                UnauthorizedAccessException or System.Security.SecurityException => "无权读取 Sysmon 事件通道。",
                _ => "无法订阅 Sysmon 事件。"
            };
            throw new InvalidOperationException(reason,ex);
        }
    }

    EventLogWatcher Subscribe(int pid)
    {
        // Replay the startup interval, including events written before Track(). Parse checks
        // the image and start time again so that a prior holder of a recycled PID is excluded.
        string query=Filter+$" and EventData[Data[@Name='ProcessId']={pid} or Data[@Name='TargetProcessId']={pid}]]";
        var subscription=new EventLogWatcher(new EventLogQuery(Channel,PathType.LogName,query),null,true);
        try
        {
            subscription.EventRecordWritten+=OnRecord;
            subscription.Enabled=true;
            return subscription;
        }
        catch
        {
            subscription.Dispose();
            throw;
        }
    }

    internal void Track(Process? process)
    {
        client=null;
        clientWatcher?.Dispose();
        clientWatcher=null;
        if (process==null || disposed) return;
        try
        {
            if (process.HasExited) return;
            var path=process.MainModule?.FileName;
            if (string.IsNullOrEmpty(path)) throw new InvalidOperationException();
            client=new Target(process.Id,process.StartTime.ToUniversalTime(),path,"Telegram");
            clientWatcher=Subscribe(process.Id);
        }
        catch (Exception ex) when (ex is EventLogException or UnauthorizedAccessException or System.Security.SecurityException)
        {
            onError("无法订阅受管 Telegram 的 Sysmon 事件。");
        }
        catch (Exception ex) when (ex is InvalidOperationException or Win32Exception or NotSupportedException)
        {
            onError("无法确认受管 Telegram 的进程身份。");
        }
    }

    void OnRecord(object? sender,EventRecordWrittenEventArgs args)
    {
        using var record=args.EventRecord;
        if (disposed) return;
        if (args.EventException!=null)
        {
            onError(args.EventException is UnauthorizedAccessException or System.Security.SecurityException ||
                args.EventException.HResult==unchecked((int)0x80070005)
                ? "无权读取 Sysmon 事件通道。" : "Sysmon 事件订阅已中断。");
            return;
        }
        if (record==null) return;
        InjectionAlert? alert;
        try
        {
            var xml=XElement.Parse(record.ToXml());
            alert=Parse(record.Id,xml.Element(xml.Name.Namespace+"EventData"),guard,client,DateTime.UtcNow,enabledSinceUtc);
        }
        catch (Exception ex) when (ex is EventLogException or XmlException or UnauthorizedAccessException)
        {
            onError("无法读取 Sysmon 事件内容。");
            return;
        }
        if (disposed || alert==null) return;
        if (record.Id==7)
        {
            lock (recentLoads)
            {
                long now=Environment.TickCount64;
                if (now>=clearRecentAfter || recentLoads.Count>=256)
                {
                    recentLoads.Clear();
                    clearRecentAfter=now+5000;
                }
                if (!recentLoads.Add(alert)) return;
            }
        }
        onAlert(alert);
    }

    static readonly string[] platformRoots=PlatformRoots();

    static string[] PlatformRoots()
    {
        var windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        var programFiles=Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
        return [
            Path.Combine(windows,"System32")+"\\",
            Path.Combine(windows,"SysWOW64")+"\\",
            Path.Combine(windows,"WinSxS")+"\\",
            Path.Combine(programFiles,"dotnet","shared")+"\\"
        ];
    }

    internal static bool IsExternalDll(string path,string? guardPath)
    {
        if (!Path.IsPathFullyQualified(path) || !path.EndsWith(".dll",StringComparison.OrdinalIgnoreCase))
            return false;
        try { path=Path.GetFullPath(path); }
        catch (Exception ex) when (ex is ArgumentException or NotSupportedException or IOException) { return false; }
        if (Path.GetFileName(path).Equals(CoreLibrary.FileName,StringComparison.OrdinalIgnoreCase)) return true;
        if (platformRoots.Any(root=>path.StartsWith(root,StringComparison.OrdinalIgnoreCase))) return false;
#if DEBUG
        if (guardPath!=null)
        {
            var dir=Path.GetDirectoryName(guardPath)!;
            if (path.Equals(Path.Combine(dir,"TG-Guard.dll"),StringComparison.OrdinalIgnoreCase)) return false;
        }
#endif
        return true;
    }

    static InjectionAlert? ImageLoad(Target target,bool ownProcess,string path,string signed,string status,string hashes)
    {
        // Sysmon can replay the initial load. Only this process holds our verified image.
        if (ownProcess && target.Pid==Environment.ProcessId && CoreLibrary.VerifiedHashFor(path) is string expected)
        {
            foreach (string entry in hashes.Split(',',StringSplitOptions.TrimEntries))
            {
                if (entry.StartsWith("SHA256=",StringComparison.OrdinalIgnoreCase) &&
                    !entry[7..].Equals(expected,StringComparison.OrdinalIgnoreCase))
                    return new(target.Pid,target.StartedUtc,"Sysmon 记录的 tgcore.dll 校验值与已验证的核心不符。",true,ExternalDll:true);
            }
            return null;
        }
        if (!IsExternalDll(path,ownProcess ? target.Image : null)) return null;
        // A pending/unavailable signature lookup is inconclusive. Only explicit
        // negative results on an external DLL are eligible for automatic action.
        string result=status.Trim().ToUpperInvariant();
        bool unsigned=string.Equals(signed.Trim(),"false",StringComparison.OrdinalIgnoreCase)
            || result is "NOTSIGNED" or "NOT SIGNED" or "UNSIGNED";
        bool invalid=result is "INVALID" or "INVALID SIGNATURE" or "UNTRUSTED" or "EXPIRED" or "REVOKED"
            or "HASHMISMATCH" or "HASH MISMATCH";
        if (!unsigned && result=="VALID" && signed.Trim().Equals("true",StringComparison.OrdinalIgnoreCase))
            return null;
        string reason=unsigned ? "未签名" : invalid ? "签名无效" : "签名待核实";
        return new(target.Pid,target.StartedUtc,$"{target.Name} 加载了{reason}的 DLL  {path}",unsigned || invalid,ExternalDll:true);
    }

    static InjectionAlert? Parse(int eventId,XElement? data,Target guard,Target? client,DateTime now,
        DateTime? enabledSinceUtc=null)
    {
        if (eventId is not (7 or 8 or 25) || data==null) return null;
        var fields=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach (var item in data.Elements(data.Name.Namespace+"Data"))
        {
            string? key=(string?)item.Attribute("Name");
            if (key==null || !fields.TryAdd(key,item.Value)) return null;
        }
        string Field(string name)=>fields.GetValueOrDefault(name,"");
        bool Id(string name,out int id)=>int.TryParse(Field(name),NumberStyles.None,CultureInfo.InvariantCulture,out id) && id>0;

        bool remote=eventId==8;
        if (!Id(remote ? "TargetProcessId" : "ProcessId",out int pid)) return null;
        var target=pid==guard.Pid ? guard : client;
        if (target==null || pid!=target.Pid ||
            !Field(remote ? "TargetImage" : "Image").Equals(target.Image,StringComparison.OrdinalIgnoreCase))
            return null;
        if (!DateTime.TryParseExact(Field("UtcTime"),"yyyy-MM-dd HH:mm:ss.FFFFFFF",CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal|DateTimeStyles.AdjustToUniversal,out var time) ||
            time<target.StartedUtc || time<now.AddMinutes(-1) || time>now.AddSeconds(2)) return null;
        // A live opt-in must exclude events logged while monitoring was off.
        if (enabledSinceUtc.HasValue && time<enabledSinceUtc.Value) return null;

        if (eventId==7)
            return ImageLoad(target,target==guard,Field("ImageLoaded"),Field("Signed"),Field("SignatureStatus"),Field("Hashes"));
        if (!remote)
        {
            string type=Field("Type");
            if (string.IsNullOrWhiteSpace(type) || type=="-") return null;
            return new(pid,target.StartedUtc,$"Sysmon 检测到 {target.Name} 进程映像被篡改。",true);
        }
        if (!Id("SourceProcessId",out int source) || source==pid) return null;
        string module=Path.GetFileName(Field("StartModule"));
        bool loader=Field("StartFunction") is "LoadLibraryA" or "LoadLibraryW" or "LoadLibraryExA" or "LoadLibraryExW"
            && (module.Equals("kernel32.dll",StringComparison.OrdinalIgnoreCase) ||
                module.Equals("kernelbase.dll",StringComparison.OrdinalIgnoreCase));
        string operation=loader ? "创建了加载 DLL 的远程线程" : "创建了远程线程";
        return new(pid,target.StartedUtc,$"进程 {source} 在 {target.Name} 中{operation}。",loader);
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed=true;
        clientWatcher?.Dispose();
        watcher.EventRecordWritten-=OnRecord;
        watcher.Dispose();
    }

#if DEBUG
    internal static void Test()
    {
        var now=new DateTime(2026,1,1,12,0,0,DateTimeKind.Utc);
        var guard=new Target(18,now.AddSeconds(-10),@"C:\Sample\TG-Guard.exe","TG-Guard");
        var client=new Target(24,now.AddSeconds(-5),@"C:\Sample\Telegram.exe","Telegram");
        var data=XElement.Parse("""
            <EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <Data Name="UtcTime">2026-01-01 11:59:59.123</Data>
              <Data Name="TargetProcessId">24</Data><Data Name="SourceProcessId">49</Data>
              <Data Name="TargetImage">C:\Sample\Telegram.exe</Data>
              <Data Name="StartModule">C:\Windows\System32\KERNELBASE.dll</Data>
              <Data Name="StartFunction">LoadLibraryW</Data>
            </EventData>
            """);
        InjectionAlert? Read(int id)=>Parse(id,data,guard,client,now);
        void Set(string name,string value)=>data.Elements().Single(e=>(string?)e.Attribute("Name")==name).Value=value;
        if (Read(8) is not { Pid:24,HighConfidence:true } || Read(7)!=null ||
            Parse(8,data,guard,null,now)!=null || Parse(8,data,guard,client,now.AddSeconds(65))!=null)
            throw new IOException("Sysmon event selection failed");
        if (Parse(8,data,guard,client,now,now)!=null || Parse(8,data,guard,client,now,now.AddSeconds(-1))==null)
            throw new IOException("Sysmon replay crossed the opt-in time");
        Set("StartFunction","-");
        if (Read(8) is not { HighConfidence:false }) throw new IOException("Unexpected remote thread classification");
        Set("SourceProcessId","24");
        if (Read(8)!=null) throw new IOException("Same-process thread accepted");
        Set("SourceProcessId","49");
        Set("UtcTime","2026-01-01 11:59:54.000");
        if (Read(8)!=null) throw new IOException("PID reuse accepted");
        data=XElement.Parse("""
            <EventData><Data Name="UtcTime">2026-01-01 11:59:58.456</Data>
              <Data Name="Image">C:\Sample\TG-Guard.exe</Data>
              <Data Name="ProcessId">18</Data><Data Name="Type">Image is replaced</Data>
            </EventData>
            """);
        if (Read(25) is not { Pid:18,HighConfidence:true }) throw new IOException("Tampering event missed");
        Set("Image",@"C:\Other\TG-Guard.exe");
        if (Read(25)!=null) throw new IOException("Mismatched process path accepted");
        data=XElement.Parse("""
            <EventData xmlns="http://schemas.microsoft.com/win/2004/08/events/event">
              <Data Name="UtcTime">2026-01-01 11:59:59.123</Data>
              <Data Name="ProcessId">18</Data><Data Name="Image">C:\Sample\TG-Guard.exe</Data>
              <Data Name="ImageLoaded">C:\Sample\外部 模块\test.dll</Data>
              <Data Name="Signed">false</Data><Data Name="SignatureStatus">Unavailable</Data>
            </EventData>
            """);
        if (Read(7) is not { Pid:18,HighConfidence:true,ExternalDll:true } unsigned || !unsigned.Message.Contains(@"外部 模块\test.dll"))
            throw new IOException("External unsigned DLL was not reported");
        Set("ImageLoaded",@"C:\Sample\tgcore.dll");
        if (Read(7) is not { HighConfidence:true }) throw new IOException("Unverified namesake ignored");
        var self=new Target(Environment.ProcessId,now.AddSeconds(-10),Environment.ProcessPath!,"TG-Guard");
        string core=Path.Combine(AppContext.BaseDirectory,CoreLibrary.FileName);
        CoreLibrary.EnsureLoaded();
        string expected=CoreLibrary.VerifiedHashFor(core) ?? throw new IOException("Missing verified core");
        if (ImageLoad(self,true,core,"false","Unavailable","")!=null ||
            ImageLoad(self,true,core,"false","Unavailable","SHA256="+expected)!=null ||
            ImageLoad(self,true,core,"true","Valid","SHA1=abc,SHA256="+new string('0',64)) is not { HighConfidence:true } ||
            ImageLoad(client,false,core,"false","Unavailable","SHA256="+expected) is not { HighConfidence:true })
            throw new IOException("Verified core event scope failed");
        Set("ImageLoaded",Path.Combine(Environment.SystemDirectory,"user32.dll"));
        if (Read(7)!=null) throw new IOException("System DLL triggered an alert");
        Set("ImageLoaded",Environment.SystemDirectory+@"-other\tgcore.dll");
        if (Read(7) is not { HighConfidence:true }) throw new IOException("DLL path boundary missed");
        Set("ImageLoaded",@"C:\Other\test.exe");
        if (Read(7)!=null) throw new IOException("Non-DLL raised an alert");
        Set("ImageLoaded",@"C:\Other\test.DLL");
        Set("Image",client.Image);
        if (Read(7)!=null) throw new IOException("Wrong process identity accepted");
        Set("ProcessId","24");
        Set("Signed","true");
        Set("SignatureStatus","Valid");
        if (Read(7)!=null) throw new IOException("Signed DLL triggered an alert");
        Set("SignatureStatus","Invalid");
        if (Read(7) is not { Pid:24,HighConfidence:true }) throw new IOException("Invalid DLL signature missed");
        data.Elements().Where(e=>(string?)e.Attribute("Name") is "Signed" or "SignatureStatus").Remove();
        if (Read(7) is not { HighConfidence:false }) throw new IOException("Missing signature treated as definitive");
        Set("UtcTime","2026-01-01 11:59:54.000");
        if (Read(7)!=null) throw new IOException("Stale DLL event accepted");
        Console.WriteLine("PASS synthetic Sysmon image load paths, signatures and target validation");
        Console.WriteLine("PASS synthetic Sysmon identity, timing and severity checks");
    }
#endif
}
