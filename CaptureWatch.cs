using System.ComponentModel;
using System.Diagnostics;

namespace TgGuard;

internal sealed record CaptureNotice(string Kind,string Details,int Pid=0,string Source="")
{
    internal string Display => $"{Kind}  ·  {Details}";
}

// Do not resolve names or inspect applications. PIDs correlate short event bursts
// and our own diagnostic sample, never appear in notification text.
internal sealed class CaptureWatch : IDisposable
{
    readonly Action<CaptureNotice> alert;
    readonly Func<bool> visible;
    readonly Dictionary<(string,int),long> recent=[];
    readonly TaskCompletionSource<bool> connected=new(TaskCreationOptions.RunContinuationsAsynchronously);
    public Task<bool> Ready => connected.Task;
    TaskCompletionSource<bool>? probe;
    Process? helper;
    bool disposed;
    public string Status { get; private set; }="正在连接捕获事件…";

    public CaptureWatch(Func<bool> isVisible,Action<CaptureNotice> notify)
    {
        visible=isVisible;
        alert=notify;
        _=Listen();
    }

    async Task Listen()
    {
        try
        {
            var start=new ProcessStartInfo(Path.Combine(AppContext.BaseDirectory,"tgusage.exe"))
            {
                UseShellExecute=false, CreateNoWindow=true,
                RedirectStandardInput=true, RedirectStandardOutput=true
            };
            start.ArgumentList.Add("--capture-events");
            helper=Process.Start(start) ?? throw new IOException("无法启动捕获事件订阅。");
            var reader=helper.StandardOutput;
            var header=await reader.ReadLineAsync();
            if (header?.Split(' ') is ["READY",var wgc,var gdi,var dxgi])
            {
                string[] results=[wgc,gdi,dxgi];
                string[] names=["WGC","GDI","DXGI"];
                string sources=string.Join(" / ",names.Where((_,i)=>results[i]=="0"));
                Status="正在监听 "+sources;
                var errors=names.Select((s,i)=>results[i]=="0" ? null : $"{s}({results[i]})").OfType<string>();
                if (errors.Any()) Status+=" · 未连接 "+string.Join(" ",errors);
                connected.TrySetResult(true);
                while (await reader.ReadLineAsync() is { } line)
                {
                    if (!disposed) HandleEvent(line);
                }
            }
            else if (header!=null)
            {
                // A mismatched older helper waits for stdin to close after READY.
                helper.StandardInput.Close();
                throw new IOException("检测组件版本不匹配。");
            }
            await helper.WaitForExitAsync();
            if (!disposed) Failed(helper.ExitCode);
        }
        catch (Exception ex) when (ex is IOException or Win32Exception or InvalidOperationException)
        {
            if (!disposed) Failed(ex is Win32Exception w ? w.NativeErrorCode : -1);
        }
        finally
        {
            connected.TrySetResult(false);
            helper?.Dispose();
            helper=null;
        }
    }

    void Failed(int code)
    {
        Status=code switch
        {
            5 => "未获事件跟踪权限，无法提醒",
            0 => "捕获事件订阅已停止",
            _ => $"捕获事件不可用（{code}）"
        };
        alert(new("截图提醒不可用",Status));
    }

    void HandleEvent(string line)
    {
        var fields=line.Split(' ');
        if (fields.Length!=3 || !int.TryParse(fields[1],out int pid) || pid<=0
            || !long.TryParse(fields[2],out long time) || time<=0) return;
        string source=fields[0];
        if (source is "WGC_END" or "DXGI_END")
        {
            var endKey=(source[..^4],pid);
            if (recent.TryGetValue(endKey,out long last) && last<=time) recent.Remove(endKey);
            return;
        }
        if (source=="GDI" && pid==Environment.ProcessId && probe!=null)
        {
            probe.TrySetResult(true);
            return;
        }
        if (source is not ("GDI" or "WGC" or "DXGI") || !visible()) return;
        var key=(source,pid);
        // Coalesce bursts, not every later screenshot by the same application.
        // Bound state even if a stop event is lost.
        if (recent.Count>256) recent.Clear();
        if (recent.TryGetValue(key,out long prior) && time-prior<TimeSpan.TicksPerSecond*4)
        {
            if (time>prior) recent[key]=time;
            return;
        }
        recent[key]=time;
        var (kind,detail)=source switch
        {
            "WGC" => ("检测到截图或录屏活动","有程序启动了屏幕捕获，无法确认是否包含 Telegram。"),
            "DXGI" => ("检测到桌面复制会话","有程序准备读取桌面画面，可能用于截图或录屏。"),
            _ => ("疑似有程序读取屏幕","可能正在截图、录屏或取色，无法确认是否包含 Telegram。")
        };
        alert(new(kind,detail,pid,source));
    }

    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern IntPtr WindowFromPoint(Point point);

    internal async Task<string> ProbeAsync(Control sample)
    {
        if (!await Ready.WaitAsync(TimeSpan.FromSeconds(5)) || disposed) return Status;
        var point=sample.PointToScreen(new Point(sample.Width/2,sample.Height/2));
        if (WindowFromPoint(point)!=sample.Handle) return "自测区域被遮挡，请保持窗口可见并重试。";
        probe=new(TaskCreationOptions.RunContinuationsAsynchronously);
        try
        {
            // Read just our own button, never a full screen or the clipboard.
            using var pixel=new Bitmap(1,1);
            using var graphics=Graphics.FromImage(pixel);
            graphics.CopyFromScreen(point,Point.Empty,pixel.Size);
            var done=await Task.WhenAny(probe.Task,Task.Delay(3200));
            return done==probe.Task && probe.Task.Result
                ? "已收到自测窗口的 GDI 屏幕读取事件。"
                : "未收到 GDI 读取事件。此电脑可能不支持该检测方式。";
        }
        finally { probe=null; }
    }

    public void Dispose()
    {
        disposed=true;
        probe?.TrySetResult(false);
        try { helper?.StandardInput.Close(); }
        catch (Exception ex) when (ex is IOException or InvalidOperationException) { }
    }
}
