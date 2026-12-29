using System.ComponentModel;
using System.Runtime.InteropServices;

namespace TgGuard;

internal sealed class ScreenGuard : IDisposable
{
    delegate bool EnumWindow(IntPtr window, IntPtr arg);
    [DllImport("user32.dll")] static extern bool EnumWindows(EnumWindow callback, IntPtr arg);
    [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr window, out uint pid);
    [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr window);
    [DllImport("user32.dll")] static extern bool IsIconic(IntPtr window);
    [DllImport("user32.dll")] static extern bool GetWindowRect(IntPtr window, out Rect rect);
    [DllImport("dwmapi.dll")] static extern int DwmGetWindowAttribute(IntPtr window, int attr, out int value, int size);
    [DllImport("user32.dll", SetLastError = true)] internal static extern bool SetWindowDisplayAffinity(IntPtr window, uint affinity);
    [DllImport("user32.dll")] internal static extern bool GetWindowDisplayAffinity(IntPtr window, out uint affinity);
    [StructLayout(LayoutKind.Sequential)] struct Rect { public int Left, Top, Right, Bottom; }
    const uint MoveStart=0x000A, MoveEnd=0x000B, LocationChange=0x800B;
    delegate void WinEvent(IntPtr hook,uint kind,IntPtr window,int obj,int child,uint thread,uint time);
    [DllImport("user32.dll")] static extern IntPtr SetWinEventHook(uint first,uint last,IntPtr module,
        WinEvent handler,uint pid,uint thread,uint flags);
    [DllImport("user32.dll")] static extern bool UnhookWinEvent(IntPtr hook);
    [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr window,uint flags);

    [DllImport("user32.dll",EntryPoint="GetWindowLongW")] static extern int GetWindowLong(IntPtr window,int index);
    [DllImport("dwmapi.dll",EntryPoint="DwmGetWindowAttribute")]
    static extern int GetFrame(IntPtr window,int attr,out Rect value,int size);

    // A single click-through window protects the capture without displaying any text.
    sealed class Shield : Form
    {
        protected override bool ShowWithoutActivation => true;
        protected override CreateParams CreateParams
        {
            get
            {
                var p=base.CreateParams;
                p.ExStyle |= 0x08000000 | 0x80 | 0x20 | 0x80000;
                return p;
            }
        }
        public Shield()
        {
            FormBorderStyle=FormBorderStyle.None;
            ShowInTaskbar=false;
            StartPosition=FormStartPosition.Manual;
            AutoScaleMode=AutoScaleMode.None;
            TopMost=true;
            BackColor=Color.Black;
            Opacity=1.0/255;
        }

        Rectangle previous;
        Rectangle[] obstacles=[];
        public bool Owns(IntPtr h) => IsHandleCreated && Handle==h;

        public void UpdateArea(Rectangle bounds, Rectangle[] covered)
        {
            if (previous==bounds && obstacles.SequenceEqual(covered)) return;
            previous=bounds;
            obstacles=covered;
            Bounds=bounds;
            // Keep a plain rectangle during unobstructed moves. Rebuilding a region on
            // each pixel of motion otherwise costs an extra window recomposition.
            if (covered.Length==0)
            {
                if (Region!=null) Region=null;
            }
            else
            {
                var region=new Region(new Rectangle(Point.Empty,bounds.Size));
                foreach (var cut in covered)
                {
                    var local=cut;
                    local.Offset(-bounds.X,-bounds.Y);
                    region.Exclude(local);
                }
                Region=region;
            }
            if (Visible) return;
            Show();
            Bounds=bounds;
            if (!SetWindowDisplayAffinity(Handle,1)) throw new Win32Exception(Marshal.GetLastWin32Error());
            if (!GetWindowDisplayAffinity(Handle,out var mask) || mask!=1)
                throw new IOException("系统没有确认覆盖窗的捕获限制。");
        }
    }

    readonly Dictionary<IntPtr,Shield> shields=[];
    readonly CaptureWatch? watch;
    readonly WinEvent onEvent;
    readonly System.Windows.Forms.Timer settle=new(){ Interval=75 };
    int processId;
    IntPtr locationHook,moveHook,moving;
    bool updating,disposed;
    long visibleUntil;
    Exception? eventFailure;
    internal int Count => shields.Count;
    internal int NativeCount { get; private set; }
    internal string? NoticeStatus => watch?.Status;
    internal CaptureWatch? Monitor => watch;

    public ScreenGuard(Action<CaptureNotice>? notify=null)
    {
        onEvent=OnWindowEvent;
        settle.Tick+=(_,_)=> { settle.Stop(); moving=IntPtr.Zero; RefreshFromEvent(); };
        // The selection overlay can hide Telegram before ETW delivers its event.
        if (notify!=null) watch=new CaptureWatch(()=>Count+NativeCount>0 || Environment.TickCount64<visibleUntil,notify);
    }

    public string Update(int pid)
    {
        if (disposed) throw new ObjectDisposedException(nameof(ScreenGuard));
        if (eventFailure!=null) throw new IOException("窗口跟随失败。"+eventFailure.Message,eventFailure);
        if (processId==0)
        {
            if (pid<=0) throw new ArgumentOutOfRangeException(nameof(pid));
            processId=pid;
            // WINEVENT_OUTOFCONTEXT: callbacks run on our UI thread, scoped to this client.
            locationHook=SetWinEventHook(LocationChange,LocationChange,IntPtr.Zero,onEvent,(uint)pid,0,0);
            moveHook=SetWinEventHook(MoveStart,MoveEnd,IntPtr.Zero,onEvent,(uint)pid,0,0);
        }
        if (pid!=processId) throw new InvalidOperationException("客户端进程已更换。");
        RefreshWindows();
        var label=Count+NativeCount==0 ? "待命 · Telegram 窗口不可见" :
            $"原生保护 {NativeCount} 个窗口 · 跟随遮挡 {Count} 个窗口";
        if (Count>0 && locationHook==IntPtr.Zero) label+=" · 仅定时更新";
        return label;
    }

    void OnWindowEvent(IntPtr hook,uint kind,IntPtr window,int obj,int child,uint thread,uint time)
    {
        if (disposed || updating || window==IntPtr.Zero || obj!=0 || child!=0 ||
            GetAncestor(window,2)!=window || shields.Values.Any(s=>s.Owns(window))) return;
        if (kind==LocationChange && !shields.ContainsKey(window) && !IsWindowVisible(window)) return;
        moving=kind==MoveEnd ? IntPtr.Zero : window;
        settle.Stop();
        if (moving!=IntPtr.Zero) settle.Start();
        RefreshFromEvent();
    }

    void RefreshFromEvent()
    {
        // Never let an exception cross a native callback. Report it on the next UI tick.
        try { if (!disposed && eventFailure==null) RefreshWindows(); }
        catch (Exception ex) { eventFailure=ex; }
    }

    void RefreshWindows()
    {
        if (updating) return;
        updating=true;
        try { SyncWindows(); }
        finally { updating=false; }
    }

    void SyncWindows()
    {
        int native=0;
        var targets=new Dictionary<IntPtr,(Rectangle Area,Rectangle[] Covered)>();
        var foreground=new List<Rectangle>();
        var desktop=SystemInformation.VirtualScreen;
        EnumWindows((window,_) =>
        {
            if (!IsWindowVisible(window) || IsIconic(window) || shields.Values.Any(s=>s.Owns(window))
                || (DwmGetWindowAttribute(window,14,out var cloaked,sizeof(int))==0 && cloaked!=0)) return true;
            if (GetFrame(window,9,out var r,Marshal.SizeOf<Rect>())!=0 && !GetWindowRect(window,out r)) return true;
            var area=Rectangle.Intersect(desktop,Rectangle.FromLTRB(r.Left,r.Top,r.Right,r.Bottom));
            if (area.Width<2 || area.Height<2) return true;
            GetWindowThreadProcessId(window,out var owner);
            if (owner==processId && !foreground.Any(rect=>rect.Contains(area)))
            {
                // Trust only an OS-confirmed restriction. A launch option alone proves nothing.
                if (GetWindowDisplayAffinity(window,out var mode) && mode is 1 or 0x11) native++;
                else
                {
                    var bounds=area;
                    if (window==moving)
                    {
                        // Buffer a compositor frame of motion. Never cover foreground windows.
                        bounds.Inflate(64,64);
                        bounds.Intersect(desktop);
                    }
                    targets[window]=(bounds,foreground.Where(bounds.IntersectsWith).ToArray());
                }
            }
            // Ignore click-through/layered capture controls when computing occlusion.
            if ((GetWindowLong(window,-20)&(0x20|0x80000))==0) foreground.Add(area);
            return true;
        },IntPtr.Zero);

        foreach(var old in shields.Keys.Except(targets.Keys).ToArray())
        {
            shields[old].Dispose();
            shields.Remove(old);
        }
        foreach(var (handle,area) in targets)
        {
            if (!shields.TryGetValue(handle,out var shield))
                shields[handle]=shield=new Shield();
            shield.UpdateArea(area.Area,area.Covered);
        }
        NativeCount=native;
        if (Count+NativeCount>0) visibleUntil=Environment.TickCount64+3000;
    }

    public void Dispose()
    {
        if (disposed) return;
        disposed=true;
        if (locationHook!=IntPtr.Zero) UnhookWinEvent(locationHook);
        if (moveHook!=IntPtr.Zero) UnhookWinEvent(moveHook);
        settle.Dispose();
        watch?.Dispose();
        foreach(var shield in shields.Values) shield.Dispose();
        shields.Clear();
    }
}
