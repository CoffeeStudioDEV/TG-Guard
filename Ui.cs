using System.Drawing.Drawing2D;

namespace TgGuard;

internal static class UiText
{
    internal const string ChooseTelegram="请选择 Telegram.exe";
    internal const string NoSource="未找到 tdata，可手动选择或重新登录";
    internal const string Source="会话目录";
    internal const string Container="容器文件";
    internal const string ExitTelegram="请先从系统托盘退出 Telegram。";
    internal const string ChooseSource="选择 Telegram 的 tdata 文件夹";
    internal const string MissingContainer="找不到上次使用的容器文件，请在「文件加密」中重新选择。";
    internal const string EmergencyDone="紧急上锁已完成";
    internal const string StillMounted="加密卷仍处于挂载状态。";
    internal const string NoVisibleUsers=StillMounted+"未检测到占用进程，可稍后重试。";
    internal const string Locked="加密卷已卸载并上锁。";
    internal const string Inspect="检测占用";
    internal const string CreateAndLaunch="加密并启动 Telegram";
    internal const string NoAlerts="暂无提醒";
    internal const string Password="加密卷密码";
    internal const string EnterPassword="请输入加密卷密码";
    internal const string UnlockLaunch="解锁并启动 Telegram";
    internal const string Launch="启动 Telegram";
    internal const string Lock="卸载并上锁";
    internal const string Restart="请从托盘退出 TG-Guard，再重新打开。";
    internal const string LoginUac="使用严格模式或勾选 Sysmon 时，Windows 会请求 UAC 确认。";
    internal const string ForceRisk="若加密卷仍被占用，将强制卸载，可能丢失未保存的内容或损坏文件。";
    internal const string Standby="待命 · 通过 TG-Guard 启动 Telegram 后生效";
}

internal static class Ui
{
    internal static readonly Color Ink = Color.FromArgb(24,43,65);
    internal static readonly Color Muted = Color.FromArgb(80,101,123);
    internal static readonly Color Canvas = Color.FromArgb(242,246,250);
    internal static readonly Color Line = Color.FromArgb(221,230,238);
    internal static readonly Color Accent = Color.FromArgb(0,112,108);
    internal static readonly Color Navy = Color.FromArgb(20,37,57);
    internal static readonly Color Warning = Color.FromArgb(151,76,17);
    internal static readonly Font Body = new("Microsoft YaHei UI",9.5f);
    internal static readonly Font Bold = new("Microsoft YaHei UI",10,FontStyle.Bold);
    internal static readonly Font Title = new("Microsoft YaHei UI",16,FontStyle.Bold);
    internal static readonly Font Small = new("Microsoft YaHei UI",9);
    static readonly Font IconFont = new("Segoe MDL2 Assets",12);

    internal static T At<T>(Control parent,T item,int x,int y,int width,int height) where T:Control
    {
        item.SetBounds(x,y,width,height);
        parent.Controls.Add(item);
        return item;
    }

    internal static Label Label(Control parent,string text,int x,int y,int width,int height,Font? font=null,Color? color=null) =>
        At(parent,new Label { Text=text, Font=font ?? Body, ForeColor=color ?? Ink, UseMnemonic=false,
            TextAlign=ContentAlignment.MiddleLeft, AutoEllipsis=true },x,y,width,height);

    internal static Panel Card(Control page,int top,int height) =>
        At(page,new CardPanel(),0,top,610,height);

    internal static void Divider(Control parent,int x,int y,int width) =>
        At(parent,new Panel { BackColor=Line },x,y,width,1);

    internal static void Caution(Control parent,string message,int y,int height)
    {
        var label=Label(parent,message,20,y,570,height,Small,Warning);
        label.Padding=new Padding(10,0,0,0);
        label.BackColor=Color.FromArgb(255,247,234);
    }

    // Keep the full path in the native read-only text box for selection and copying.
    internal static void PathField(Control parent,TextBox box,int x,int y,int width)
    {
        box.BackColor=Color.FromArgb(246,249,252);
        box.ForeColor=Ink;
        box.BorderStyle=BorderStyle.None;
        var field=At(parent,new Panel { BackColor=box.BackColor },x,y,width,35);
        At(field,box,9,6,width-18,25);
        var compact=At(field,new PathPreview { Font=box.Font,Cursor=Cursors.IBeam,
            AccessibleName=box.AccessibleName,TabStop=true },9,0,width-18,35);
        void DisplayPath()
        {
            compact.Text=box.Text;
            bool preview=!box.Focused && box.TextLength!=0;
            box.Visible=!preview;
            compact.Visible=preview;
        }
        compact.GotFocus+=(_,_)=>
        {
            box.Show();
            box.Focus();
            compact.Hide();
        };
        box.LostFocus+=(_,_)=>DisplayPath();
        box.TextChanged+=(_,_)=>DisplayPath();
        DisplayPath();
    }

    internal sealed class PathPreview : Label
    {
        internal PathPreview() => SetStyle(ControlStyles.Selectable,true);
        protected override void OnPaint(PaintEventArgs e) =>
            TextRenderer.DrawText(e.Graphics,Text,Font,ClientRectangle,ForeColor,TextFormatFlags.PathEllipsis|
                TextFormatFlags.EndEllipsis|TextFormatFlags.SingleLine|TextFormatFlags.VerticalCenter|
                TextFormatFlags.NoPrefix|TextFormatFlags.NoPadding);
    }

    internal static Button Button(Control parent,string title,int x,int y,int width,bool primary=false)
    {
        var b=At(parent,new SurfaceButton { Text=title, Font=Body, BackColor=primary ? Accent : Color.White,
            ForeColor=primary ? Color.White : Ink },x,y,width,36);
        b.FlatAppearance.BorderSize=primary ? 0 : 1;
        b.FlatAppearance.BorderColor=Color.FromArgb(198,213,225);
        b.FlatAppearance.MouseOverBackColor=primary ? Color.FromArgb(0,94,94) : Color.FromArgb(235,247,247);
        return b;
    }

    internal static Button Navigation(Control rail,string text,string glyph,int y)
    {
        var button=At(rail,new SurfaceButton(glyph) { Text=text,Font=Bold,BackColor=Navy },12,y,166,46);
        button.FlatAppearance.BorderSize=0;
        button.FlatAppearance.MouseOverBackColor=Color.FromArgb(34,56,78);
        return button;
    }

    internal static Icon AppIcon() => Icon.ExtractAssociatedIcon(Environment.ProcessPath!) ?? SystemIcons.Shield;

    static void DrawSurface(Graphics g,Control control,int radius,Color fill,Color border)
    {
        g.Clear(control.Parent?.BackColor ?? Canvas);
        g.SmoothingMode=SmoothingMode.AntiAlias;
        int r=control.LogicalToDeviceUnits(radius);
        using var path=new GraphicsPath();
        path.AddRoundedRectangle(new Rectangle(0,0,control.Width-1,control.Height-1),new Size(r,r));
        using var brush=new SolidBrush(fill);
        g.FillPath(brush,path);
        if (border.IsEmpty) return;
        using var pen=new Pen(border);
        g.DrawPath(pen,path);
    }

    sealed class CardPanel : Panel
    {
        internal CardPanel()
        {
            BackColor=Color.White;
            DoubleBuffered=true;
            ResizeRedraw=true;
        }
        protected override void OnPaintBackground(PaintEventArgs e) =>
            DrawSurface(e.Graphics,this,9,BackColor,Line);
    }

    // Use real buttons for focus, keyboard activation and accessibility.
    sealed class SurfaceButton : Button
    {
        readonly string? glyph;
        bool hover,pressed;

        internal SurfaceButton(string? glyph=null)
        {
            this.glyph=glyph;
            FlatStyle=FlatStyle.Flat;
            Cursor=Cursors.Hand;
            DoubleBuffered=true;
        }

        protected override void OnMouseEnter(EventArgs e) { hover=true; base.OnMouseEnter(e); Invalidate(); }
        protected override void OnMouseLeave(EventArgs e) { hover=false; base.OnMouseLeave(e); Invalidate(); }
        protected override void OnMouseDown(MouseEventArgs e) { pressed=e.Button==MouseButtons.Left; base.OnMouseDown(e); Invalidate(); }
        protected override void OnMouseCaptureChanged(EventArgs e) { pressed=false; base.OnMouseCaptureChanged(e); Invalidate(); }

        protected override void OnPaint(PaintEventArgs e)
        {
            bool nav=glyph!=null;
            bool selected=nav && BackColor!=Navy;
            Color fill=hover && !selected ? FlatAppearance.MouseOverBackColor : BackColor;
            Color border=FlatAppearance.BorderSize==0 ? Color.Empty : FlatAppearance.BorderColor;
            Color ink=ForeColor;
            if (!Enabled)
            {
                fill=Color.FromArgb(242,245,248);
                ink=Color.FromArgb(126,142,159);
                border=Color.Empty;
            }
            else if (pressed && hover) fill=ControlPaint.Dark(fill,0.06f);
            DrawSurface(e.Graphics,this,nav ? 8 : 6,fill,border);
            var bounds=ClientRectangle;
            const TextFormatFlags flags=TextFormatFlags.VerticalCenter|TextFormatFlags.SingleLine|
                TextFormatFlags.NoPrefix|TextFormatFlags.EndEllipsis;
            if (nav)
            {
                var icon=new Rectangle(LogicalToDeviceUnits(10),0,LogicalToDeviceUnits(34),Height);
                TextRenderer.DrawText(e.Graphics,glyph,IconFont,icon,selected ? Color.FromArgb(109,235,210) : ForeColor,
                    flags|TextFormatFlags.HorizontalCenter);
                bounds.X=LogicalToDeviceUnits(48);
                bounds.Width=Width-bounds.X;
            }
            TextRenderer.DrawText(e.Graphics,Text,Font,bounds,ink,
                flags|(nav ? TextFormatFlags.Left : TextFormatFlags.HorizontalCenter));
            if (Focused && ShowFocusCues)
                ControlPaint.DrawFocusRectangle(e.Graphics,Rectangle.Inflate(ClientRectangle,-4,-4),ink,fill);
        }
    }
}
