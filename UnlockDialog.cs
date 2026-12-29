using System.Runtime.InteropServices;

namespace TgGuard;

internal sealed class UnlockDialog : ProtectedForm
{
    readonly TextBox password = new() { UseSystemPasswordChar = true, MaxLength = 128, PlaceholderText = UiText.Password };
    readonly TextBox confirm = new() { UseSystemPasswordChar = true, MaxLength = 128, PlaceholderText = "再次输入密码" };
    readonly NumericUpDown size = new() { Minimum = 512, Maximum = 65536, Increment = 512, Value = 4096 };
    readonly ComboBox format = new() { DropDownStyle=ComboBoxStyle.DropDownList,AccessibleName="文件系统" };
    internal bool ExFat=>format.SelectedIndex==1;
    readonly bool expanding,exFatOnly;
    readonly bool create;
    internal int Capacity => create || expanding ? (int)size.Value : 0;
    internal IntPtr Secret { get; private set; }

    [DllImport("user32.dll", CharSet=CharSet.Unicode)]
    static extern int GetWindowText(IntPtr hwnd, IntPtr text, int length);


    readonly Label feedback;
    readonly Button ok,cancel,edit;
    readonly CheckBox links = new() { Checked = true, Text="在桌面和开始菜单创建 Telegram (TG-Guard) 快捷方式" };
    internal bool CreateLinks => create && links.Checked;
    internal Func<IntPtr,int,Task>? Verify;
    bool running,emergency;

    internal void ReturnForEmergency()
    {
        emergency=true;
        if (!running) DialogResult=DialogResult.Abort;
    }

    internal UnlockDialog(bool create, string? source, long estimate, string? executable=null,
        string? container=null, bool launch=true,bool exFatOnly=false,int currentMiB=0)
    {
        this.create=create;
        this.exFatOnly=exFatOnly;
        expanding=currentMiB>0;
        Text="TG-Guard";
        Icon=Ui.AppIcon();
        Font=Ui.Body;
        AutoScaleMode=AutoScaleMode.Dpi;
        AutoScaleDimensions=new SizeF(96,96);
        FormBorderStyle=FormBorderStyle.FixedDialog;
        StartPosition=FormStartPosition.CenterScreen;
        BackColor=Color.White;
        ForeColor=Ui.Ink;
        MinimizeBox=MaximizeBox=false;
        int width=create||expanding?568:406;
        int total=create?573:expanding?474:294;
        ClientSize=new Size(width,total);

        Ui.At(this,new PictureBox { Image=Icon.ToBitmap(),SizeMode=PictureBoxSizeMode.Zoom },25,24,45,45);
        Ui.Label(this,expanding ? "扩容加密卷" : create ? "创建加密卷" : launch ? UiText.UnlockLaunch : "解锁加密卷",
            82,17,width-94,36,Ui.Title);
        Ui.Label(this,expanding ? "迁移并校验文件后，保留旧加密卷并上锁。" : create ? "确认会话目录，设置加密卷密码。" : UiText.EnterPassword,
            84,56,width-96,25,Ui.Small,Ui.Muted);
        if (create || expanding)
        {
            int y=create?234:148;
            size.Minimum=expanding ? Math.Max(512,currentMiB+1) : Math.Max(512,estimate+512);
            size.Value=expanding ? Math.Clamp(currentMiB*2,size.Minimum,size.Maximum) : Math.Max(4096,size.Minimum);
            Ui.Label(this,expanding?"扩至":"容量",26,y,54,30);
            Ui.At(this,size,86,y+1,110,28);
            Ui.Label(this,"MiB",204,y,52,30,Ui.Small,Ui.Muted);
            Ui.Label(this,"文件系统",295,y,86,30);
            format.Items.AddRange(["FAT","exFAT"]);
            Ui.At(this,format,390,y+1,152,30);
            var hint=Ui.Label(this,"",26,y+35,518,32,Ui.Small,Ui.Muted);
            format.SelectedIndexChanged+=(_,_)=>hint.Text=(create?$"预计占用 {estimate:N0} MiB":"新卷沿用当前密码")+
                (exFatOnly?"  ·  需使用 exFAT":ExFat?"  ·  支持 4 GiB 及以上的附件":"  ·  FAT 单文件须小于 4 GiB");
            format.SelectedIndex=exFatOnly ? 1 : 0;
            format.Enabled=!exFatOnly;
        }
        if (expanding)
        {
            Ui.Label(this,$"{Path.GetFileName(container)}   ·   当前 {currentMiB:N0} MiB",26,94,516,39,Ui.Bold);
            Ui.Label(this,"原磁盘需有足够空间容纳新加密卷。扩容期间请勿启动 Telegram。",26,216,522,50,Ui.Small,Color.SaddleBrown);
            Ui.Label(this,UiText.Password,26,276,110,34,Ui.Bold);
            password.PlaceholderText=UiText.EnterPassword;
        }
        if (create)
        {
            var paths=Ui.At(this,new Panel { BackColor=Ui.Canvas },26,98,width-52,123);
            void Row(int y,string label,string value)
            {
                Ui.Label(paths,label,13,y,88,32,Ui.Small,Ui.Muted);
                Ui.At(paths,new Ui.PathPreview { Text=value,Font=Ui.Small,AccessibleName=label },103,y,392,32);
            }
            Row(9,"Telegram",executable ?? UiText.ChooseTelegram);
            Row(45,UiText.Source,source ?? "未找到 tdata，启动后需重新登录");
            Row(81,UiText.Container,container ?? "TG-Guard.hc");
            Ui.Label(this,UiText.Password,26,312,235,27,Ui.Bold);
            Ui.Label(this,"确认密码",295,312,235,27,Ui.Bold);
            password.PlaceholderText="至少 12 个字符";
            Ui.At(this,confirm,295,348,246,32);
            Ui.At(this,links,26,388,width-52,34);
            Ui.Label(this,source==null ? "请妥善保管加密卷密码。" : "导入并校验后，会询问是否清理原 tdata。请妥善保管密码。",26,427,width-52,30,Ui.Small,Color.SaddleBrown);
        }
        else if (!expanding)
        {
            Ui.Label(this,Path.GetFileName(container) ?? "TG-Guard.hc",27,93,width-54,28,Ui.Small,Ui.Muted);
            password.PlaceholderText=UiText.EnterPassword;
        }
        password.Font=new Font("Microsoft YaHei UI",11);
        confirm.Font=password.Font;
        password.AccessibleName="TG-Guard 加密卷密码";
        confirm.AccessibleName="确认密码";
        if (expanding) Ui.At(this,password,138,278,404,34);
        else Ui.At(this,password,26,create ? 348:126,create?246:width-52,34);
        password.TabIndex=0;
        confirm.TabIndex=1;
        feedback=Ui.Label(this,"",26,total-124,width-52,48,Ui.Small,Color.Firebrick);
        edit=Ui.Button(this,"设置",26,total-62,76);
        edit.DialogResult=DialogResult.Retry;
        edit.Visible=!expanding;
        cancel=Ui.Button(this,"取消",width-(create?321:264),total-62,82);
        cancel.DialogResult=DialogResult.Cancel;
        ok=Ui.Button(this,expanding ? "验证并扩容" : create ? (launch?UiText.CreateAndLaunch:"创建并解锁") : (launch?"解锁并启动":"解锁"),width-(create?228:171),total-62,create?202:145,true);
        AcceptButton=ok;
        CancelButton=cancel;
        Shown+=(_,_)=> { Activate(); password.Focus(); };
        FormClosing+=(_,e)=>{ if (running && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
        ok.Click+=Submit;
    }

    internal void Progress(string message)
    {
        feedback.ForeColor=Ui.Accent;
        feedback.Text=message;
    }

    async void Submit(object? sender,EventArgs args)
    {
        if (running) return;
        feedback.ForeColor=Color.Firebrick;
        if (password.TextLength < (create?12:1))
        {
            feedback.Text=create?"新密码至少 12 个字符，最多 128 个 UTF-8 字节。":UiText.EnterPassword+"。";
            password.Focus();
            return;
        }
        var first=Read(password);
        var again=create?Read(confirm):IntPtr.Zero;
        try
        {
            if (create && !Enumerable.Range(0,129).All(i=>Marshal.ReadInt16(first,2*i)==Marshal.ReadInt16(again,2*i)))
            {
                feedback.Text="两次输入不一致，请重新输入。";
                password.Focus();
                return;
            }
            if (Verify == null)
            {
                Secret=first;
                first=IntPtr.Zero;
            }
            else
            {
                running=true;
                ok.Enabled=cancel.Enabled=edit.Enabled=password.Enabled=confirm.Enabled=size.Enabled=links.Enabled=format.Enabled=false;
                Progress(create?"正在创建加密卷，请等待写入完成…":"正在验证密码…");
                try { await Verify(first,Capacity); }
                catch (UnauthorizedAccessException ex)
                {
                    feedback.ForeColor=Color.Firebrick;
                    feedback.Text=ex.Message;
                    return;
                }
                catch (Exception ex)
                {
                    Failure=ex;
                    running=false;
                    DialogResult=DialogResult.Abort;
                    return;
                }
                finally
                {
                    running=false;
                    ok.Enabled=cancel.Enabled=edit.Enabled=password.Enabled=confirm.Enabled=size.Enabled=links.Enabled=true;
                    format.Enabled=!exFatOnly;
                    if (emergency) DialogResult=DialogResult.Abort;
                    else password.Focus();
                }
            }
            DialogResult=emergency ? DialogResult.Abort : DialogResult.OK;
        }
        finally { Clear(first);Clear(again); }
    }
    internal Exception? Failure { get; private set; }

    static IntPtr Read(TextBox box)
    {
        var p = Marshal.AllocHGlobal(258);
        for (int i=0;i<258;i+=2) Marshal.WriteInt16(p,i,0);
        GetWindowText(box.Handle,p,129);
        box.Clear();
        return p;
    }

    static void Clear(IntPtr p)
    {
        if (p == IntPtr.Zero) return;
        for (int i=0;i<258;i+=2) Marshal.WriteInt16(p,i,0);
        Marshal.FreeHGlobal(p);
    }

    protected override void Dispose(bool disposing)
    {
        Clear(Secret);
        Secret = IntPtr.Zero;
        base.Dispose(disposing);
    }
}
