namespace TgGuard;

// Apply protection to our own top-level windows before their first visible frame.
internal class ProtectedForm : Form
{
    protected const uint Off=0, Black=1, Excluded=0x11, Failed=uint.MaxValue;
    protected string OffPreference=>Path.Combine(ProtectionDirectory,"guard-window-protection.disabled");
    protected static bool CanExclude=>OperatingSystem.IsWindowsVersionAtLeast(10,0,19041);
    [System.ComponentModel.DesignerSerializationVisibility(System.ComponentModel.DesignerSerializationVisibility.Hidden)]
    internal string ProtectionDirectory { get; init; }=Profile.DirectoryPath;
    protected string ExclusionPreference=>Path.Combine(ProtectionDirectory,"exclude-guard-window.enabled");
    protected uint CurrentMode { get; private set; }

    bool ApplyMode(uint mode)
    {
        if (!ScreenGuard.SetWindowDisplayAffinity(Handle,mode)) return false;
        CurrentMode=ScreenGuard.GetWindowDisplayAffinity(Handle,out uint actual) ? actual : mode;
        return CurrentMode==mode;
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        CurrentMode=Failed;
        if (File.Exists(OffPreference) && ApplyMode(Off)) return;
        bool exclude=File.Exists(ExclusionPreference);
        if (!exclude || !CanExclude || !ApplyMode(Excluded)) ApplyMode(Black);
        if (CurrentMode==Failed && !Text.Contains("防截屏未生效")) Text+="   /   防截屏未生效";
    }
}

internal sealed partial class GuardForm
{
#if DEBUG
    [System.Runtime.InteropServices.DllImport("user32.dll")]
    static extern IntPtr WindowFromPoint(Point point);

    internal static int TestOwnWindow()
    {
        ApplicationConfiguration.Initialize();
        var temp=Directory.CreateTempSubdirectory("TGGuard-Self-");
        try
        {
            using var backdrop=new Form { BackColor=Color.Magenta, FormBorderStyle=FormBorderStyle.None,
                StartPosition=FormStartPosition.Manual, Bounds=new Rectangle(40,40,850,680),TopMost=true };
            using var sample=new GuardForm(Path.Combine(temp.FullName,"sample.hc")) {
                StartPosition=FormStartPosition.Manual, Location=new Point(60,60),TopMost=true };
            int failures=0;
            void Check(Form window,bool black,string stage,TextBox? input=null)
            {
                for (int i=0;i<20;i++) { Application.DoEvents(); Thread.Sleep(20); }
                var point=input==null ? window.PointToScreen(new Point(105,110)) :
                    input.PointToScreen(new Point(12,input.ClientSize.Height/2));
                if (!backdrop.Bounds.Contains(point)) throw new IOException("Outside test area");
                var hit=Control.FromChildHandle(WindowFromPoint(point))?.FindForm();
                if (hit!=window)
                    throw new IOException($"Sample window obscured at {stage} by {hit?.GetType().Name}, backdrop={hit==backdrop}, visible={window.Visible}, bounds={window.Bounds}, point={point}");
                if (window is ProtectedForm target && (!target.Visible ||
                    !ScreenGuard.GetWindowDisplayAffinity(target.Handle,out var mode) || mode!=(black ? Black : Excluded)))
                    throw new IOException("Unexpected window protection at "+stage);
                using var pixel=new Bitmap(1,1);
                using var graphics=Graphics.FromImage(pixel);
                graphics.CopyFromScreen(point,Point.Empty,pixel.Size);
                var c=pixel.GetPixel(0,0);
                Console.WriteLine($"{stage} {c}");
                if (black ? c.R+c.G+c.B>=30 : c.R<200 || c.B<200 || c.G>40)
                    failures++;
            }
            backdrop.Show();
            Check(backdrop,false,"background");
            sample.Show(backdrop);
            sample.Activate();
            sample.BringToFront();
            sample.SelectPage(Section.Capture);
            if (!sample.blackMode.Checked) throw new IOException("Black should be the default");
            Check(sample,true,"default");
            void Passwords(bool black)
            {
                foreach (bool create in new[]{true,false})
                {
                    using var login=new UnlockDialog(create,null,0) { ProtectionDirectory=temp.FullName,
                        StartPosition=FormStartPosition.Manual,Location=sample.Location,TopMost=true };
                    login.Show(sample);
                    foreach (var input in login.Controls.OfType<TextBox>())
                    {
                        input.Text="Sample-123456";
                        Check(login,black,input.AccessibleName!,input);
                    }
                    login.Close();
                }
            }
            Passwords(true);
            sample.offMode.PerformClick();
            if (!sample.offMode.Checked || !ScreenGuard.GetWindowDisplayAffinity(sample.Handle,out var off) || off!=Off ||
                sample.Text.Contains("未生效")) throw new IOException("Off mode failed");
            using (var popup=new UnlockDialog(false,null,0){ ProtectionDirectory=temp.FullName })
                if (!ScreenGuard.GetWindowDisplayAffinity(popup.Handle,out var saved) || saved!=Off)
                    throw new IOException("Off preference did not persist");
            sample.blackMode.PerformClick();
            Check(sample,true,"off to black");
            if (CanExclude)
            {
                sample.transparentMode.PerformClick();
                if (!sample.transparentMode.Checked || !File.Exists(sample.ExclusionPreference))
                    throw new IOException("Exclusion was not saved");
                Check(sample,false,"transparent");
                sample.RecreateHandle();
                Check(sample,false,"handle recreated");
                Passwords(false);
                sample.blackMode.PerformClick();
                if (File.Exists(sample.ExclusionPreference)) throw new IOException("Mode was not reset");
                Check(sample,true,"back to black");
            }
            if (failures!=0) throw new IOException($"{failures} unexpected samples");
            Console.WriteLine("PASS own window protection");
            return 0;
        }
        finally
        {
            File.Delete(Path.Combine(temp.FullName,"exclude-guard-window.enabled"));
            File.Delete(Path.Combine(temp.FullName,"guard-window-protection.disabled"));
            temp.Delete();
        }
    }
#endif

    readonly RadioButton offMode=new() { Text="无",Font=Ui.Body };
    readonly RadioButton blackMode=new() { Text="黑屏",Font=Ui.Body };
    readonly RadioButton transparentMode=new() { Text="透明",Font=Ui.Body,Enabled=CanExclude };
    Label ownStatus=null!;

    void BuildOwnProtection(Panel card)
    {
        Ui.Label(card,"TG-Guard 窗口防截屏",20,7,266,34,Ui.Bold);
        Ui.At(card,offMode,302,7,75,34);
        offMode.Click+=(_,_)=>ChooseMode(Off);
        Ui.At(card,blackMode,390,7,90,34);
        Ui.At(card,transparentMode,494,7,94,34);
        ownStatus=Ui.Label(card,"",20,42,570,34,Ui.Small,Ui.Muted);
        blackMode.Click+=(_,_)=>ChooseMode(Black);
        transparentMode.Click+=(_,_)=>ChooseMode(Excluded);
        if (IsHandleCreated) ShowMode();
    }

    protected override void OnHandleCreated(EventArgs e)
    {
        base.OnHandleCreated(e);
        if (ownStatus!=null) ShowMode();
    }

    void ShowMode(string? warning=null)
    {
        offMode.Checked=CurrentMode==Off;
        blackMode.Checked=CurrentMode==Black;
        transparentMode.Checked=CurrentMode==Excluded;
        if (CurrentMode==Failed) warning="TG-Guard 窗口防截屏未生效，请重新选择模式。";
        ownStatus.ForeColor=warning==null ? Ui.Muted : Color.Firebrick;
        ownStatus.Text=warning ?? (CurrentMode==Off ? "截图和录屏中可见 TG-Guard 窗口和密码框。" : CurrentMode==Excluded
            ? "截图和录屏中隐藏 TG-Guard 窗口和密码框，显示后方内容。"
            : CanExclude ? "截图和录屏中，TG-Guard 窗口和密码框显示为黑色。"
                : "透明模式需要 Windows 10 2004 或更高版本。");
    }

    void ChooseMode(uint mode)
    {
        try
        {
            if (mode==Off)
            {
                Directory.CreateDirectory(ProtectionDirectory);
                using (File.Open(OffPreference,FileMode.OpenOrCreate,FileAccess.Write)) { }
            }
            else if (File.Exists(OffPreference)) File.Delete(OffPreference);
            if (mode==Excluded)
            {
                Directory.CreateDirectory(ProtectionDirectory);
                using (File.Open(ExclusionPreference,FileMode.OpenOrCreate,FileAccess.Write)) { }
            }
            else if (File.Exists(ExclusionPreference)) File.Delete(ExclusionPreference);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            ShowMode("偏好保存失败，已保留原模式。");
            return;
        }
        // DWM can keep the previous capture behavior even after reporting the new
        // affinity. A new handle starts in the selected mode.
        if (CurrentMode!=mode) RecreateHandle();
        ShowMode(CurrentMode!=mode ? "无法应用所选模式，已尝试黑屏保护。" : null);
    }
}
