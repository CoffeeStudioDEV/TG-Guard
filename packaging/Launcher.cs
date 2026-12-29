// The shell can open this small entry even when the main executable is admin-only.
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Windows.Forms;
using TgGuard;

internal static class Launcher
{
    [STAThread]
    static int Main(string[] args)
    {
        string action=args.Length==0 ? "--open" : args[0];
        if (args.Length>1 || (action!="--open" && action!="--settings" && action!="--tray")) return 2;
        try
        {
            string folder=Path.GetDirectoryName(Application.ExecutablePath);
            string program=Path.Combine(folder,"TG-Guard.exe");
            using (var identity=WindowsIdentity.GetCurrent())
            {
                if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator)
                    && !FileProtection.CanRun(program))
                {
                    // Ask Windows to elevate this readable entry, never an arbitrary path.
                    using (var elevated=Process.Start(new ProcessStartInfo(Application.ExecutablePath,action)
                        { UseShellExecute=true, Verb="runas", WorkingDirectory=folder }))
                        return elevated==null ? 1 : 0;
                }
            }

            FileProtection.Targets(program,false);
            using (var parents=FileProtection.HoldParents(folder))
            using (var image=new FileStream(FileProtection.HoldForLoad(program,false),FileAccess.Read))
            using (var sha=SHA256.Create())
            using (var digest=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("TgGuard.launch.sha256")))
            {
                string hash=BitConverter.ToString(sha.ComputeHash(image)).Replace("-","");
                if (!String.Equals(hash,digest.ReadToEnd(),StringComparison.Ordinal))
                    throw new IOException("启动器与 TG-Guard.exe 的校验值不匹配，请用同一安装包修复。");
                using (var child=Process.Start(new ProcessStartInfo(program,action)
                    { UseShellExecute=false, WorkingDirectory=folder }))
                    return child==null ? 1 : 0;
            }
        }
        catch (Win32Exception ex)
        {
            if (ex.NativeErrorCode==1223) return 2;
            return Error(ex.Message);
        }
        catch (Exception ex) { return Error(ex.Message); }
    }

    static int Error(string message)
    {
        MessageBox.Show(message,"TG-Guard  /  无法启动",MessageBoxButtons.OK,MessageBoxIcon.Warning);
        return 1;
    }
}
