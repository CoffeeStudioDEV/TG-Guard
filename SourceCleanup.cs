using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
using System.Runtime.InteropServices;

namespace TgGuard;

internal sealed partial class GuardForm
{
    async Task<bool> ConfirmSourceCleanup(string source,Vault volume,int id,int count)
    {
        source=Path.TrimEndingDirectorySeparator(Path.GetFullPath(source));
        using var prompt=new ProtectedForm { Text="TG-Guard  /  首次加密完成",Font=Ui.Body,
            StartPosition=FormStartPosition.CenterScreen,FormBorderStyle=FormBorderStyle.FixedDialog,
            ClientSize=new Size(580,374),MaximizeBox=false,MinimizeBox=false,BackColor=Color.White,
            AutoScaleMode=AutoScaleMode.Dpi,AutoScaleDimensions=new SizeF(96,96) };
        Ui.Label(prompt,"清理原来的 tdata？",22,14,538,43,Ui.Title);
        Ui.Label(prompt,$"已导入 {count:N0} 个文件并重新挂载新卷。清理前将再次比对文件。",24,61,534,36,Ui.Small,Ui.Muted);
        void PathRow(string title,string path,int y)
        {
            Ui.Label(prompt,title,24,y,98,32,Ui.Bold);
            Ui.At(prompt,new TextBox{ReadOnly=true,Text=path,AccessibleName=title,BackColor=Ui.Canvas},124,y,430,32);
        }
        PathRow("原目录",source,111);
        PathRow(UiText.Container,volume.Container,158);
        Ui.Label(prompt,"确认后将覆盖并删除原目录中的文件，不经过回收站，无法撤销。SSD、快照或其他备份仍可能保留副本。请确认已记住加密卷密码。",24,204,530,82,Ui.Body,Color.Firebrick);
        var keep=Ui.Button(prompt,"保留原件",216,311,148);
        keep.DialogResult=DialogResult.Cancel;
        prompt.CancelButton=keep;
        var erase=Ui.Button(prompt,"覆盖并删除原件",376,311,178);
        erase.ForeColor=Color.Firebrick;
        erase.DialogResult=DialogResult.Yes;
        prompt.Shown+=(_,_)=>keep.Focus();
        if (prompt.ShowDialog(Visible?this:null)!=DialogResult.Yes || emergencyPending) return false;
        using var progress=new ProtectedForm {Text="TG-Guard",StartPosition=FormStartPosition.CenterScreen,
            ClientSize=new Size(446,90),ControlBox=false,FormBorderStyle=FormBorderStyle.FixedDialog};
        Ui.Label(progress,"正在核对并清理原 tdata，请勿启动 Telegram…",22,15,398,55);
        progress.Show();
        await Task.Run(()=>SourceCleanup.Run(source,volume,id,count,()=>emergencyPending));
        return true;
    }
}

internal static class SourceCleanup
{
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,
        uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle handle,[Out] uint[] info);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool SetFileInformationByHandle(SafeFileHandle handle,int type,ref int value,uint length);

    internal static void Run(string source,Vault volume,int id,int count,Func<bool> cancel)
    {
        source=Path.TrimEndingDirectorySeparator(Path.GetFullPath(source));
        if (count<=0 || !Path.GetFileName(source).Equals("tdata",StringComparison.OrdinalIgnoreCase)
            || source.StartsWith('\\') || new DriveInfo(Path.GetPathRoot(source)!).DriveType!=DriveType.Fixed
            || source[0].ToString().Equals(volume.Letter.ToString(),StringComparison.OrdinalIgnoreCase)
            || volume.Container.StartsWith(source+@"\",StringComparison.OrdinalIgnoreCase))
            throw new IOException("原目录不符合清理条件，已保留原件。");
        var locks=new List<SafeFileHandle>();
        var files=new List<(FileStream Original,FileStream Copy)>();
        var directories=new List<string>();
        byte[] a=new byte[256*1024], b=new byte[a.Length];
        bool started=false;
        void Guard()
        {
            if (cancel()) throw new OperationCanceledException();
            GuardForm.RequireStopped();
            volume.CheckMigration(id,false);
        }
        SafeFileHandle Open(string path,bool directory)
        {
            // OPEN_EXISTING, OPEN_REPARSE_POINT. Deny rename while checking the tree.
            var h=CreateFileW(path,directory?128u:0xc0010000u,directory?3u:0u,IntPtr.Zero,3,
                directory?0x02200000u:0x00200000u,IntPtr.Zero);
            if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
            locks.Add(h);
            var data=new uint[13]; // BY_HANDLE_FILE_INFORMATION
            if (!GetFileInformationByHandle(h,data)) throw new Win32Exception(Marshal.GetLastWin32Error());
            var flags=(FileAttributes)data[0];
            if (flags.HasFlag(FileAttributes.Directory)!=directory || flags.HasFlag(FileAttributes.ReparsePoint)
                || (!directory && (data[10]!=1 || (flags & (FileAttributes.Encrypted|FileAttributes.SparseFile|
                    FileAttributes.Compressed|FileAttributes.Offline))!=0)))
                throw new IOException("存在链接或特殊文件。");
            return h;
        }
        void Compare(string from,string to)
        {
            Open(from,true);
            Import.CheckPath(to);
            foreach (string entry in Directory.EnumerateFileSystemEntries(from))
            {
                if (cancel()) throw new OperationCanceledException();
                var copy=Path.Combine(to,Path.GetFileName(entry));
                Import.CheckPath(copy);
                if (Directory.Exists(entry)) { Compare(entry,copy); continue; }
                var original=new FileStream(Open(entry,false),FileAccess.ReadWrite);
                var saved=File.OpenRead(copy);
                files.Add((original,saved));
                if (original.Length!=saved.Length) throw new IOException("文件长度已变化。");
                int n;
                while ((n=original.Read(a))>0)
                {
                    if (cancel()) throw new OperationCanceledException();
                    saved.ReadExactly(b.AsSpan(0,n));
                    if (!a.AsSpan(0,n).SequenceEqual(b.AsSpan(0,n))) throw new IOException("文件内容已变化。");
                }
            }
            directories.Add(from);
        }
        try
        {
            Guard();
            for (var parent=Directory.GetParent(source); parent!=null;parent=parent.Parent)
                Open(parent.FullName,true);
            Compare(source,volume.Data);
            if (files.Count!=count) throw new IOException("原文件数量已变化。");
            Guard();
            Array.Clear(a);
            started=true;
            foreach (var pair in files)
            {
                if (cancel()) throw new OperationCanceledException();
                var file=pair.Original;
                file.Position=0;
                for (long left=file.Length;left>0;left-=a.Length)
                    file.Write(a,0,(int)Math.Min(left,a.Length));
                file.Flush(true);
                int delete=1;
                if (!SetFileInformationByHandle(file.SafeFileHandle,4,ref delete,4))
                    throw new Win32Exception(Marshal.GetLastWin32Error());
                file.Dispose();
            }
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            throw new IOException((started?"原件仅部分清理，请保留加密卷。":"核对未通过，未清理原件。")+"\n"+ex.Message,ex);
        }
        finally
        {
            Array.Clear(a); Array.Clear(b);
            foreach (var pair in files) { pair.Original.Dispose(); pair.Copy.Dispose(); }
            foreach (var h in locks) h.Dispose();
        }
        foreach (var dir in directories) Directory.Delete(dir,false);
    }
}
