using System.ComponentModel;
using System.Runtime.InteropServices;

namespace TgGuard;

internal static class Import
{
    internal delegate bool CopyCancelled();
    [DllImport(CoreLibrary.FileName, CharSet=CharSet.Unicode, ExactSpelling=true)]
    static extern int TgCopyVerifiedEx(string from, string to,CopyCancelled? cancelled);

    public static long EstimateMiB(string path) => Estimate(path).MiB;

    public static (long MiB,bool Large) Estimate(string path)
    {
        bool large=false;
        CheckPath(path);
        return ((EstimateBytes(path,ref large) + 1048575) / 1048576,large);
    }

    static long EstimateBytes(string path,ref bool large)
    {
        long total = 32768;
        foreach (var item in Directory.EnumerateFileSystemEntries(path))
        {
            CheckPath(item);
            if (Directory.Exists(item)) total+=EstimateBytes(item,ref large);
            else
            {
                long bytes=new FileInfo(item).Length;
                large |= bytes>uint.MaxValue;
                total+=bytes+32768;
            }
        }
        return total;
    }

    public static void CheckPath(string path)
    {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException($"不支持链接或重解析点：{path}");
    }

    // Publish only a complete, verified copy by renaming on the same volume.
    public static int Copy(string source, string destination, Action checkVolume,CopyCancelled? cancelled=null)
    {
        source = Path.TrimEndingDirectorySeparator(Path.GetFullPath(source));
        destination = Path.GetFullPath(destination);
        if (Path.GetPathRoot(source)!.Equals(Path.GetPathRoot(destination), StringComparison.OrdinalIgnoreCase))
            throw new IOException("请选择加密卷以外的源目录。");
        return CopyVerified(source,destination,checkVolume,cancelled);
    }

    internal static int CopyVerified(string source, string destination, Action checkVolume,CopyCancelled? cancelled=null)
    {
        if (cancelled?.Invoke()==true) throw new OperationCanceledException();
        checkVolume();
        if (Directory.Exists(destination) || File.Exists(destination))
            throw new IOException("目标已存在。为保护已有数据，已取消导入。");
        var staging = Path.Combine(Path.GetDirectoryName(destination)!, ".partial-" + Guid.NewGuid().ToString("N"));
        var count = 0;

        void CopyDirectory(string from, string to)
        {
            CheckPath(from);
            Directory.CreateDirectory(to);
            CheckPath(to);
            foreach (var entry in Directory.EnumerateFileSystemEntries(from))
            {
                if (cancelled?.Invoke()==true) throw new OperationCanceledException();
                CheckPath(entry);
                var target = Path.Combine(to, Path.GetFileName(entry));
                if (Directory.Exists(entry))
                {
                    CopyDirectory(entry, target);
                    continue;
                }
                int rc=TgCopyVerifiedEx(entry,target,cancelled);
                if (rc==1223) throw new OperationCanceledException();
                if (rc != 0) throw new IOException($"导入失败：{new Win32Exception(rc).Message} ({rc})");
                count++;
            }
        }

        using var lease = new FileStream(staging + ".lock", FileMode.CreateNew,
            FileAccess.Write, FileShare.None, 1, FileOptions.DeleteOnClose);
        CopyDirectory(source, staging);
        if (count == 0) throw new IOException("目录中没有文件。");
        checkVolume();
        if (cancelled?.Invoke()==true) throw new OperationCanceledException();
        Directory.Move(staging, destination);
        return count;
    }
}
