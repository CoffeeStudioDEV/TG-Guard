namespace TgGuard;

// Source and new container are never mounted writable together. Re-open the
// destination read-only for a separate verification pass before publishing it.
internal sealed class VolumeExpansion
{
    const long MiB=1048576;
    readonly Vault source;
    readonly int initialId;
    readonly long originalLength;
    readonly string backup;
    readonly Func<bool> cancelled;
    readonly IProgress<string> status;
    readonly Action checkStopped;
    readonly string sourceFormat;
    bool released;
    public Vault Target { get; }
    public int CurrentMiB => checked((int)((originalLength+MiB-1)/MiB));
    public bool ExFatOnly=>sourceFormat=="exFAT";

    internal VolumeExpansion(Vault current,IProgress<string> status,Func<bool> cancelled,Action checkStopped)
    {
        source=current;
        this.status=status;
        this.cancelled=cancelled;
        this.checkStopped=checkStopped;
        initialId=source.MountIdentity();
        source.CheckMigration(initialId,false);
        Import.CheckPath(source.Container);
        originalLength=new FileInfo(source.Container).Length;
        sourceFormat=new DriveInfo(source.Letter.ToString()).DriveFormat;
        if (sourceFormat is not ("FAT" or "FAT32" or "exFAT"))
            throw new IOException("当前仅支持扩容 FAT 和 exFAT 标准文件卷。");
        if (originalLength>=65536*MiB) throw new IOException("当前容器已达到 64 GiB 的扩容上限。");
        if (!Directory.Exists(source.Root)) throw new IOException("未找到 TG-Guard 目录，不能确认这是受管容器。");
        string directory=Path.GetDirectoryName(source.Container)!;
        string id=Guid.NewGuid().ToString("N")[..12];
        backup=Path.Combine(directory,$"TG-Guard-backup-{DateTime.Now:yyyyMMdd-HHmmss}-{id}.hc");
        string temp=Path.Combine(directory,$"TG-Guard-expanding-{id}.hc");
        if (temp.Length>250 || backup.Length>250)
            throw new IOException("容器所在目录过长，无法保存新卷和备份。");
        var used=Environment.GetLogicalDrives();
        char spare="ZYXWVUTSRQPONMLKJIHGFED".FirstOrDefault(d=>!used.Contains($@"{d}:\"));
        if (spare==0) throw new IOException("扩容需要另一个空闲盘符。");
        Target=new Vault(temp,spare);
    }

    void CheckStop()
    {
        if (cancelled()) throw new OperationCanceledException();
        checkStopped();
    }

    internal async Task<string> Run(IntPtr password,int capacity,bool exFat,Vault.CreateProgress createProgress)
    {
        CheckStop();
        if (capacity<=CurrentMiB || capacity>65536 || (ExFatOnly && !exFat))
            throw new IOException("目标容量或文件系统无效。");
        var host=new DriveInfo(Path.GetPathRoot(source.Container)!);
        if (host.AvailableFreeSpace < capacity*MiB+16*MiB)
            throw new IOException($"原盘空间不足。保留备份需要额外 {capacity:N0} MiB 和少量工作空间。");
        if (host.DriveFormat is "FAT" or "FAT32" && capacity>=4096)
            throw new IOException("存放容器的磁盘不支持 4 GiB 及以上的文件。");
        if (!released)
        {
            source.CheckMigration(initialId,false);
            await source.Lock();
            released=true;
        }
        // A wrong password must fail before the destination is created.
        bool authenticated=false;
        try
        {
            await source.Mount(password,0,false,true);
            authenticated=true;
            int sourceId=source.MountIdentity();
            source.CheckMigration(sourceId,true);
            if (new DriveInfo(source.Letter.ToString()).DriveFormat!=sourceFormat ||
                !Directory.Exists(source.Root)) throw new IOException("原卷已变化，请重新选择容器。");
            CheckStop();
            status.Report("正在创建更大的加密卷…");
            await Target.Mount(password,capacity,exFat,false,createProgress);
            var oldDisk=new DriveInfo(source.Letter.ToString());
            var newDisk=new DriveInfo(Target.Letter.ToString());
            if (newDisk.TotalSize<=oldDisk.TotalSize)
                throw new IOException("新文件系统的可用容量没有增加，请选更大的目标容量。");
            await Transfer(sourceId,false);
            await Target.Lock();
            CheckStop();
            await Target.Mount(password,0,false,true);
            await Transfer(sourceId,true);
            if (newDisk.AvailableFreeSpace<=oldDisk.AvailableFreeSpace)
                throw new IOException("迁移后剩余空间没有增加，请选更大的目标容量。");
        }
        catch (UnauthorizedAccessException ex) when (authenticated)
        {
            throw new IOException("扩容时无法访问文件。"+ex.Message,ex);
        }
        finally
        {
            try { await Release(Target); }
            finally { await Release(source); }
        }
        CheckStop();
        if (Vault.FindMounted(source.Container)!=null || Vault.FindMounted(Target.Container)!=null ||
            new FileInfo(source.Container).Length!=originalLength || new FileInfo(Target.Container).Length!=capacity*MiB)
            throw new IOException("文件或挂载状态已变化，已停止切换。");
        Import.CheckPath(source.Container);
        Import.CheckPath(Target.Container);
        status.Report("正在保留旧卷并切换容器…");
        try { File.Replace(Target.Container,source.Container,backup); }
        catch (Exception ex)
        {
            throw new IOException($"切换未完成。请核对原容器及以下文件，勿直接删除。\n{Target.Container}\n{backup}\n{ex.Message}",ex);
        }
        return backup;
    }

    async Task Release(Vault v)
    {
        if (!v.Owned) return;
        try
        {
            if (cancelled()) await v.ForceLock(v.MountIdentity());
            else await v.Lock();
        }
        catch (Exception ex)
        {
            throw new IOException($"无法确认 {v.Letter}: 已卸载，请检查挂载状态。\n{v.Container}\n{ex.Message}",ex);
        }
    }

    Task Transfer(int sourceId,bool verify) => Task.Run(()=>
    {
        int targetId=Target.MountIdentity();
        string src=Path.GetPathRoot(source.Root)!, dst=Path.GetPathRoot(Target.Root)!;
        string stage=verify ? "重新挂载并逐字节校验" : "复制到新卷";
        var buffer=new byte[1024*1024];
        var other=new byte[buffer.Length];
        int files=0;
        long bytes=0, lastCheck=0;
        void CheckVolumes()
        {
            CheckStop();
            source.CheckMigration(sourceId,true);
            Target.CheckMigration(targetId,verify);
            status.Report($"{stage}   ·   {files:N0} 个文件   ·   {bytes/MiB:N0} MiB");
            lastCheck=Environment.TickCount64;
        }
        void Poll()
        {
            if (cancelled()) throw new OperationCanceledException();
            if (Environment.TickCount64-lastCheck>400) CheckVolumes();
        }
        void Visit(string from,string to,bool root=false)
        {
            Import.CheckPath(from);
            Import.CheckPath(to);
            foreach (string entry in Directory.EnumerateFileSystemEntries(from))
            {
                Poll();
                string name=Path.GetFileName(entry);
                if (root && (name.Equals("System Volume Information",StringComparison.OrdinalIgnoreCase) ||
                             name.Equals("$RECYCLE.BIN",StringComparison.OrdinalIgnoreCase))) continue;
                Import.CheckPath(entry);
                string dest=Path.Combine(to,name);
                if (Directory.Exists(entry))
                {
                    if (!verify) Directory.CreateDirectory(dest);
                    Visit(entry,dest);
                    continue;
                }
                using (var input=File.OpenRead(entry))
                using (var output=verify ? File.OpenRead(dest) : new FileStream(dest,FileMode.CreateNew,FileAccess.Write,FileShare.None))
                {
                    if (verify && input.Length!=output.Length) throw new IOException("新旧文件长度不一致。");
                    int n;
                    while ((n=input.Read(buffer))!=0)
                    {
                        Poll();
                        if (verify)
                        {
                            output.ReadExactly(other.AsSpan(0,n));
                            if (!buffer.AsSpan(0,n).SequenceEqual(other.AsSpan(0,n)))
                                throw new IOException("新旧文件内容不一致，已中止扩容。");
                        }
                        else output.Write(buffer,0,n);
                        bytes+=n;
                    }
                }
                if (!verify)
                {
                    File.SetLastWriteTimeUtc(dest,File.GetLastWriteTimeUtc(entry));
                    File.SetAttributes(dest,File.GetAttributes(entry));
                }
                files++;
            }
        }
        try
        {
            CheckVolumes();
            Visit(src,dst,true);
            CheckVolumes();
        }
        finally { Array.Clear(buffer); Array.Clear(other); }
    });
}
