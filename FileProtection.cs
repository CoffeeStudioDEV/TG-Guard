using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using Microsoft.Win32.SafeHandles;

namespace TgGuard
{
    // Shared with the .NET Framework installer. Only change the opened files, never their siblings or subtrees.
    internal static class FileProtection
    {
        internal const string LauncherName="TG-Guard-Start.exe";
        internal const string StrictStatus="严格模式";
        internal const string RecommendedStatus="推荐模式";
        const uint Dacl = 4, Protect = 0x80000000, Unprotect = 0x20000000;
        [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
        static extern SafeFileHandle CreateFile(string name,uint access,uint share,IntPtr attributes,uint disposition,uint flags,IntPtr template);
        [DllImport("kernel32.dll", SetLastError=true)]
        static extern bool GetFileInformationByHandle(SafeFileHandle file,[Out] uint[] info);
        [DllImport("advapi32.dll", SetLastError=true)]
        static extern bool GetKernelObjectSecurity(SafeFileHandle file,uint info,byte[] buffer,uint size,out uint needed);
        [DllImport("advapi32.dll")]
        static extern uint SetSecurityInfo(SafeFileHandle file,int type,uint info,IntPtr owner,IntPtr group,byte[] acl,IntPtr audit);

        internal static string[] Targets(string exe,bool telegram)
        {
            if (String.IsNullOrEmpty(exe) || exe.Length<4 || exe[1]!=':' || exe[2]!='\\' ||
                exe.IndexOf(':',2)>=0 || !String.Equals(Path.GetFileName(exe),telegram ? "Telegram.exe" : "TG-Guard.exe",StringComparison.OrdinalIgnoreCase))
                throw new IOException("请先选择正确的本地程序文件。");
            var folder = new DirectoryInfo(Path.GetDirectoryName(Path.GetFullPath(exe)) ?? "");
            if (new DriveInfo(folder.Root.FullName).DriveType!=DriveType.Fixed)
                throw new IOException("请使用本地固定磁盘。");
            for (var dir=folder;dir!=null;dir=dir.Parent)
                if ((dir.Attributes & FileAttributes.ReparsePoint)!=0) throw new IOException("程序路径不能包含目录链接。");
            var names=new List<string>{Path.GetFullPath(exe)};
            if (!telegram)
            {
                names.Add(Path.Combine(folder.FullName,"tgcore.dll"));
                names.Add(Path.Combine(folder.FullName,"tgusage.exe"));
                string launcher=Path.Combine(folder.FullName,LauncherName);
                if (File.Exists(launcher)) names.Add(launcher);
            }
            return names.ToArray();
        }

        static SafeFileHandle Open(string path,bool write)
        {
            return OpenChecked(path,write ? 0x60000u : 0x20000u,FileShare.ReadWrite,false);
        }

        internal static bool CanRun(string path)
        {
            const uint readAndExecute = 0xa0000000, shareAll = 7, openExisting = 3;
            using (var file = CreateFile(path, readAndExecute, shareAll, IntPtr.Zero, openExisting, 0, IntPtr.Zero))
            {
                if (!file.IsInvalid) return true;
                int error = Marshal.GetLastWin32Error();
                if (error == 5) return false;
                throw new Win32Exception(error);
            }
        }

        internal static SafeFileHandle HoldForLoad(string path,bool directory)
        {
            const uint traverseAndReadAttributes=0xa0, genericRead=0x80000000;
            return directory
                ? OpenChecked(path,traverseAndReadAttributes,FileShare.ReadWrite,true)
                : OpenChecked(path,genericRead,FileShare.Read,false);
        }

        sealed class DirectoryLocks : IDisposable
        {
            internal readonly List<SafeFileHandle> Handles=new List<SafeFileHandle>();
            public void Dispose()
            {
                foreach (var handle in Handles) handle.Dispose();
            }
        }

        // Keep each component stable until Windows has opened the verified image.
        internal static IDisposable HoldParents(string folder)
        {
            var paths=new Stack<string>();
            for (var dir=new DirectoryInfo(folder);dir.Parent!=null;dir=dir.Parent)
                paths.Push(dir.FullName.TrimEnd('\\'));
            var locks=new DirectoryLocks();
            try
            {
                foreach (var path in paths) locks.Handles.Add(HoldForLoad(path,true));
                return locks;
            }
            catch
            {
                locks.Dispose();
                throw;
            }
        }

        static SafeFileHandle OpenChecked(string path,uint access,FileShare share,bool directory)
        {
            const uint openReparsePoint=0x00200000, backupSemantics=0x02000000;
            uint flags=directory ? openReparsePoint|backupSemantics : openReparsePoint;
            var handle=CreateFile(path,access,(uint)share,IntPtr.Zero,3,flags,IntPtr.Zero);
            if (handle.IsInvalid)
            {
                int error=Marshal.GetLastWin32Error();
                handle.Dispose();
                throw new Win32Exception(error,"无法访问 "+path+"。"+new Win32Exception(error).Message);
            }
            // BY_HANDLE_FILE_INFORMATION, opened without following the final reparse point or sharing delete.
            var info=new uint[13];
            uint expected=directory ? (uint)FileAttributes.Directory : 0;
            if (!GetFileInformationByHandle(handle,info) || (info[0]&0x410)!=expected || (!directory && info[10]!=1))
            {
                handle.Dispose();
                throw new IOException("路径包含链接、文件类型异常或无法检查文件。"+path);
            }
            return handle;
        }

        static RawSecurityDescriptor Policy(bool strict)
        {
            // OWNER RIGHTS suppresses the owner's implicit WRITE_DAC without denying elevated administrators.
            return new RawSecurityDescriptor("D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;RC;;;OW)"+(strict ? "" : "(A;;0x1200a9;;;BU)"));
        }

        static RawSecurityDescriptor Read(SafeFileHandle file)
        {
            uint needed;
            var data=new byte[65536+128];
            if (!GetKernelObjectSecurity(file,Dacl,data,(uint)data.Length,out needed)) throw new Win32Exception();
            return new RawSecurityDescriptor(data,0);
        }

        static void Write(SafeFileHandle file,RawSecurityDescriptor descriptor)
        {
            var acl=descriptor.DiscretionaryAcl;
            if (acl==null) throw new IOException("文件缺少访问控制列表。");
            var bytes=new byte[acl.BinaryLength];
            acl.GetBinaryForm(bytes,0);
            var flags=(descriptor.ControlFlags & ControlFlags.DiscretionaryAclProtected)!=0 ? Protect : Unprotect;
            uint result=SetSecurityInfo(file,1,Dacl|flags,IntPtr.Zero,IntPtr.Zero,bytes,IntPtr.Zero);
            if (result!=0) throw new Win32Exception((int)result);
        }

        static bool Matches(RawSecurityDescriptor current,RawSecurityDescriptor desired)
        {
            var actual=current.DiscretionaryAcl;
            var expected=desired.DiscretionaryAcl;
            if ((current.ControlFlags & ControlFlags.DiscretionaryAclProtected)==0 ||
                actual==null || expected==null || actual.Count!=expected.Count) return false;
            for (int i=0;i<actual.Count;i++)
                if (!actual[i].Equals(expected[i])) return false;
            return true;
        }

        // Explorer must be able to read and start the UAC entry even under strict protection.
        static bool IsLauncher(string path)
        {
            return String.Equals(Path.GetFileName(path),LauncherName,StringComparison.OrdinalIgnoreCase);
        }

        // An elevated caller can read either mode. A standard caller can be denied
        // even READ_CONTROL on an admin-owned file, so also check executable access.
        internal static bool RequiresAdmin(string path)
        {
            if (String.IsNullOrEmpty(path) || path.Length<4 || path[1]!=':' || path[2]!='\\' ||
                path.IndexOf(':',2)>=0 || new DriveInfo(path.Substring(0,3)).DriveType!=DriveType.Fixed ||
                !File.Exists(path)) return false;
            try
            {
                using (var file=Open(path,false)) return Matches(Read(file),Policy(true));
            }
            catch (Win32Exception ex)
            {
                if (ex.NativeErrorCode==5) return !CanRun(path);
                if (ex.NativeErrorCode==2 || ex.NativeErrorCode==3) return false;
                throw;
            }
        }

        internal static string Status(string[] paths)
        {
            bool recommended=true,strict=true;
            foreach (var path in paths)
                using (var file=Open(path,false))
                {
                    var current=Read(file);
                    recommended &= Matches(current,Policy(false));
                    strict &= Matches(current,Policy(!IsLauncher(path)));
                }
            return recommended ? RecommendedStatus : strict ? StrictStatus : "其他权限配置";
        }

#if DEBUG && NET
        internal static void TestLaunchModes()
        {
            var temp=Directory.CreateTempSubdirectory("TGGuard-LaunchModes-");
            string root=temp.FullName;
            string guard=Path.Combine(root,"TG-Guard.exe");
            string telegram=Path.Combine(root,"Telegram.exe");
            string open=Path.Combine(root,"Telegram (TG-Guard).lnk");
            string settings=Path.Combine(root,"TG-Guard 设置.lnk");
            string tray=Path.Combine(root,"TG-Guard.lnk");
            try
            {
                File.WriteAllText(guard,"sample");
                File.WriteAllText(telegram,"sample");
                File.WriteAllText(Path.Combine(root,LauncherName),"sample");
                using var main=Open(guard,true);
                using var client=Open(telegram,true);
                var beforeMain=Read(main);
                var beforeClient=Read(client);
                try
                {
                    StartupEntry.Configure(true,root);
                    GuardLinks.Create(guard,root,false,telegram);
                    // Return to zero through each of the three possible last switches.
                    foreach (int mask in new[]{0,1,3,2,0,4,6,7,5,1,0,4,0})
                    {
                        bool strictGuard=(mask&1)!=0, strictClient=(mask&2)!=0, sysmon=(mask&4)!=0;
                        Write(main,Policy(strictGuard));
                        Write(client,Policy(strictClient));
                        bool actual=GuardLinks.AdminEnabled(root)==sysmon
                            ? GuardLinks.SyncPrivileges(guard,telegram,root)
                            : GuardLinks.ConfigureAdmin(guard,root,root,sysmon,telegram);
                        void Check()
                        {
                            if (actual!=(mask!=0) || GuardLinks.AdminEnabled(root)!=sysmon ||
                                GuardLinks.RunsAsAdmin(open)!=actual || GuardLinks.RunsAsAdmin(settings)!=actual ||
                                GuardLinks.RunsAsAdmin(tray))
                                throw new IOException($"Unexpected administrator launch in mask {mask}");
                        }
                        Check();
                        GuardLinks.Create(guard,root,false,telegram);
                        Check();
                        Console.WriteLine($"PASS mask={mask} admin={actual} sysmon={sysmon}");
                    }
                    File.Delete(open);
                    GuardLinks.SyncPrivileges(guard,telegram,root);
                    if (File.Exists(open)) throw new IOException("Automatic sync recreated a deleted shortcut");
                }
                finally { Write(client,beforeClient); Write(main,beforeMain); }
            }
            finally { temp.Delete(true); }
        }

        internal static void TestSample(string directory)
        {
            string file=Path.Combine(directory,"Telegram.exe");
            File.WriteAllText(file,"sample");
            using (var handle=Open(file,true))
            {
                var before=Read(handle);
                try
                {
                    var targets=Targets(file,true);
                    Apply(targets,false);
                    if (Status(targets)!=RecommendedStatus) throw new IOException("Recommended ACL mismatch");
                    Write(handle,Policy(true));
                    if (!Matches(Read(handle),Policy(true))) throw new IOException("Strict ACL mismatch");
                }
                finally { Write(handle,before); }
            }
            File.Delete(file);
        }
#endif

        internal static void Apply(string[] paths,bool strict)
        {
            var handles=new List<SafeFileHandle>();
            var saved=new List<RawSecurityDescriptor>();
            int changed=0;
            try
            {
                foreach (string path in paths)
                {
                    var file=Open(path,true);
                    handles.Add(file);
                    var old=Read(file);
                    if (old.DiscretionaryAcl==null) throw new IOException("无法备份文件权限。");
                    saved.Add(old);
                }
                foreach (var file in handles)
                {
                    var policy=Policy(strict && !IsLauncher(paths[changed]));
                    Write(file,policy);
                    changed++;
                    if (!Matches(Read(file),policy)) throw new IOException("文件权限校验失败，请使用支持权限管理的磁盘。");
                }
            }
            catch (Exception ex)
            {
                bool incomplete=false;
                for (int i=changed-1;i>=0;i--)
                    try { Write(handles[i],saved[i]); } catch { incomplete=true; }
                if (incomplete) throw new IOException("部分权限无法还原，请检查程序文件。"+ex.Message,ex);
                throw;
            }
            finally { foreach (var file in handles) file.Dispose(); }
        }
    }
}
