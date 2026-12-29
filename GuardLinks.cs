// Shared with the .NET Framework installer.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;

namespace TgGuard
{
    internal static class GuardLinks
    {
        const string AdminMarker="admin-launch.enabled";
        const uint RunAsUser=0x2000;

        [ComImport, Guid("45E2B4AE-B1C3-11D0-B92F-00A0C90312E1"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
        interface IShellLinkDataList
        {
            void AddDataBlock(IntPtr data);
            void CopyDataBlock(uint signature,out IntPtr data);
            void RemoveDataBlock(uint signature);
            void GetFlags(out uint flags);
            void SetFlags(uint flags);
        }

        static bool RunAsFlag(string path,bool? set)
        {
            var type=Type.GetTypeFromCLSID(new Guid("00021401-0000-0000-C000-000000000046"),true);
            if (type==null) throw new IOException("未找到 Shell Link 组件。");
            var link=Activator.CreateInstance(type);
            if (link==null) throw new IOException("无法打开快捷方式。");
            try
            {
                var file=(IPersistFile)link;
                file.Load(path,set.HasValue ? 2 : 0);
                var data=(IShellLinkDataList)link;
                uint flags;
                data.GetFlags(out flags);
                if (set.HasValue && ((flags & RunAsUser)!=0)!=set.Value)
                {
                    data.SetFlags(set.Value ? flags | RunAsUser : flags & ~RunAsUser);
                    file.Save(path,true);
                }
                return (flags & RunAsUser)!=0;
            }
            finally { Marshal.FinalReleaseComObject(link); }
        }

        internal static bool AdminEnabled(string directory)
        {
            return File.Exists(Path.Combine(directory,AdminMarker));
        }

        // The marker represents only the Sysmon checkbox. Never persist the
        // combined result there, otherwise removing the last ACL leaves UAC on.
        internal static bool RequiresAdmin(string exe,string telegram,bool sysmon)
        {
            return sysmon || FileProtection.RequiresAdmin(exe) ||
                (String.Equals(Path.GetFileName(telegram),"Telegram.exe",StringComparison.OrdinalIgnoreCase)
                    && FileProtection.RequiresAdmin(telegram));
        }

        internal static string Entry(string exe)
        {
            string launcher=Path.Combine(Path.GetDirectoryName(exe) ?? "",FileProtection.LauncherName);
            return File.Exists(launcher) ? launcher : exe;
        }

        internal static bool KnownName(string path)
        {
            string name=Path.GetFileName(path);
            return String.Equals(name,"TG-Guard.exe",StringComparison.OrdinalIgnoreCase)
                || String.Equals(name,FileProtection.LauncherName,StringComparison.OrdinalIgnoreCase);
        }

        internal static bool BelongsTo(string path,string exe)
        {
            return KnownName(path) && String.Equals(Path.GetDirectoryName(path),Path.GetDirectoryName(exe),
                StringComparison.OrdinalIgnoreCase);
        }

        static void Visit(string testFolder,bool settingsOnly,Action<string,string> visit,
#if NET
            [System.Diagnostics.CodeAnalysis.AllowNull]
#endif
            List<string> failures=null)
        {
            Action<Environment.SpecialFolder,string,string> link=(folder,title,action)=>
            {
                try
                {
                    var dir=testFolder.Length==0 ? Environment.GetFolderPath(folder) : testFolder;
                    if (dir.Length==0) throw new IOException("未找到快捷方式目录。");
                    visit(Path.Combine(dir,title+".lnk"),action);
                }
                catch (Exception ex)
                {
                    if (failures==null) throw;
                    failures.Add((folder==Environment.SpecialFolder.Programs ? "开始菜单" : "桌面")+" / "+title+"  "+ex.Message);
                }
            };
            link(Environment.SpecialFolder.Programs,"TG-Guard 设置","--settings");
            if (!settingsOnly)
            {
                link(Environment.SpecialFolder.DesktopDirectory,"Telegram (TG-Guard)","--open");
                link(Environment.SpecialFolder.Programs,"Telegram (TG-Guard)","--open");
            }
        }

        static object Shell(string exe)
        {
            if (!Path.GetFileName(exe).Equals("TG-Guard.exe",StringComparison.OrdinalIgnoreCase))
                throw new IOException("请从 TG-Guard.exe 创建启动入口。");
            var shell = Type.GetTypeFromProgID("WScript.Shell",true);
            if (shell==null) throw new IOException("未找到 Windows 快捷方式组件。");
            var automation = Activator.CreateInstance(shell);
            if (automation==null) throw new IOException("无法创建 Windows 快捷方式组件。");
            return automation;
        }

        internal static void Create(string exe, string testFolder, bool settingsOnly, string telegram="")
        {
            string preferences=testFolder.Length==0 ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"TG-Guard") : testFolder;
            bool elevate=RequiresAdmin(exe,telegram,AdminEnabled(preferences));
            WriteLinks(exe,testFolder,settingsOnly,elevate,LinkUpdate.Create);
        }

        enum LinkUpdate { Create, Existing, AdminPreference }

        static void WriteLinks(string exe,string testFolder,bool settingsOnly,bool admin,LinkUpdate update)
        {
            var shortcuts=Shell(exe);
            string launchPath=Entry(exe);
            var failures=new List<string>();
            var visited=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            Visit(testFolder,settingsOnly,(path,action)=>
            {
                if (visited.Add(path)) WriteLink(shortcuts,exe,launchPath,path,action,admin,update);
            },failures);

            // The login launcher reads the saved preference at sign-in. Toggling it
            // never requires opening or replacing a shortcut in the Startup folder.
            if (update!=LinkUpdate.AdminPreference)
            {
                try
                {
                    string dir=testFolder.Length==0 ? Environment.GetFolderPath(Environment.SpecialFolder.Startup) : testFolder;
                    if (dir.Length>0)
                        WriteLink(shortcuts,exe,launchPath,Path.Combine(dir,"TG-Guard.lnk"),"--tray",false,update);
                }
                catch (Exception ex) { failures.Add("开机启动 / TG-Guard  "+ex.Message); }
            }
            if (failures.Count>0)
                throw new IOException("以下快捷方式未能更新，其他已完成的更新已保留。\n"+String.Join("\n",failures));
        }

        // Verify a fresh shortcut before replacing just this destination.
        static void WriteLink(dynamic shortcuts,string exe,string launchPath,string dest,string action,
            bool elevate,LinkUpdate update)
        {
            bool exists=File.Exists(dest);
            if (!exists && (update==LinkUpdate.Existing || action=="--tray")) return;
            var dir=Path.GetDirectoryName(dest);
            if (String.IsNullOrEmpty(dir)) throw new IOException("未找到快捷方式目录。");
            if (exists)
            {
                if ((File.GetAttributes(dest)&FileAttributes.ReparsePoint)!=0)
                    throw new IOException("请先检查快捷方式链接。"+dest);
                dynamic previous=shortcuts.CreateShortcut(dest);
                string target=previous.TargetPath;
                bool owned=update==LinkUpdate.Create ? KnownName(target) : BelongsTo(target,exe);
                if (!owned || (string)previous.Arguments!=action)
                {
                    if (update==LinkUpdate.Existing || action=="--tray") return;
                    throw new IOException("同名快捷方式指向其他程序或使用了不同参数。"+dest);
                }
                if (update!=LinkUpdate.Create && String.Equals(target,launchPath,StringComparison.OrdinalIgnoreCase)
                    && RunAsFlag(dest,null)==elevate) return;
            }
            else Directory.CreateDirectory(dir);

            string staged=dest+"."+Guid.NewGuid().ToString("N")+".lnk";
            try
            {
                dynamic shortcut=shortcuts.CreateShortcut(staged);
                shortcut.TargetPath=launchPath;
                shortcut.Arguments=action;
                shortcut.WorkingDirectory=Path.GetDirectoryName(exe);
                shortcut.Description=action=="--open" ? "先解锁 TG-Guard 加密卷，再启动 Telegram" :
                    action=="--tray" ? "登录后在托盘运行 TG-Guard" : "打开 TG-Guard 保护设置";
                shortcut.IconLocation=launchPath+",0";
                shortcut.Save();
                if (elevate) RunAsFlag(staged,true);
                if (RunAsFlag(staged,null)!=elevate) throw new IOException("无法确认快捷方式启动权限。");
                if (exists) File.Replace(staged,dest,null);
                else File.Move(staged,dest);
            }
            finally { RemoveTemporary(staged); }
        }

        static void RemoveTemporary(string path)
        {
            try { File.Delete(path); }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

#if NET
        internal static bool SyncPrivileges(string exe,string telegram,string testFolder="")
        {
            string directory=testFolder.Length==0 ? Profile.DirectoryPath : testFolder;
            bool elevate=RequiresAdmin(exe,telegram,AdminEnabled(directory));
            WriteLinks(exe,testFolder,false,elevate,LinkUpdate.Existing);
            return elevate;
        }

        internal static bool ConfigureAdmin(string exe,string directory,string testFolder,bool enable,string telegram="")
        {
            Directory.CreateDirectory(directory);
            string marker=Path.Combine(directory,AdminMarker);
            if (enable)
            {
                using (File.Open(marker,FileMode.OpenOrCreate,FileAccess.Write)) { }
            }
            else File.Delete(marker);
            if (AdminEnabled(directory)!=enable) throw new IOException("无法确认管理员启动设置已保存。");

            bool elevate=RequiresAdmin(exe,telegram,enable);
            WriteLinks(exe,testFolder,false,elevate,LinkUpdate.AdminPreference);
            return elevate;
        }

#if DEBUG
        internal static bool RunsAsAdmin(string shortcut)=>RunAsFlag(shortcut,null);
#endif

        internal static int RemoveOwned(string exe,string testFolder="")
        {
            dynamic shortcuts=Shell(exe);
            int failed=0;
            Visit(testFolder,false,(dest,action)=>
            {
                try
                {
                    if ((File.GetAttributes(dest)&(FileAttributes.ReparsePoint|FileAttributes.Directory))!=0) return;
                    dynamic link=shortcuts.CreateShortcut(dest);
                    if (!BelongsTo((string)link.TargetPath,exe) ||
                        (string)link.Arguments!=action) return;
                    File.Delete(dest);
                }
                catch (FileNotFoundException) { }
                catch (DirectoryNotFoundException) { }
                catch (Exception) { failed++; }
            });
            return failed;
        }
#endif
    }
}
