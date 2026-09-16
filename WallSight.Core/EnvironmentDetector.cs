using System.Management;
using System.Runtime.InteropServices;
using Microsoft.Win32;

namespace WallSight.Core
{
    public static class EnvironmentDetector
    {
        [StructLayout(LayoutKind.Sequential)]
        public struct MEMORYSTATUSEX
        {
            public uint dwLength;
            public uint dwMemoryLoad;
            public ulong ullTotalPhys;
            public ulong ullAvailPhys;
            public ulong ullTotalPageFile;
            public ulong ullAvailPageFile;
            public ulong ullTotalVirtual;
            public ulong ullAvailVirtual;
            public ulong ullAvailExtendedVirtual;
        }

        [DllImport("kernel32.dll")]
        public static extern bool GlobalMemoryStatusEx(ref MEMORYSTATUSEX lpBuffer);

        public static bool CheckIsExecutable()
        {
            return !HasVMSignInReg()
                && !HasWmiVmSigns()
                && IsCorrectRAMValue()
                && OperatingSystem.IsWindows();
        }

        private static bool IsCorrectRAMValue()
        {
            var info = new MEMORYSTATUSEX { dwLength = (uint)Marshal.SizeOf<MEMORYSTATUSEX>() };
            _ = GlobalMemoryStatusEx(ref info);

            int GiB = (int)Math.Round((double)info.ullTotalPhys / (1024 * 1024 * 1024));

            if (GiB < 8)
                return false;

            return true;
        }

        private static bool HasVMSignInReg()
        {
            string[] simpleKeys =
            [
                @"SOFTWARE\VMware, Inc.\VMware Tools",
                @"SOFTWARE\Oracle\VirtualBox Guest Additions",
            ];

            for (int i = 0; i < simpleKeys.Length; i++)
            {
                using var key = Registry.LocalMachine.OpenSubKey(simpleKeys[i]);
                if (key != null)
                    return true;
            }

            string[] vmwareServices =
            [
                @"SYSTEM\CurrentControlSet\Services\vmdebug",
                @"SYSTEM\CurrentControlSet\Services\vmmouse",
                @"SYSTEM\CurrentControlSet\Services\VMTools",
                @"SYSTEM\CurrentControlSet\Services\VMMEMCTL",
            ];

            for (int i = 0; i < vmwareServices.Length; i++)
            {
                using var key = Registry.LocalMachine.OpenSubKey(vmwareServices[i]);
                if (key != null)
                    return true;
            }

            string[] vboxServices =
            [
                @"SYSTEM\CurrentControlSet\Services\VBoxGuest",
                @"SYSTEM\CurrentControlSet\Services\VBoxMouse",
                @"SYSTEM\CurrentControlSet\Services\VBoxService",
                @"SYSTEM\CurrentControlSet\Services\VBoxSF",
                @"SYSTEM\CurrentControlSet\Services\VBoxVideo",
            ];

            for (int i = 0; i < vboxServices.Length; i++)
            {
                using var key = Registry.LocalMachine.OpenSubKey(vboxServices[i]);
                if (key != null)
                    return true;
            }

            string[] drivers =
            [
                @"C:\Windows\System32\drivers\vboxguest.sys",
                @"C:\Windows\System32\drivers\vmmouse.sys",
                @"C:\Windows\System32\drivers\vm3dmp.sys",
                @"C:\Windows\System32\drivers\vmscsi.sys",
            ];

            for (int i = 0; i < drivers.Length; i++)
                if (File.Exists(drivers[i]))
                    return true;

            using (var key = Registry.LocalMachine.OpenSubKey(@"HARDWARE\DESCRIPTION\System\BIOS"))
            {
                if (key != null)
                {
                    string sysMan = key.GetValue("SystemManufacturer") as string ?? "";
                    string sysProd = key.GetValue("SystemProductName") as string ?? "";
                    string biosVendor = key.GetValue("BIOSVendor") as string ?? "";
                    string biosVer = key.GetValue("SystemBiosVersion") as string ?? "";
                    string sysFam = key.GetValue("SystemFamily") as string ?? "";

                    string[] biosFields = { sysMan, sysProd, biosVendor, biosVer, sysFam };
                    string[] markers =
                    [
                        "vmware",
                        "oracle",
                        "qemu",
                        "kvm",
                        "xen",
                        "seabios",
                        "innotek",
                        "standard pc",
                        "virtual",
                    ];

                    foreach (string field in biosFields)
                    {
                        if (string.IsNullOrEmpty(field))
                            continue;
                        foreach (string marker in markers)
                        {
                            if (field.Contains(marker, StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                    }
                }
            }
            return false;
        }

        private static bool HasWmiVmSigns()
        {
            try
            {
                using var searcher = new ManagementObjectSearcher(
                    "SELECT Manufacturer, Model FROM Win32_ComputerSystem"
                );
                foreach (ManagementObject obj in searcher.Get().Cast<ManagementObject>())
                {
                    string manufacturer = obj["Manufacturer"] as string ?? "";
                    string model = obj["Model"] as string ?? "";

                    string[] fields = { manufacturer, model };

                    string[] markers =
                    {
                        "vmware",
                        "virtualbox",
                        "qemu",
                        "kvm",
                        "xen",
                        "oracle",
                        "innotek",
                        "virtual machine",
                        "standard pc",
                        "virtualbox",
                    };

                    foreach (string field in fields)
                    {
                        if (string.IsNullOrEmpty(field))
                            continue;
                        foreach (string marker in markers)
                        {
                            if (field.Contains(marker, StringComparison.OrdinalIgnoreCase))
                                return true;
                        }
                    }
                }
            }
            catch { }
            return false;
        }
    }
}
