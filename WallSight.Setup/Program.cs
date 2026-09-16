using Spectre.Console;

namespace WallSight.Setup
{
    class Program
    {
        static void Main()
        {
            AnsiConsole.MarkupLine("[green]Setup WallSight...[/]");

            AnsiConsole
                .Progress()
                .Columns([
                    new TaskDescriptionColumn(),
                    new ProgressBarColumn(),
                    new PercentageColumn(),
                ])
                .Start(ctx =>
                {
                    var task = ctx.AddTask("[yellow]Client patching...[/]");
                    for (int i = 0; i <= 100; i += 5)
                    {
                        task.Increment(5);
                        Thread.Sleep(100);
                    }
                });

            AnsiConsole.MarkupLine("[green]Client patched successfully![/]");
            Console.ReadKey();
        }
    }
}
