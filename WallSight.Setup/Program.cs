using Spectre.Console;

namespace WallSight.Setup
{
    class Program
    {
        static void Main()
        {
            AnsiConsole.MarkupLine("[green]Установка WallSight...[/]");

            AnsiConsole.Progress()
                .Columns(new ProgressColumn[]
                {
                    new TaskDescriptionColumn(),
                    new ProgressBarColumn(),
                    new PercentageColumn(),
                })
                .Start(ctx =>
                {
                    var task = ctx.AddTask("[yellow]Установка файлов[/]");
                    for (int i = 0; i <= 100; i += 5)
                    {
                        task.Increment(5);
                        Thread.Sleep(100);
                    }
                });

            AnsiConsole.MarkupLine("[green]Установка завершена![/]");
            Console.ReadKey();
        }
    }
}