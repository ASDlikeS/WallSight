using Microsoft.Win32.TaskScheduler;

namespace WallSight.Core
{
    public static class Persistence
    {
        public static void CreateLogonTask(string taskName, string executablePath)
        {
            using TaskService taskService = new();
            TaskDefinition td = taskService.NewTask();
            td.Principal.LogonType = TaskLogonType.InteractiveToken;
            td.Principal.RunLevel = TaskRunLevel.LUA;
            td.Settings.Hidden = true;
            td.Settings.DisallowStartIfOnBatteries = false;
            td.Settings.StopIfGoingOnBatteries = false;
            td.Settings.RunOnlyIfIdle = false;

            td.Triggers.Add(new LogonTrigger());

            td.Actions.Add(new ExecAction(executablePath, "", null));

            taskService.RootFolder.RegisterTaskDefinition(
                taskName,
                td,
                TaskCreation.CreateOrUpdate,
                null,
                null,
                TaskLogonType.InteractiveToken
            );
        }
    }
}
