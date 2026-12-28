using System.Runtime.Versioning;
using System.ServiceProcess;
using Qertum.Cli.Commands;

namespace Qertum.Cli.Agent;

/// <summary><c>qca agent --service</c>: the agent under the Windows service manager. A service has no console, so the log is a file.</summary>
[SupportedOSPlatform("windows")]
internal sealed class AgentWindowsService : ServiceBase
{
    private const long MaxLogBytes = 5 * 1024 * 1024;
    private readonly string? _configPath;
    private readonly CancellationTokenSource _stop = new();
    private Task _run = Task.CompletedTask;

    private AgentWindowsService(string? configPath)
    {
        _configPath = configPath;
        ServiceName = "QertumAgent";
        CanShutdown = true;
    }

    public static int Run(string? configPath)
    {
        using var service = new AgentWindowsService(configPath);
        ServiceBase.Run(service);
        return service.ExitCode;
    }

    protected override void OnStart(string[] args) => _run = Task.Run(RunAsync);

    private async Task RunAsync()
    {
        var exit = 1;
        try
        {
            using var log = OpenLog();
            exit = await AgentCommands.RunAsync(_configPath, once: false, log, log, _stop.Token);
        }
        finally
        {
            if (!_stop.IsCancellationRequested)
            {
                // Ended by itself: the service manager restarts it when recovery is set up.
                ExitCode = Math.Max(exit, 1);
                _ = Task.Run(Stop);   // Stop waits for this task
            }
        }
    }

    private TextWriter OpenLog()
    {
        string directory;
        try
        {
            directory = AgentConfig.Load(_configPath ?? AgentConfig.DefaultPath).StateDirectory!;
        }
        catch (AgentConfigException)
        {
            directory = AgentConfig.DefaultStateDirectory;   // the run fails with the reason, which has to be readable somewhere
        }
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, "agent.log");
        if (File.Exists(path) && new FileInfo(path).Length > MaxLogBytes) File.Move(path, path + ".1", overwrite: true);
        var stream = new FileStream(path, FileMode.Append, FileAccess.Write, FileShare.ReadWrite | FileShare.Delete);
        return TextWriter.Synchronized(new StreamWriter(stream) { AutoFlush = true });
    }

    protected override void OnStop()
    {
        _stop.Cancel();
        _run.Wait(TimeSpan.FromSeconds(20));
    }

    protected override void OnShutdown() => OnStop();

    protected override void Dispose(bool disposing)
    {
        if (disposing) _stop.Dispose();
        base.Dispose(disposing);
    }
}
