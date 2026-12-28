using System.Text.Json;
using System.Text.Json.Serialization;
using Qertum.Services;

namespace Qertum.Cli.Agent;

/// <summary>A certificate seen at a target, waiting to be reported or just reported.</summary>
internal sealed record Sighting(string Target, string Fingerprint, IReadOnlyList<string> CertificateNames, string Name, string Address,
    int? Port, DateTime SeenAtUtc)
{
    public bool SamePlace(Sighting other) => (Name, Address, Port) == (other.Name, other.Address, other.Port);
}

/// <summary>The latest result for one target.</summary>
internal sealed record TargetResult(string Target, DateTime CheckedUtc, string? Error, string? Fingerprint, DeploymentReportState? State);

/// <summary>What the agent remembers between runs and restarts. Holds no secret and no token.</summary>
internal sealed record AgentState
{
    /// <summary>Most reports kept while Qertum cannot be reached; the oldest go first.</summary>
    public const int MaxQueue = 5000;

    public DateTime? LastCheckUtc { get; set; }
    public DateTime? LastReportUtc { get; set; }

    /// <summary>Why the last delivery failed; null after a success.</summary>
    public string? DeliveryError { get; set; }

    /// <summary>Reports discarded because the queue was full or they were too old, since the last successful delivery.</summary>
    public int Discarded { get; set; }

    public List<TargetResult> Targets { get; set; } = [];
    public List<Sighting> Queue { get; set; } = [];

    /// <summary>
    /// Adds a sighting. The same certificate still waiting for the same place only gets the new time, so an outage does
    /// not fill the queue with repeats, while a certificate that changed meanwhile is kept as well.
    /// </summary>
    public void Enqueue(Sighting sighting)
    {
        var waiting = Queue.FindLastIndex(s => s.SamePlace(sighting));
        if (waiting >= 0 && Queue[waiting].Fingerprint == sighting.Fingerprint) Queue[waiting] = sighting;
        else Queue.Add(sighting);
        Trim(sighting.SeenAtUtc);
    }

    /// <summary>Drops what the server would refuse as too old, and the oldest above <see cref="MaxQueue"/>.</summary>
    private void Trim(DateTime now)
    {
        var before = Queue.Count;
        Queue.RemoveAll(s => s.SeenAtUtc < now.AddDays(1 - DeploymentReportRequest.MaxAgeDays));
        if (Queue.Count > MaxQueue) Queue.RemoveRange(0, Queue.Count - MaxQueue);
        Discarded += before - Queue.Count;
    }
}

/// <summary>The state file and the lock that keeps a second agent out of the same directory.</summary>
internal sealed class AgentStateStore(string directory)
{
    private string FilePath => Path.Combine(directory, "state.json");

    /// <summary>The stored state; null when there is none.</summary>
    /// <exception cref="JsonException">The file is damaged.</exception>
    public AgentState? Load() =>
        File.Exists(FilePath) ? JsonSerializer.Deserialize(File.ReadAllBytes(FilePath), AgentJsonContext.Default.AgentState) : null;

    /// <summary>Replaces the file as a whole, so a stop halfway leaves the previous one.</summary>
    public void Save(AgentState state) =>
        SecretFile.Write(FilePath, JsonSerializer.SerializeToUtf8Bytes(state, AgentJsonContext.Default.AgentState), overwrite: true);

    /// <summary>Creates the directory (owner only) and takes the lock; null when another agent holds it.</summary>
    public IDisposable? TryLock()
    {
        if (OperatingSystem.IsWindows()) Directory.CreateDirectory(directory);
        else Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
        try
        {
            return new FileStream(Path.Combine(directory, "agent.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        }
        catch (IOException)
        {
            return null;
        }
    }
}

/// <summary><c>qca agent status</c>: how the agent on this machine is doing.</summary>
internal sealed record AgentStatus(bool Healthy, IReadOnlyList<string> Problems, DateTime? LastCheckUtc, DateTime? LastReportUtc,
    int WaitingReports, int DiscardedReports, IReadOnlyList<TargetResult> Targets)
{
    /// <summary>Judges <paramref name="state"/>: unhealthy when checks stopped, reports cannot be delivered, or a target failed.</summary>
    public static AgentStatus From(AgentState? state, int intervalMinutes, DateTime now)
    {
        if (state is null) return new AgentStatus(false, ["the agent has not run yet"], null, null, 0, 0, []);
        var problems = new List<string>();
        if (state.LastCheckUtc is not { } last || last < now.AddMinutes(-2.0 * intervalMinutes))
            problems.Add("the last check is older than two intervals: the agent is not running");
        if (state.DeliveryError is { } error) problems.Add($"reports are not delivered: {error}");
        problems.AddRange(state.Targets.Where(t => t.Error is not null).Select(t => $"{t.Target}: {t.Error}"));
        problems.AddRange(state.Targets.Where(t => t.State == DeploymentReportState.RenewalAvailable)
            .Select(t => $"{t.Target}: a newer certificate has been issued and is not installed"));
        return new AgentStatus(problems.Count == 0, problems, state.LastCheckUtc, state.LastReportUtc, state.Queue.Count, state.Discarded, state.Targets);
    }
}
