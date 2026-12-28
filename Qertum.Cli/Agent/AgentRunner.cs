using System.Collections.Concurrent;
using System.Globalization;
using System.Text.Json;
using Qertum.Services;

namespace Qertum.Cli.Agent;

/// <summary>The agent: checks its targets on a schedule and reports what it finds, queueing while Qertum cannot be reached.</summary>
internal sealed class AgentRunner(AgentConfig config, AgentStateStore store, AgentReporter reporter, TimeProvider clock, TextWriter log)
{
    private const int Concurrency = 8;
    private readonly AgentChecks _checks = new(config, clock);
    private AgentState _state = new();
    private int _failures;

    public AgentState State => _state;

    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    /// <summary>Loads what an earlier run left: reports still to be delivered and the last results.</summary>
    public void Resume()
    {
        try
        {
            _state = store.Load() ?? new AgentState();
        }
        catch (JsonException)
        {
            Log("warning: the state file is damaged and was replaced; reports waiting in it are lost");
        }
    }

    /// <summary>Runs until cancelled. A failed delivery is retried after 1, 2, 4 … minutes, at most one interval.</summary>
    public async Task RunAsync(CancellationToken ct)
    {
        var interval = TimeSpan.FromMinutes(config.IntervalMinutes);
        // A restart does not start a new round of checks before the interval has passed.
        var nextCheck = _state.LastCheckUtc is { } last && last <= Now ? last + interval : Now;
        Log($"started: {config.Targets.Count} targets, every {config.IntervalMinutes} minutes, {_state.Queue.Count} reports waiting");
        while (true)
        {
            if (Now >= nextCheck)
            {
                await CheckAsync(ct);
                nextCheck = Now + interval;
            }
            await DeliverAsync(ct);

            var wait = nextCheck - Now;
            if (_state.Queue.Count > 0 && RetryDelay(_failures, interval) is var retry && retry < wait) wait = retry;
            if (wait > TimeSpan.Zero) await Task.Delay(wait, clock, ct);
        }
    }

    /// <summary>Doubles from one minute up to the interval, with up to 20 % added so many agents do not return at once.</summary>
    internal static TimeSpan RetryDelay(int failures, TimeSpan interval)
    {
        var minutes = Math.Min(Math.Pow(2, Math.Clamp(failures - 1, 0, 12)), interval.TotalMinutes);
        return TimeSpan.FromMinutes(minutes * (1 + Random.Shared.NextDouble() / 5));
    }

    /// <summary>Looks at every target once and queues what it finds.</summary>
    public async Task CheckAsync(CancellationToken ct)
    {
        var results = new ConcurrentDictionary<int, (IReadOnlyList<Sighting> Found, string? Error)>();
        await Parallel.ForEachAsync(Enumerable.Range(0, config.Targets.Count),
            new ParallelOptions { MaxDegreeOfParallelism = Concurrency, CancellationToken = ct }, async (i, token) =>
            {
                try
                {
                    results[i] = (await _checks.CheckAsync(config.Targets[i], token), null);
                }
                catch (AgentCheckException ex)
                {
                    results[i] = ([], ex.Message);
                }
            });

        var previous = _state.Targets.GroupBy(t => t.Target).ToDictionary(g => g.Key, g => g.First());
        _state.Targets = [];
        for (var i = 0; i < config.Targets.Count; i++)
        {
            var (label, (found, error)) = (config.Targets[i].Label, results[i]);
            var before = previous.GetValueOrDefault(label);
            if (error is not null && error != before?.Error) Log($"warning: {label}: {error}");
            if (error is null && before?.Error is not null) Log($"{label}: reachable again");
            var fingerprint = found.Count > 0 ? found[0].Fingerprint : null;
            // Until Qertum answers, the state of the same certificate is the one it had.
            _state.Targets.Add(new TargetResult(label, Now, error, fingerprint, fingerprint is not null && fingerprint == before?.Fingerprint ? before.State : null));
            foreach (var sighting in found) _state.Enqueue(sighting);
        }
        _state.LastCheckUtc = Now;
        store.Save(_state);
    }

    /// <summary>Sends the queue, oldest first, until it is empty or a delivery fails. True when it is empty.</summary>
    public async Task<bool> DeliverAsync(CancellationToken ct)
    {
        var sent = 0;
        while (_state.Queue.Count > 0)
        {
            var sighting = _state.Queue[0];
            try
            {
                Record(sighting, await reporter.SendAsync(sighting, ct));
                if (reporter.ExcessPermissions is { } excess)
                    Log($"warning: the agent's client has more than deployments.report ({string.Join(", ", excess)}); an agent only needs reporting: give it a reporting-only client");
                sent++;
            }
            catch (ApiProblemException ex)
            {
                Log($"error: {sighting.Target}: Qertum refused the report and it was dropped: {ex.Message}");
            }
            catch (AgentDeliveryException ex)
            {
                _failures++;
                if (_state.DeliveryError != ex.Message) Log($"error: {ex.Message}; {_state.Queue.Count} reports waiting");
                _state.DeliveryError = ex.Message;
                store.Save(_state);
                return false;
            }

            // Saved after every report, so a restart does not send it again.
            _state.Queue.RemoveAt(0);
            _state.LastReportUtc = Now;
            if (_state.Queue.Count == 0)
            {
                if (_state.Discarded > 0) Log($"warning: {_state.Discarded} reports were discarded while Qertum could not be reached");
                if (_state.DeliveryError is not null) Log("reports are delivered again");
                (_state.DeliveryError, _state.Discarded, _failures) = (null, 0, 0);
            }
            store.Save(_state);
        }
        if (sent > 0) Log($"{sent} reports delivered");
        return true;
    }

    private void Record(Sighting sighting, DeploymentReportState state)
    {
        var at = _state.Targets.FindIndex(t => t.Target == sighting.Target && t.Fingerprint == sighting.Fingerprint);
        if (at < 0 || _state.Targets[at].State == state) return;
        _state.Targets[at] = _state.Targets[at] with { State = state };
        Log(state switch
        {
            DeploymentReportState.RenewalAvailable => $"warning: {sighting.Target}: a newer certificate has been issued and is not installed",
            DeploymentReportState.Unknown => $"{sighting.Target}: Qertum did not issue this certificate",
            _ => $"{sighting.Target}: current"
        });
    }

    private void Log(string message) =>
        log.WriteLine(string.Create(CultureInfo.InvariantCulture, $"{Now:yyyy-MM-ddTHH:mm:ssZ} {message}"));
}
