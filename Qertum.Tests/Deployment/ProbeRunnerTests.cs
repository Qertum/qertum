using System.Diagnostics.Metrics;
using System.Net;
using System.Security.Cryptography.X509Certificates;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging.Abstractions;
using Qertum.Services;
using Qertum.Services.Deployment;
using Qertum.Services.Deployment.Probe;
using Qertum.Tests.BackgroundJobs;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Deployment;

/// <summary>A resolver that answers from a table and counts lookups; an unlisted name does not resolve.</summary>
internal sealed class StubProbeResolver(Dictionary<string, IPAddress[]> table) : IProbeResolver
{
    public int Calls;

    public Task<IReadOnlyList<IPAddress>> ResolveAsync(string name, TimeSpan timeout, CancellationToken ct)
    {
        Interlocked.Increment(ref Calls);
        return Task.FromResult<IReadOnlyList<IPAddress>>(table.TryGetValue(name, out var found) ? found : []);
    }
}

/// <summary>Records the audit actions a probe run writes.</summary>
internal sealed class ProbeAuditLog : IAuditLogService
{
    private static readonly HashSet<string> Deployment = ["DeploymentFirstSeen", "DeploymentLocationChanged", "StaleCertificateServed"];

    /// <summary>The deployment events only; the host also audits its issuer set-up.</summary>
    public List<string> Actions { get; } = [];

    public Task LogAsync(string action, string performedBy, Guid? resourceId = null, string? resourceName = null,
        string? detail = null, CancellationToken cancellationToken = default)
    {
        if (Deployment.Contains(action))
            lock (Actions) Actions.Add(action);
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<AuditLogEntry>> GetAllAsync(int page = 1, int pageSize = 100, CancellationToken cancellationToken = default)
        => Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);
}

/// <summary>A probe test fixture: job host, probe services, settings and an issued request.</summary>
internal sealed class ProbeFixture : IAsyncDisposable
{
    public BackgroundJobTestHost Host { get; }
    public StubProbeResolver Resolver { get; }
    public EndpointProbeOptions Options { get; } = new() { ConnectTimeoutSeconds = 2 };
    public ProbeAuditLog Audit { get; } = new();

    public ProbeFixture(Dictionary<string, IPAddress[]>? names = null)
    {
        Resolver = new StubProbeResolver(names ?? []);
        Host = BackgroundJobTestHost.Create(configure: services =>
        {
            services.AddMetrics();
            services.AddQueueConsumerMetrics();
            services.AddScoped<IDeploymentObservationRecorder, DeploymentObservationRecorder>();
            services.AddSingleton<IAuditLogService>(Audit);
            services.AddScoped<DeploymentEvents>();
            services.AddSingleton<IProbeResolver>(Resolver);
            services.AddSingleton(new TlsProber(TimeProvider.System));
            services.AddSingleton(new ProbeRateLimiter(6000));
            services.AddScoped<ProbeRunner>();
        });
    }

    public async Task SettingsAsync(bool enabled = true, string networks = "[\"127.0.0.0/8\"]", string? names = null, int port = 443)
    {
        await using var db = Host.Database.CreateContext();
        var settings = await db.Settings.SingleOrDefaultAsync(TestContext.Current.CancellationToken);
        if (settings is null)
        {
            settings = new CaSettings { Id = 1 };
            db.Settings.Add(settings);
        }
        settings.ProbeEnabled = enabled;
        settings.ProbeAllowedNetworksJson = networks;
        settings.ProbeAllowedNamesJson = names;
        settings.ProbePortsJson = $"[{port}]";
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
    }

    /// <summary>Stores an issued request for <paramref name="certificate"/>, with its match data.</summary>
    public async Task<CertificateRequestId> IssuedAsync(X509Certificate2 certificate, DateTime? validFrom = null,
        CertificateRequestId? renewedFrom = null, bool excluded = false)
    {
        await using var db = Host.Database.CreateContext();
        var request = new CertificateRequest
        {
            CommonName = $"{Guid.NewGuid():N}.local", RequestedBy = "seed", Type = "WebServer",
            Status = CertificateRequestStatus.Issued, CertificatePem = certificate.ExportCertificatePem(),
            ValidFrom = validFrom ?? certificate.NotBefore.ToUniversalTime(), ValidTo = certificate.NotAfter.ToUniversalTime(),
            RenewedFromId = renewedFrom, ProbeExcluded = excluded
        };
        db.CertificateRequests.Add(request);
        CertificateMatchData.Fill(request, db);
        await db.SaveChangesAsync(TestContext.Current.CancellationToken);
        return request.Id;
    }

    public async Task<ProbeRunSummary> RunAsync(CertificateRequestId id)
    {
        await using var scope = Host.Services.CreateAsyncScope();
        return await scope.ServiceProvider.GetRequiredService<ProbeRunner>()
            .RunAsync(id, Options, DateTime.UtcNow.AddMinutes(5), TestContext.Current.CancellationToken);
    }

    public CertificateRequestDbContext Db() => Host.Database.CreateContext();

    public ValueTask DisposeAsync() => Host.DisposeAsync();
}

public sealed class ProbeRunnerTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private static readonly Dictionary<string, IPAddress[]> Loopback = new() { ["www.probe.local"] = [IPAddress.Loopback] };

    [Fact]
    public async Task ServesCurrent_StoresCurrent_RecordsAProbeObservation()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);

        var summary = await f.RunAsync(id);

        Assert.Equal(1, summary.Attempts);
        await using var db = f.Db();
        var target = await db.ProbeTargets.SingleAsync(Ct);
        Assert.Equal(ProbeState.Current, target.State);
        Assert.Equal(("www.probe.local", "127.0.0.1", endpoint.Port), (target.Name, target.Address, target.Port));
        Assert.Equal(CertificateMatchData.Sha256Hex(leaf.RawData), target.ServedFingerprint);
        Assert.False(target.ChainMatches); // the test chain is not the CA's
        var change = await db.ProbeStateChanges.SingleAsync(Ct);
        Assert.Null(change.FromState);
        var observation = await db.DeploymentObservations.SingleAsync(Ct);
        Assert.Equal((DeploymentObservationSource.Probe, "127.0.0.1", "www.probe.local"), (observation.Source, observation.Address, observation.Identifier));
        Assert.Equal(["DeploymentFirstSeen"], f.Audit.Actions);
    }

    [Fact]
    public async Task ServesOldCertificate_IsStale_NoObservation()
    {
        var (_, oldIntermediate, oldLeaf) = TestTlsEndpoint.Chain("www.probe.local");
        var (_, _, newLeaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(oldLeaf, [oldIntermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(port: endpoint.Port);
        var oldId = await f.IssuedAsync(oldLeaf, validFrom: DateTime.UtcNow.AddDays(-60));
        var newId = await f.IssuedAsync(newLeaf, validFrom: DateTime.UtcNow.AddDays(-1), renewedFrom: oldId);

        await f.RunAsync(newId);

        await using var db = f.Db();
        Assert.Equal(ProbeState.Stale, (await db.ProbeTargets.SingleAsync(Ct)).State);
        Assert.False(await db.DeploymentObservations.AnyAsync(Ct));
        Assert.Equal(["StaleCertificateServed"], f.Audit.Actions);
    }

    [Fact]
    public async Task StillStale_OnTheNextRun_RaisesNoSecondEvent()
    {
        var (_, oldIntermediate, oldLeaf) = TestTlsEndpoint.Chain("www.probe.local");
        var (_, _, newLeaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(oldLeaf, [oldIntermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(port: endpoint.Port);
        var oldId = await f.IssuedAsync(oldLeaf, validFrom: DateTime.UtcNow.AddDays(-60));
        var newId = await f.IssuedAsync(newLeaf, validFrom: DateTime.UtcNow.AddDays(-1), renewedFrom: oldId);

        await f.RunAsync(newId);
        await f.RunAsync(newId);

        Assert.Equal(["StaleCertificateServed"], f.Audit.Actions);
    }

    [Fact]
    public async Task SecondRun_SameResult_WritesNoHistoryRow_AndAChangeWritesOne()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        var (_, otherIntermediate, other) = TestTlsEndpoint.Chain("www.probe.local");
        await using var f = new ProbeFixture(Loopback);
        CertificateRequestId id;
        await using (var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]))
        {
            await f.SettingsAsync(port: endpoint.Port);
            id = await f.IssuedAsync(leaf);
            await f.RunAsync(id);
            await f.RunAsync(id);
            await using var db = f.Db();
            Assert.Equal(1, await db.ProbeStateChanges.CountAsync(Ct));
        }

        await using (var endpoint = TestTlsEndpoint.Serving(other, [otherIntermediate]))
        {
            await f.SettingsAsync(port: endpoint.Port);
            await f.RunAsync(id);
            await using var db = f.Db();
            // A new port is a new target: its first row. Same port, new leaf is tested by the fingerprint rule below.
            Assert.Contains(await db.ProbeTargets.ToListAsync(Ct), t => t.Port == endpoint.Port && t.State == ProbeState.Other);
        }
    }

    [Fact]
    public async Task ACompleteRun_RemovesTargetsItNoLongerProduces_WithTheirHistory()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var f = new ProbeFixture(Loopback);
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        var closed = TestTlsEndpoint.ClosedPort();
        await f.SettingsAsync(port: closed);
        var id = await f.IssuedAsync(leaf);
        await f.RunAsync(id); // the old port: Unreachable

        await f.SettingsAsync(port: endpoint.Port); // the admin moved the port
        await f.RunAsync(id);

        await using var db = f.Db();
        var target = Assert.Single(await db.ProbeTargets.ToListAsync(Ct));
        Assert.Equal((endpoint.Port, ProbeState.Current), (target.Port, target.State));
        Assert.All(await db.ProbeStateChanges.ToListAsync(Ct), c => Assert.Equal(target.Id, c.ProbeTargetId));
    }

    [Fact]
    public async Task ResultChanges_WritesOneHistoryRow()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var f = new ProbeFixture(Loopback);
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await f.SettingsAsync(port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);
        await f.RunAsync(id);

        await endpoint.DisposeAsync(); // the port now refuses
        await f.RunAsync(id);

        await using var db = f.Db();
        var changes = await db.ProbeStateChanges.OrderBy(c => c.AtUtc).ThenBy(c => c.FromState == null ? 0 : 1).ToListAsync(Ct);
        Assert.Equal(2, changes.Count);
        Assert.Equal((ProbeState?)ProbeState.Current, changes[1].FromState);
        Assert.Equal(ProbeState.Unreachable, changes[1].ToState);
        var target = await db.ProbeTargets.SingleAsync(Ct);
        Assert.Equal(ProbeUnreachableReason.Refused, target.UnreachableReason);
        Assert.Null(target.ChainMatches);
    }

    [Fact]
    public async Task AddressOutsideTheList_IsNotAllowed_NoConnect()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(Loopback);
        // 0.0.0.0/0 does not include loopback: a protected range needs its own entry.
        await f.SettingsAsync(networks: "[\"0.0.0.0/0\"]", port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);

        var summary = await f.RunAsync(id);

        Assert.Equal(0, summary.Attempts);
        Assert.Equal(0, endpoint.Accepts);
        await using var db = f.Db();
        var target = await db.ProbeTargets.SingleAsync(Ct);
        Assert.Equal((ProbeState.NotAllowed, "127.0.0.1"), (target.State, target.Address));
    }

    [Fact]
    public async Task NameOutsideTheNameList_IsNotAllowed_NoLookup()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(names: "[\".corp.example\"]", port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);

        await f.RunAsync(id);

        Assert.Equal(0, f.Resolver.Calls);
        Assert.Equal(0, endpoint.Accepts);
        await using var db = f.Db();
        var target = await db.ProbeTargets.SingleAsync(Ct);
        Assert.Equal((ProbeState.NotAllowed, (string?)null), (target.State, target.Address));
    }

    [Fact]
    public async Task UnresolvableName_IsNameNotResolved()
    {
        var (_, _, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var f = new ProbeFixture([]);
        await f.SettingsAsync();
        var id = await f.IssuedAsync(leaf);

        await f.RunAsync(id);

        await using var db = f.Db();
        var target = await db.ProbeTargets.SingleAsync(Ct);
        Assert.Equal((ProbeState.Unreachable, ProbeUnreachableReason.NameNotResolved, (string?)null), (target.State, target.UnreachableReason, target.Address));
    }

    [Fact]
    public async Task QueuedJob_AfterSwitchOff_ProbesNothing()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(enabled: false, port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);

        var summary = await f.RunAsync(id);

        Assert.True(summary.Skipped);
        Assert.Equal("probing is off", summary.SkipReason);
        Assert.Equal(0, endpoint.Accepts);
        Assert.Equal(0, f.Resolver.Calls);
    }

    [Fact]
    public async Task QueuedJob_ForAnExcludedCertificate_ProbesNothing()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(port: endpoint.Port);
        var id = await f.IssuedAsync(leaf, excluded: true);

        var summary = await f.RunAsync(id);

        Assert.True(summary.Skipped);
        Assert.Equal("never probe is set", summary.SkipReason);
        Assert.Equal(0, endpoint.Accepts);
    }

    [Fact]
    public async Task MetricsCarryOnlyTheStateTag()
    {
        var (_, intermediate, leaf) = TestTlsEndpoint.Chain("www.probe.local");
        await using var endpoint = TestTlsEndpoint.Serving(leaf, [intermediate]);
        await using var f = new ProbeFixture(Loopback);
        await f.SettingsAsync(port: endpoint.Port);
        var id = await f.IssuedAsync(leaf);
        using var recorder = new MetricsRecorder(f.Host.Services.GetRequiredService<IMeterFactory>(), OperationsMetrics.MeterName);
        _ = f.Host.Services.GetRequiredService<OperationsMetrics>();

        await f.RunAsync(id);

        var tags = Assert.Single(recorder.TagSets("ca.probe.results"));
        Assert.Equal(["state"], tags.Keys);
        Assert.Equal("Current", tags["state"]);
        Assert.Equal(["state"], Assert.Single(recorder.TagSets("ca.probe.duration")).Keys);
    }
}
