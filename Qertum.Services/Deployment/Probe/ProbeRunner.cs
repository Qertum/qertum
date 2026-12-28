using System.Collections.Concurrent;
using System.Net;
using System.Security.Cryptography;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;
using Qertum.Services.Issuers;

namespace Qertum.Services.Deployment.Probe;

/// <summary>What one probe run did: connection attempts made, state changes written, or why it did nothing.</summary>
public sealed record ProbeRunSummary(int Attempts, int Changes, bool Skipped, string? SkipReason)
{
    /// <inheritdoc />
    public override string ToString() => Skipped
        ? $"skipped: {SkipReason}"
        : string.Create(System.Globalization.CultureInfo.InvariantCulture, $"attempts={Attempts}, changes={Changes}");
}

/// <summary>
/// Probes one certificate request's endpoints: re-reads the settings and the request (a switch turned off or a
/// never-probe set since queueing stops it), resolves each allowed name, evaluates every address before connecting,
/// probes the allowed ones, and stores the current state per (name, address, port) with a history row per change.
/// Logs carry the request id and counts, never a name or address.
/// </summary>
public sealed class ProbeRunner(
    CertificateRequestDbContext db,
    TlsProber prober,
    IProbeResolver resolver,
    DeploymentEvents events,
    IIssuerRegistry issuers,
    OperationsMetrics metrics,
    ProbeRateLimiter limiter,
    TimeProvider timeProvider,
    ILogger<ProbeRunner> logger)
{
    private sealed record Outcome(string Name, IPAddress? Address, int Port, ProbeState State,
        ProbeUnreachableReason? Reason, ServedCertificate? Served, bool? ChainMatches, bool ServedByQertum = false);

    /// <summary>Runs one probe of request <paramref name="id"/>; stops starting connections at <paramref name="deadlineUtc"/>.</summary>
    public async Task<ProbeRunSummary> RunAsync(CertificateRequestId id, EndpointProbeOptions options, DateTime deadlineUtc, CancellationToken ct)
    {
        var settings = await db.Settings.AsNoTracking().SingleOrDefaultAsync(ct);
        if (settings is not { ProbeEnabled: true })
            return new ProbeRunSummary(0, 0, true, "probing is off");

        // Projected: the private-key columns are never read.
        var request = await db.CertificateRequests.AsNoTracking().Where(r => r.Id == id)
            .Select(r => new CertificateRequest
            {
                Id = r.Id, CommonName = r.CommonName, RequestedBy = r.RequestedBy, Status = r.Status,
                CertificatePem = r.CertificatePem, ValidFrom = r.ValidFrom, ValidTo = r.ValidTo, RevokedAtUtc = r.RevokedAtUtc, IssuerId = r.IssuerId,
                LeafSha256 = r.LeafSha256, PqcLeafSha256 = r.PqcLeafSha256, ProbeExcluded = r.ProbeExcluded
            }).SingleOrDefaultAsync(ct);
        if (request is null)
            return new ProbeRunSummary(0, 0, true, "no such request");

        var now = timeProvider.GetUtcNow().UtcDateTime;
        var probedNames = EndedCertificates.IsFollowedUp(request, now) ? await EndedCertificates.ProbedNamesAsync(db, ct) : null;
        var decision = ProbeEligibility.Evaluate(request, now, probedNames);
        if (!decision.Probeable)
            return new ProbeRunSummary(0, 0, true, decision.Reason);

        var rules = ProbeSettings.Read(settings);
        var timeout = TimeSpan.FromSeconds(options.ConnectTimeoutSeconds);
        var outcomes = new ConcurrentBag<Outcome>();
        var work = new List<(string Name, IPAddress Address, int Port, string? Sni)>();

        foreach (var name in decision.Names)
        {
            var isIp = IPAddress.TryParse(name, out var literal);
            if (!isIp && !ProbeSettings.NameAllowed(name, rules.NameSuffixes))
            {
                // Outside the name list: not even looked up.
                foreach (var port in rules.Ports)
                    outcomes.Add(new Outcome(name, null, port, ProbeState.NotAllowed, null, null, null));
                continue;
            }

            var addresses = isIp ? [literal!] : await resolver.ResolveAsync(name, timeout, ct);
            if (addresses.Count == 0)
            {
                foreach (var port in rules.Ports)
                    outcomes.Add(new Outcome(name, null, port, ProbeState.Unreachable, ProbeUnreachableReason.NameNotResolved, null, null));
                continue;
            }

            foreach (var address in addresses.Select(DestinationAddressRules.Normalize).Distinct())
            foreach (var port in rules.Ports)
            {
                // Decided on the exact address the socket will use, before any packet is sent.
                if (DestinationAddressRules.Evaluate(address, rules.Networks) != DestinationDecision.Allowed)
                    outcomes.Add(new Outcome(name, address, port, ProbeState.NotAllowed, null, null, null));
                else
                    work.Add((name, address, port, isIp ? null : name));
            }
        }

        var known = await KnownLeavesAsync(decision.Names, ct);
        var published = await PublishedChainsAsync(request, ct);
        var attempts = 0;
        var cutShort = 0;
        using var gate = new SemaphoreSlim(options.MaxConcurrency);
        await Task.WhenAll(work.Select(async item =>
        {
            await gate.WaitAsync(ct);
            try
            {
                if (timeProvider.GetUtcNow().UtcDateTime >= deadlineUtc) { Interlocked.Increment(ref cutShort); return; }
                await limiter.WaitAsync(ct);
                if (timeProvider.GetUtcNow().UtcDateTime >= deadlineUtc) { Interlocked.Increment(ref cutShort); return; }
                Interlocked.Increment(ref attempts);
                var attempt = await prober.ProbeAsync(item.Address, item.Port, item.Sni, timeout, ct);
                var outcome = attempt.Served is { } served
                    ? Classified(item, served, request, known.GetValueOrDefault(item.Name, []), published)
                    : new Outcome(item.Name, item.Address, item.Port, ProbeState.Unreachable, attempt.Failure, null, null);
                outcomes.Add(outcome);
                metrics.ProbeDuration.Record(attempt.Duration.TotalSeconds, new KeyValuePair<string, object?>("state", outcome.State.ToString()));
            }
            finally
            {
                gate.Release();
            }
        }));

        var changes = await StoreAsync(id, outcomes, complete: cutShort == 0, ct);
        foreach (var outcome in outcomes)
            metrics.ProbeResults.Add(1, new KeyValuePair<string, object?>("state", outcome.State.ToString()));
        logger.LogInformation("Probed certificate request {RequestId}: {Attempts} connections, {Results} results, {Changes} changes.",
            id.Value, attempts, outcomes.Count, changes);
        return new ProbeRunSummary(attempts, changes, false, null);
    }

    private static Outcome Classified((string Name, IPAddress Address, int Port, string? Sni) item, ServedCertificate served,
        CertificateRequest request, IReadOnlyList<KnownLeaf> known, IReadOnlyList<IReadOnlyList<string>> published)
    {
        var result = ProbeClassifier.Classify(served, request, known, published);
        return new Outcome(item.Name, item.Address, item.Port, result.State, null, served, result.ChainMatches, result.ServedByQertum);
    }

    private async Task<Dictionary<string, IReadOnlyList<KnownLeaf>>> KnownLeavesAsync(IReadOnlyList<string> names, CancellationToken ct)
    {
        var rows = await (from n in db.CertificateNames.AsNoTracking()
                          where names.Contains(n.Name)
                          join r in db.CertificateRequests.AsNoTracking() on n.CertificateRequestId equals r.Id
                          where r.LeafSha256 != null
                          select new { n.Name, r.Id, r.LeafSha256, r.PqcLeafSha256, r.ValidFrom }).ToListAsync(ct);
        return rows
            .SelectMany(r => new[] { r.LeafSha256, r.PqcLeafSha256 }.OfType<string>()
                .Select(sha => (r.Name, Leaf: new KnownLeaf(r.Id, sha, r.ValidFrom ?? DateTime.MinValue))))
            .GroupBy(x => x.Name, StringComparer.Ordinal)
            .ToDictionary(g => g.Key, g => (IReadOnlyList<KnownLeaf>)g.Select(x => x.Leaf).ToList(), StringComparer.Ordinal);
    }

    private async Task<IReadOnlyList<IReadOnlyList<string>>> PublishedChainsAsync(CertificateRequest request, CancellationToken ct)
    {
        if (await issuers.ForRequestAsync(request, ct) is not { } issuer)
            return [];
        var chain = new List<string>();
        foreach (var pem in await issuers.ChainForAsync(issuer.Issuer.Id, ct))
        {
            if (!PemEncoding.TryFind(pem, out var fields)) return [];
            chain.Add(CertificateMatchData.Sha256Hex(Convert.FromBase64String(pem[fields.Base64Data])));
        }
        return chain.Count == 0 ? [] : [chain];
    }

    private async Task<int> StoreAsync(CertificateRequestId id, IEnumerable<Outcome> outcomes, bool complete, CancellationToken ct)
    {
        var now = timeProvider.GetUtcNow().UtcDateTime;
        var existing = await db.ProbeTargets.Where(t => t.CertificateRequestId == id).ToListAsync(ct);
        var changes = 0;
        var current = new List<Outcome>();
        var turnedStale = new List<Outcome>();
        foreach (var outcome in outcomes)
        {
            var address = outcome.Address?.ToString();
            var fingerprint = outcome.Served?.LeafSha256;
            var target = existing.FirstOrDefault(t => t.Name == outcome.Name && t.Address == address && t.Port == outcome.Port);
            ProbeState? from = null;
            var changed = true;
            if (target is null)
            {
                target = new ProbeTarget
                {
                    CertificateRequestId = id, Name = outcome.Name, Address = address, Port = outcome.Port, StateSinceUtc = now
                };
                db.ProbeTargets.Add(target);
                existing.Add(target);
            }
            else
            {
                from = target.State;
                changed = target.State != outcome.State || target.ServedFingerprint != fingerprint;
                if (changed) target.StateSinceUtc = now;
            }

            target.State = outcome.State;
            target.UnreachableReason = outcome.Reason;
            target.ServedFingerprint = fingerprint;
            target.ChainMatches = outcome.ChainMatches;
            target.ServedByQertum = outcome.ServedByQertum;
            target.LastCheckedUtc = now;
            if (changed)
            {
                db.ProbeStateChanges.Add(new ProbeStateChange
                {
                    ProbeTargetId = target.Id, FromState = from, ToState = outcome.State, ServedFingerprint = fingerprint, AtUtc = now
                });
                changes++;
            }
            if (outcome.State == ProbeState.Current && outcome.Address is not null)
                current.Add(outcome);
            if (outcome.State == ProbeState.Stale && from != ProbeState.Stale)
                turnedStale.Add(outcome);
        }
        if (complete)
        {
            // A run that reached every target is the whole picture: a target it did not produce (a port taken off the
            // list, an address the name no longer resolves to) is gone, with its history.
            var produced = outcomes.Select(o => (o.Name, Address: o.Address?.ToString(), o.Port)).ToHashSet();
            var gone = existing.Where(t => !produced.Contains((t.Name, t.Address, t.Port))).ToList();
            if (gone.Count > 0)
            {
                var goneIds = gone.Select(t => t.Id).ToList();
                db.ProbeStateChanges.RemoveRange(await db.ProbeStateChanges.Where(c => goneIds.Contains(c.ProbeTargetId)).ToListAsync(ct));
                db.ProbeTargets.RemoveRange(gone);
            }
        }
        await db.SaveChangesAsync(ct);

        foreach (var outcome in current)
            await events.RecordEvidenceAsync(id, DeploymentObservationSource.Probe, outcome.Address!, outcome.Name, ct);
        // Once per move into Stale: a target that stays stale run after run raises nothing more.
        foreach (var outcome in turnedStale.DistinctBy(o => (o.Name, o.Port)))
            await events.StaleServedAsync(id, outcome.Name, outcome.Port, ct);
        return changes;
    }
}
