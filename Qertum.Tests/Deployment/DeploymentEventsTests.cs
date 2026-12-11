using System.Net;
using Microsoft.Extensions.Time.Testing;
using Qertum.Services;
using Qertum.Services.Deployment;

namespace Qertum.Tests.Deployment;

/// <summary>Lifecycle events raised from deployment evidence: first seen, location changed, stale served.</summary>
public sealed class DeploymentEventsTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly SharedInMemoryDatabase database = SharedInMemoryDatabase.Create(createSchema: true);
    private readonly FakeTimeProvider clock = new(new DateTimeOffset(2026, 12, 9, 10, 0, 0, TimeSpan.Zero));
    private readonly RecordingAudit audit = new();

    private sealed class RecordingAudit : IAuditLogService
    {
        public List<(string Action, string Actor, Guid? Id, string? Name, string? Detail)> Entries { get; } = [];

        public Task LogAsync(string action, string performedBy, Guid? resourceId = null, string? resourceName = null,
            string? detail = null, CancellationToken cancellationToken = default)
        {
            Entries.Add((action, performedBy, resourceId, resourceName, detail));
            return Task.CompletedTask;
        }

        public Task<IReadOnlyList<AuditLogEntry>> GetAllAsync(int page = 1, int pageSize = 100, CancellationToken cancellationToken = default)
            => Task.FromResult<IReadOnlyList<AuditLogEntry>>([]);
    }

    private async Task<CertificateRequestId> RequestAsync()
    {
        await using var db = database.CreateContext();
        var request = new CertificateRequest { CommonName = "www.contoso.local", RequestedBy = "alice", Status = CertificateRequestStatus.Issued };
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync(Ct);
        return request.Id;
    }

    private async Task EvidenceAsync(CertificateRequestId id, DeploymentObservationSource source, string address, string name = "www.contoso.local")
    {
        await using var db = database.CreateContext();
        var events = new DeploymentEvents(db, new DeploymentObservationRecorder(db, clock), audit);
        await events.RecordEvidenceAsync(id, source, IPAddress.Parse(address), name, Ct);
    }

    private async Task OtherAsync(CertificateRequestId id, DeploymentObservationSource source, string address)
    {
        await using var db = database.CreateContext();
        await new DeploymentObservationRecorder(db, clock).RecordAsync(id, source, IPAddress.Parse(address), null, Ct);
    }

    [Fact]
    public async Task FirstEvidence_RaisesFirstSeen_WithTheNameAndNeverTheAddress()
    {
        var id = await RequestAsync();

        await EvidenceAsync(id, DeploymentObservationSource.Probe, "10.0.0.5");

        var entry = Assert.Single(audit.Entries);
        Assert.Equal(("DeploymentFirstSeen", DeploymentEvents.Actor, (Guid?)(Guid)id, "www.contoso.local"),
            (entry.Action, entry.Actor, entry.Id, entry.Name));
        Assert.Contains("www.contoso.local", entry.Detail);
        Assert.Contains("probe", entry.Detail);
        Assert.DoesNotContain("10.0.0.5", entry.Detail);
    }

    [Fact]
    public async Task IssuanceAddressesAndDownloads_AreNotEvidence_SoTheFirstProbeIsStillFirstSeen()
    {
        var id = await RequestAsync();
        await OtherAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5");
        await OtherAsync(id, DeploymentObservationSource.AcmeValidation, "10.0.0.6");

        await EvidenceAsync(id, DeploymentObservationSource.Acknowledgement, "10.0.0.5");

        Assert.Equal("DeploymentFirstSeen", Assert.Single(audit.Entries).Action);
        Assert.Contains("reported", audit.Entries[0].Detail);
    }

    [Fact]
    public async Task EvidenceAtANewAddress_RaisesLocationChanged_TheSameAddressRaisesNothing()
    {
        var id = await RequestAsync();
        await EvidenceAsync(id, DeploymentObservationSource.Probe, "10.0.0.5");

        await EvidenceAsync(id, DeploymentObservationSource.Probe, "10.0.0.5");              // a repeat sighting
        await EvidenceAsync(id, DeploymentObservationSource.Acknowledgement, "10.0.0.5");    // same place, other source
        await EvidenceAsync(id, DeploymentObservationSource.Probe, "10.0.0.5", "api.contoso.local"); // same place, other name
        Assert.Single(audit.Entries);

        await EvidenceAsync(id, DeploymentObservationSource.Probe, "::ffff:10.0.0.9");

        Assert.Equal(["DeploymentFirstSeen", "DeploymentLocationChanged"], audit.Entries.Select(e => e.Action));
        Assert.DoesNotContain("10.0.0.9", audit.Entries[1].Detail);
    }

    [Fact]
    public async Task AnAddressInsideASite_NamesTheSite()
    {
        var id = await RequestAsync();
        await using (var db = database.CreateContext())
        {
            var site = new Site { Name = "Tampere office", Latitude = 61.5, Longitude = 23.8 };
            db.Sites.Add(site);
            db.SiteRanges.Add(new SiteRange { SiteId = site.Id, Network = "10.20.0.0/16" });
            await db.SaveChangesAsync(Ct);
        }

        await EvidenceAsync(id, DeploymentObservationSource.Probe, "10.20.1.5");

        Assert.Contains("site Tampere office", Assert.Single(audit.Entries).Detail);
    }

    [Fact]
    public async Task OnlyProbeAndAcknowledgement_AreAccepted()
    {
        var id = await RequestAsync();
        await Assert.ThrowsAsync<ArgumentException>(() => EvidenceAsync(id, DeploymentObservationSource.EstPeer, "10.0.0.5"));
    }

    [Fact]
    public async Task StaleServed_IsAuditedWithNameAndPort()
    {
        var id = await RequestAsync();
        await using var db = database.CreateContext();

        await new DeploymentEvents(db, new DeploymentObservationRecorder(db, clock), audit)
            .StaleServedAsync(id, "www.contoso.local", 8443, Ct);

        var entry = Assert.Single(audit.Entries);
        Assert.Equal(("StaleCertificateServed", (Guid?)(Guid)id, "www.contoso.local"), (entry.Action, entry.Id, entry.Name));
        Assert.Contains("www.contoso.local:8443", entry.Detail);
    }
}
