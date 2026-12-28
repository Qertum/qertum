using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Time.Testing;
using Qertum.Services;
using Qertum.Services.Acme;
using Qertum.Services.DataSubjects;
using Qertum.Services.Est;
using Qertum.Services.Lifecycle;

namespace Qertum.Tests.DataSubjects;

/// <summary>Data-subject export and erase over every CA store that holds personal data.</summary>
public sealed class DataSubjectServiceTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private readonly SharedInMemoryDatabase database = SharedInMemoryDatabase.Create(createSchema: true);
    private readonly FakeTimeProvider clock = new(new DateTimeOffset(2026, 12, 9, 12, 0, 0, TimeSpan.Zero));
    private DateTime Now => clock.GetUtcNow().UtcDateTime;

    private const string Email = "Alice@Contoso.example";
    private const string Name = "alice";
    private const string Subject = "sub-alice";

    private async Task<DataSubjectReport> ExportAsync(DataSubjectQuery query)
    {
        await using var db = database.CreateContext();
        return await new DataSubjectService(db, clock).ExportAsync(query, Ct);
    }

    private async Task<IReadOnlyDictionary<string, int>> EraseAsync(DataSubjectQuery query)
    {
        await using var db = database.CreateContext();
        return (await new DataSubjectService(db, clock).EraseAsync(query, Ct))!;
    }

    private static DataSubjectRecord One(DataSubjectReport report, string store, string field) =>
        Assert.Single(report.Records, r => r.Store == store && r.Field == field);

    /// <summary>A certificate requested by alice, with her as contact and in a SAN.</summary>
    private async Task<CertificateRequest> CertificateAsync(string requestedBy = Name, string? contact = "alice@contoso.example")
    {
        await using var db = database.CreateContext();
        var request = new CertificateRequest
        {
            CommonName = "www.contoso.example", RequestedBy = requestedBy, RequestedBySubject = Subject,
            Status = CertificateRequestStatus.Issued, PropertiesJson = """{"subjectAlternativeNames":{"emails":["alice@contoso.example"]}}""",
            Metadata = new CertificateMetadata { ContactEmail = contact, OwnerTeam = "Platform" }, CreatedAtUtc = Now
        };
        db.CertificateRequests.Add(request);
        await db.SaveChangesAsync(Ct);
        return request;
    }

    private async Task<(NotificationSubscription Subscription, EmailTarget Only, EmailTarget Shared)> EmailTargetsAsync()
    {
        await using var db = database.CreateContext();
        var subscription = new NotificationSubscription { Id = new NotificationSubscriptionId(Guid.NewGuid()), Name = "expiry", Family = WebhookEventFamily.Notice };
        var only = new EmailTarget { Id = new NotificationTargetId(Guid.NewGuid()), SubscriptionId = subscription.Id, Recipients = ["alice@contoso.example"] };
        var shared = new EmailTarget { Id = new NotificationTargetId(Guid.NewGuid()), SubscriptionId = subscription.Id, Recipients = ["ops@contoso.example", "ALICE@contoso.example"] };
        db.NotificationSubscriptions.Add(subscription);
        db.NotificationTargets.AddRange(only, shared);
        db.NotificationDeliveries.Add(new NotificationDelivery
        {
            Id = Guid.NewGuid(), SubscriptionId = subscription.Id, TargetId = only.Id, Channel = NotificationChannelKind.Email,
            EventType = "CertificateExpiring", Payload = "{}", ResolvedRecipients = ["alice@contoso.example"], Status = "Delivered", CreatedAtUtc = Now
        });
        db.NotificationDeliveries.Add(new NotificationDelivery
        {
            // On the target that stays: deleting a target removes its deliveries with it.
            Id = Guid.NewGuid(), SubscriptionId = subscription.Id, TargetId = shared.Id, Channel = NotificationChannelKind.Email,
            EventType = "CertificateExpiring", Payload = "{}", ResolvedRecipients = ["alice@contoso.example"], Status = "Pending", CreatedAtUtc = Now
        });
        db.NotificationDeliveries.Add(new NotificationDelivery
        {
            Id = Guid.NewGuid(), SubscriptionId = subscription.Id, TargetId = only.Id, Channel = NotificationChannelKind.Webhook,
            EventType = "CertificateExpiring", Payload = """{"data":{"contactEmail":"alice@contoso.example"}}""", Status = "Failed", CreatedAtUtc = Now
        });
        await db.SaveChangesAsync(Ct);
        return (subscription, only, shared);
    }

    private async Task<(AcmeAccount Account, AcmeChallenge Challenge)> AcmeAsync(string validatedAddress = "192.0.2.10")
    {
        await using var db = database.CreateContext();
        var account = new AcmeAccount { JwkThumbprint = "t", PublicKeyJwk = "{}", ContactsJson = """["mailto:alice@contoso.example","mailto:ops@contoso.example"]""" };
        var order = new AcmeOrder { AccountId = account.Id, ExpiresAtUtc = Now.AddDays(1) };
        var authorization = new AcmeAuthorization { OrderId = order.Id, IdentifierValue = "www.contoso.example", ExpiresAtUtc = Now.AddDays(1) };
        var challenge = new AcmeChallenge { AuthorizationId = authorization.Id, Token = "tok", Status = "valid", ValidatedAddress = validatedAddress };
        db.AcmeAccounts.Add(account);
        db.AcmeOrders.Add(order);
        db.AcmeAuthorizations.Add(authorization);
        db.AcmeChallenges.Add(challenge);
        await db.SaveChangesAsync(Ct);
        return (account, challenge);
    }

    [Fact]
    public async Task Email_FindsContactsRecipientsDeliveriesAcmeContactsAndCertificateNames()
    {
        var certificate = await CertificateAsync();
        await EmailTargetsAsync();
        await AcmeAsync();

        var report = await ExportAsync(new DataSubjectQuery(Email: Email));

        var contact = One(report, "CertificateRequests", "Metadata.ContactEmail");
        Assert.Equal((certificate.Id.ToString(), "alice@contoso.example", "www.contoso.example", true),
            (contact.RecordId, contact.Value, contact.Context, contact.Erasable));
        var san = One(report, "CertificateRequests", "PropertiesJson");
        Assert.False(san.Erasable);
        Assert.NotNull(san.KeptReason);
        Assert.Equal(2, report.Records.Count(r => r.Store == "NotificationTargets"));
        Assert.All(report.Records.Where(r => r.Store == "NotificationTargets"), r => Assert.Equal("expiry", r.Context));
        var deliveries = report.Records.Where(r => r.Store == "NotificationDeliveries").ToList();
        Assert.Equal(3, deliveries.Count);
        Assert.Single(deliveries, d => !d.Erasable);        // the pending one
        Assert.True(One(report, "AcmeAccounts", "ContactsJson").Erasable);
    }

    [Fact]
    public async Task NameAndSubject_FindTheRecordsKeptForAccountability()
    {
        var certificate = await CertificateAsync();
        await using (var db = database.CreateContext())
        {
            db.CertificateNotes.Add(new CertificateNote { RequestId = certificate.Id, Body = "x", AuthorName = Name, AuthorSubject = Subject, CreatedAtUtc = Now, UpdatedAtUtc = Now });
            db.ApprovalRequests.Add(new ApprovalRequest { Operation = "KeyExport", RequestedByName = "bob", RequestedBySubject = "sub-bob", DecidedByName = Name, DecidedBySubject = Subject, RequestedAtUtc = Now });
            db.BulkOperations.Add(new BulkOperation { CreatedBy = Name, CreatedBySubject = Subject, CreatedAtUtc = Now });
            db.LifecycleEvents.Add(new LifecycleEvent { Id = Guid.NewGuid(), OccurredAtUtc = Now, Action = "Approved", PerformedBy = "ALICE", SubjectType = "CertificateRequest", SubjectId = Guid.NewGuid() });
            db.EstEnrollmentCredentials.Add(new EstEnrollmentCredential { Username = Name, PasswordHash = "h" });
            await db.SaveChangesAsync(Ct);
        }

        var report = await ExportAsync(new DataSubjectQuery(Name: Name, Subject: Subject));

        Assert.All(report.Records, r => Assert.False(r.Erasable));
        Assert.All(report.Records, r => Assert.False(string.IsNullOrEmpty(r.KeptReason)));
        string[] expected =
        [
            "ApprovalRequests.DecidedByName", "ApprovalRequests.DecidedBySubject", "BulkOperations.CreatedBy", "BulkOperations.CreatedBySubject",
            "CertificateNotes.AuthorName", "CertificateNotes.AuthorSubject", "CertificateRequests.RequestedBy", "CertificateRequests.RequestedBySubject",
            "EstEnrollmentCredentials.Username", "LifecycleEvents.PerformedBy"
        ];
        Assert.Equal(expected, report.Records.Select(r => $"{r.Store}.{r.Field}").Order(StringComparer.Ordinal));
    }

    [Fact]
    public async Task Address_FindsObservationsProbeTargetsAndAcmeValidations_InNormalizedForm()
    {
        var certificate = await CertificateAsync();
        await AcmeAsync("192.0.2.10");
        await using (var db = database.CreateContext())
        {
            db.DeploymentReports.Add(new DeploymentReport { ReporterSubject = "agent-1", Name = "www.contoso.example", Address = "192.0.2.10", Port = 443, SinceUtc = Now, LastSeenUtc = Now });
            db.DeploymentObservations.Add(new DeploymentObservation { CertificateRequestId = certificate.Id, Source = DeploymentObservationSource.EstPeer, Address = "192.0.2.10", FirstSeenUtc = Now, LastSeenUtc = Now });
            var target = new ProbeTarget { CertificateRequestId = certificate.Id, Name = "www.contoso.example", Address = "192.0.2.10", Port = 443, StateSinceUtc = Now, LastCheckedUtc = Now };
            db.ProbeTargets.Add(target);
            await db.SaveChangesAsync(Ct);
        }

        var report = await ExportAsync(new DataSubjectQuery(Address: "::ffff:192.0.2.10"));

        Assert.True(One(report, "DeploymentObservations", "Address").Erasable);
        Assert.True(One(report, "DeploymentReports", "Address").Erasable);
        Assert.True(One(report, "ProbeTargets", "Address").Erasable);
        Assert.True(One(report, "AcmeChallenges", "ValidatedAddress").Erasable);
        Assert.Equal(4, report.Records.Count);
    }

    [Fact]
    public async Task Matching_IsExact_NeverASubstring()
    {
        await CertificateAsync(requestedBy: "alice2", contact: "malice@contoso.example");

        var report = await ExportAsync(new DataSubjectQuery(Name: Name, Email: "alice@contoso.example"));

        Assert.DoesNotContain(report.Records, r => r.Field is "RequestedBy" or "Metadata.ContactEmail");
    }

    [Fact]
    public async Task EveryReport_NamesWhatTheCaDatabaseCannotSee()
    {
        var report = await ExportAsync(new DataSubjectQuery(Name: "nobody"));

        Assert.Empty(report.Records);
        Assert.Contains(report.NotCovered, n => n.Contains("identity", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(report.NotCovered, n => n.Contains("backup", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task Erase_RemovesTheErasable_KeepsTheRest()
    {
        var certificate = await CertificateAsync();
        var (_, only, shared) = await EmailTargetsAsync();
        var (account, challenge) = await AcmeAsync();
        await using (var db = database.CreateContext())
        {
            db.DeploymentReports.Add(new DeploymentReport { ReporterSubject = "agent-1", Name = "www.contoso.example", Address = "192.0.2.10", Port = 443, SinceUtc = Now, LastSeenUtc = Now });
            db.DeploymentObservations.Add(new DeploymentObservation { CertificateRequestId = certificate.Id, Source = DeploymentObservationSource.Probe, Address = "192.0.2.10", Identifier = "www.contoso.example", FirstSeenUtc = Now, LastSeenUtc = Now });
            var target = new ProbeTarget { CertificateRequestId = certificate.Id, Name = "www.contoso.example", Address = "192.0.2.10", Port = 443, StateSinceUtc = Now, LastCheckedUtc = Now };
            db.ProbeTargets.Add(target);
            db.ProbeStateChanges.Add(new ProbeStateChange { ProbeTargetId = target.Id, ToState = ProbeState.Current, AtUtc = Now });
            await db.SaveChangesAsync(Ct);
        }
        var query = new DataSubjectQuery(Name: Name, Email: Email, Address: "192.0.2.10");

        var erased = await EraseAsync(query);

        Assert.Equal(1, erased["CertificateRequests"]);
        Assert.Equal(2, erased["NotificationTargets"]);
        Assert.Equal(2, erased["NotificationDeliveries"]);
        Assert.Equal(1, erased["AcmeAccounts"]);
        Assert.Equal(1, erased["DeploymentObservations"]);
        Assert.Equal(1, erased["ProbeTargets"]);
        Assert.Equal(1, erased["DeploymentReports"]);
        Assert.Equal(1, erased["AcmeChallenges"]);

        var after = await ExportAsync(query);
        Assert.All(after.Records, r => Assert.False(r.Erasable));
        await using var check = database.CreateContext();
        var stored = await check.CertificateRequests.AsNoTracking().SingleAsync(r => r.Id == certificate.Id, Ct);
        Assert.Null(stored.Metadata.ContactEmail);
        Assert.Equal("Platform", stored.Metadata.OwnerTeam);
        Assert.Equal(Name, stored.RequestedBy);                                     // kept: CA evidence
        Assert.False(await check.NotificationTargets.AnyAsync(t => t.Id == only.Id, Ct)); // its only recipient went
        Assert.Equal(["ops@contoso.example"], ((EmailTarget)await check.NotificationTargets.SingleAsync(t => t.Id == shared.Id, Ct)).Recipients);
        Assert.Equal("Pending", (await check.NotificationDeliveries.SingleAsync(Ct)).Status);
        Assert.Equal("""["mailto:ops@contoso.example"]""", (await check.AcmeAccounts.SingleAsync(a => a.Id == account.Id, Ct)).ContactsJson);
        Assert.Null((await check.AcmeChallenges.SingleAsync(c => c.Id == challenge.Id, Ct)).ValidatedAddress);
        Assert.False(await check.ProbeStateChanges.AnyAsync(Ct));
    }

    [Fact]
    public async Task Erase_OfNothing_ChangesNothing()
    {
        await CertificateAsync();
        var erased = await EraseAsync(new DataSubjectQuery(Email: "nobody@contoso.example"));
        Assert.All(erased.Values, v => Assert.Equal(0, v));
    }
}
