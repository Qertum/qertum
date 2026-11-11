using Microsoft.EntityFrameworkCore;
using Qertum.Services;
using Qertum.Services.Policies;

namespace Qertum.Tests.Policies;

public sealed class AutomaticRenewalRevocationTests
{
    [Theory]
    [InlineData("AcmeAutoApprove", "acme:account-1", true)]
    [InlineData("EstAutoApprove", "est:credential-1", true)]
    [InlineData(null, "approver", false)]
    [InlineData("AutoRenewalAutoApprove", "auto-renewal", false)]
    public async Task ApprovedRenewal_QueuesSupersededCertificate(string? setting, string actor, bool approvedInsert)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await PolicyTestDb.CreateAsync(ct);
        (await scope.Db.Settings.SingleAsync(ct)).AutoRevokeOnRenewal = true;
        var original = new CertificateRequest
        {
            CommonName = "renew.example", Type = "WebServer", RequestedBy = actor,
            Status = CertificateRequestStatus.Issued
        };
        scope.Db.CertificateRequests.Add(original);
        await scope.Db.SaveChangesAsync(ct);
        var queue = new CertificateRevocationChannel();
        var service = new CertificateRequestService(scope.Db, scope.Audit, new NullPolicyWebhookService(),
            new IssuancePolicyService(scope.Db, new IssuancePolicyEvaluator()), revocationQueue: queue);

        var renewal = await service.CreateAsync(new CertificateRequest
        {
            CommonName = original.CommonName, Type = "WebServer", RequestedBy = actor,
            RenewedFromId = original.Id,
            Status = approvedInsert ? CertificateRequestStatus.Approved : CertificateRequestStatus.Pending
        }, actor, setting, ct);
        if (!approvedInsert)
        {
            Assert.NotNull(setting is null
                ? await service.MarkAsApprovedAsync(renewal.Id, actor, ct)
                : await service.MarkAsAutoApprovedAsync(renewal.Id, actor, setting, ct));
        }

        await scope.Db.Entry(original).ReloadAsync(ct);
        Assert.Equal(CertificateRequestStatus.Approved, renewal.Status);
        Assert.Equal(CertificateRequestStatus.PendingRevocation, original.Status);
        Assert.Equal("superseded", original.RevocationReason);
        Assert.True(await queue.WaitToReadAsync(ct).AsTask().WaitAsync(TimeSpan.FromSeconds(1), ct));
        var audit = Assert.Single(scope.Audit.Entries, e => e.Action == "RevocationQueued");
        Assert.Equal((Guid)original.Id, audit.ResourceId);
        Assert.Equal(actor, audit.PerformedBy);
        Assert.Single(scope.Audit.Entries, e => e.Action == "Approved");
        var revoked = Assert.IsType<CertificateRequest>(await service.DequeueNextPendingRevocationAsync(ct));
        Assert.Equal(original.Id, revoked.Id);
        Assert.Equal(CertificateRequestStatus.Revoked, revoked.Status);
        Assert.Equal("superseded", revoked.RevocationReason);
    }

    [Theory]
    [InlineData(false, CertificateRequestStatus.Approved, CertificateRequestStatus.Issued)]
    [InlineData(true, CertificateRequestStatus.Pending, CertificateRequestStatus.Issued)]
    [InlineData(true, CertificateRequestStatus.Approved, CertificateRequestStatus.Revoked)]
    [InlineData(true, CertificateRequestStatus.Approved, CertificateRequestStatus.PendingRevocation)]
    public async Task ProtocolRenewal_WithoutEligibleAutomaticRevocation_LeavesPredecessorAlone(
        bool autoRevoke, CertificateRequestStatus renewalStatus, CertificateRequestStatus originalStatus)
    {
        var ct = TestContext.Current.CancellationToken;
        await using var scope = await PolicyTestDb.CreateAsync(ct);
        (await scope.Db.Settings.SingleAsync(ct)).AutoRevokeOnRenewal = autoRevoke;
        var original = new CertificateRequest
        {
            CommonName = "control.example", Type = "WebServer", RequestedBy = "est:1",
            Status = originalStatus, RevocationReason = "existing-reason"
        };
        scope.Db.CertificateRequests.Add(original);
        await scope.Db.SaveChangesAsync(ct);

        await scope.CreateRequestService().CreateAsync(new CertificateRequest
        {
            CommonName = original.CommonName, Type = "WebServer", RequestedBy = "est:1",
            RenewedFromId = original.Id, Status = renewalStatus
        }, "est:1", "EstAutoApprove", ct);

        await scope.Db.Entry(original).ReloadAsync(ct);
        Assert.Equal(originalStatus, original.Status);
        Assert.Equal("existing-reason", original.RevocationReason);
        Assert.DoesNotContain(scope.Audit.Entries, e => e.Action == "RevocationQueued");
    }
}
