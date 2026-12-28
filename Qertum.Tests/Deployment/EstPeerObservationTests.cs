using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.Services;
using Qertum.Services.Deployment;

namespace Qertum.Tests.Deployment;

/// <summary>Each test owns its factory: the observations and the switch are per database.</summary>
public sealed class EstPeerObservationTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;
    private const string DeviceName = "est-observed-device.example.test";

    private sealed class ThrowingRecorder : IDeploymentObservationRecorder
    {
        public Task RecordAsync(CertificateRequestId id, DeploymentObservationSource source, IPAddress? address, string? identifier,
            CancellationToken ct = default, DateTime? seenAtUtc = null) => throw new InvalidOperationException("database unavailable");

        public Task<IReadOnlyList<DeploymentObservationInfo>> ListAsync(CertificateRequestId id, CancellationToken ct = default) =>
            throw new InvalidOperationException("database unavailable");
    }

    private static async Task<HttpResponseMessage> EnrollAsync(HttpClient client, string csr, string path = "/simpleenroll")
    {
        using var content = new StringContent(csr, Encoding.ASCII, "application/pkcs10");
        return await client.PostAsync("/.well-known/est" + path, content, Ct);
    }

    private static async Task<List<DeploymentObservation>> RowsAsync(EstTestFactory factory)
    {
        using var scope = factory.Services.CreateScope();
        return await scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>()
            .DeploymentObservations.AsNoTracking().ToListAsync(Ct);
    }

    private static async Task SetRecordingAsync(EstTestFactory factory, bool enabled)
    {
        using var scope = factory.Services.CreateScope();
        await scope.ServiceProvider.GetRequiredService<ICertificateRequestService>().SetEstPeerRecordingAsync(enabled, "test", Ct);
    }

    [Fact]
    public async Task Enroll_RecordsThePeer()
    {
        await using var factory = new EstTestFactory();
        using var client = factory.CreateAuthenticatedClient();
        factory.ArriveFrom("::ffff:198.51.100.7");

        Assert.Equal(HttpStatusCode.Accepted, (await EnrollAsync(client, TestCsrBuilder.BuildBase64Url(DeviceName, []))).StatusCode);

        var row = Assert.Single(await RowsAsync(factory));
        Assert.Equal((DeploymentObservationSource.EstPeer, "198.51.100.7", (string?)null), (row.Source, row.Address, row.Identifier));
        using var scope = factory.Services.CreateScope();
        var request = await scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>().CertificateRequests.SingleAsync(Ct);
        Assert.Equal(request.Id, row.CertificateRequestId);
    }

    [Fact]
    public async Task Reenroll_RecordsThePeer()
    {
        await using var factory = new EstTestFactory();
        using var client = factory.CreateClient();
        using var presentedCertificate = await factory.CreateEnrolledClientCertificateAsync(DeviceName, Ct);
        using var presented = factory.PresentClientCertificate(presentedCertificate);
        factory.ArriveFrom("198.51.100.8");

        Assert.Equal(HttpStatusCode.Accepted, (await EnrollAsync(client, TestCsrBuilder.BuildBase64Url(DeviceName, []), "/simplereenroll")).StatusCode);

        var row = Assert.Single(await RowsAsync(factory));
        Assert.Equal("198.51.100.8", row.Address);
        using var scope = factory.Services.CreateScope();
        var renewal = await scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>().CertificateRequests
            .SingleAsync(r => r.Status == CertificateRequestStatus.Pending, Ct);
        Assert.Equal(renewal.Id, row.CertificateRequestId);
    }

    [Fact]
    public async Task RetryWithTheSameCsr_MovesLastSeen_WithoutADuplicate()
    {
        await using var factory = new EstTestFactory();
        using var client = factory.CreateAuthenticatedClient();
        var csr = TestCsrBuilder.BuildBase64Url(DeviceName, []);
        factory.ArriveFrom("198.51.100.7");
        await EnrollAsync(client, csr);
        var first = Assert.Single(await RowsAsync(factory));

        await Task.Delay(20, Ct);
        Assert.Equal(HttpStatusCode.Accepted, (await EnrollAsync(client, csr)).StatusCode);

        var after = Assert.Single(await RowsAsync(factory));
        Assert.Equal(first.FirstSeenUtc, after.FirstSeenUtc);
        Assert.True(after.LastSeenUtc > first.LastSeenUtc);
    }

    [Fact]
    public async Task RetryFromANewAddress_AddsARow()
    {
        await using var factory = new EstTestFactory();
        using var client = factory.CreateAuthenticatedClient();
        var csr = TestCsrBuilder.BuildBase64Url(DeviceName, []);
        factory.ArriveFrom("198.51.100.7");
        await EnrollAsync(client, csr);
        factory.ArriveFrom("203.0.113.9");
        await EnrollAsync(client, csr);

        Assert.Equal(["198.51.100.7", "203.0.113.9"], (await RowsAsync(factory)).Select(r => r.Address).Order());
    }

    [Fact]
    public async Task SwitchOff_RecordsNothing()
    {
        await using var factory = new EstTestFactory();
        using var client = factory.CreateAuthenticatedClient();
        await SetRecordingAsync(factory, false);
        factory.ArriveFrom("198.51.100.7");

        Assert.Equal(HttpStatusCode.Accepted, (await EnrollAsync(client, TestCsrBuilder.BuildBase64Url(DeviceName, []))).StatusCode);
        Assert.Empty(await RowsAsync(factory));
    }

    [Fact]
    public async Task AFailingRecorder_NeverFailsTheEnrollment()
    {
        await using var factory = new EstTestFactory
        {
            ConfigureExtra = services =>
            {
                services.RemoveAll<IDeploymentObservationRecorder>();
                services.AddScoped<IDeploymentObservationRecorder, ThrowingRecorder>();
            }
        };
        using var client = factory.CreateAuthenticatedClient();
        factory.ArriveFrom("198.51.100.7");

        var response = await EnrollAsync(client, TestCsrBuilder.BuildBase64Url(DeviceName, []));

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        Assert.NotNull(response.Headers.RetryAfter);
    }
}
