using System.Net;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Data.Sqlite;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Services;
using Qertum.Services.Acme;

namespace Qertum.Tests;

/// <summary>
/// The address an http-01 validation reached comes out of the guarded handler's connect callback, so these run the
/// real handler against a loopback listener.
/// </summary>
public sealed class AcmeValidationAddressTests : IAsyncDisposable
{
    private readonly SqliteConnection connection;
    private readonly ServiceProvider provider;

    public AcmeValidationAddressTests()
    {
        connection = new SqliteConnection("Data Source=:memory:");
        connection.Open();
        var services = new ServiceCollection();
        services.AddSingleton<IConfiguration>(new ConfigurationBuilder().Build());
        services.AddLogging();
        services.AddDataProtection();
        services.AddDbContext<CertificateRequestDbContext>((_, options) => options.UseSqlite(connection));
        services.AddAcmeServices();
        provider = services.BuildServiceProvider();

        using var scope = provider.CreateScope();
        var db = scope.ServiceProvider.GetRequiredService<CertificateRequestDbContext>();
        db.Database.EnsureCreated();
        db.Settings.Add(new CaSettings { Id = 1, PqcStage = PqcStage.Off, AcmeChallengeAllowedNetworksJson = """["127.0.0.0/8"]""" });
        db.SaveChanges();
    }

    private static int FreePort()
    {
        using var probe = new System.Net.Sockets.TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        var port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }

    /// <summary>Answers <paramref name="count"/> challenge requests with the right key authorization.</summary>
    private static (HttpListener Listener, Task Served) Serve(int port, int count)
    {
        var listener = new HttpListener();
        listener.Prefixes.Add($"http://127.0.0.1:{port}/");
        listener.Start();
        var served = Task.Run(async () =>
        {
            for (var i = 0; i < count; i++)
            {
                var context = await listener.GetContextAsync();
                var body = "test-token.test-thumbprint"u8.ToArray();
                context.Response.StatusCode = 200;
                await context.Response.OutputStream.WriteAsync(body);
                context.Response.Close();
            }
        }, TestContext.Current.CancellationToken);
        return (listener, served);
    }

    private Task<AcmeVerificationResult> VerifyAsync(string domain) =>
        provider.GetRequiredService<IAcmeChallengeVerifier>()
            .VerifyHttp01Async(domain, "test-token", "test-thumbprint", TestContext.Current.CancellationToken);

    [Fact]
    public async Task Http01Valid_CarriesTheConnectedAddress()
    {
        var port = FreePort();
        var (listener, served) = Serve(port, 1);
        using (listener)
        {
            var result = await VerifyAsync($"127.0.0.1:{port}");
            await served;

            Assert.True(result.Success, result.ErrorDetail);
            Assert.Equal(IPAddress.Loopback, result.ConnectedAddress);
        }
    }

    [Fact]
    public async Task TwoValidationsToTheSameHost_BothCarryAnAddress()
    {
        // A pooled connection would skip the connect callback on the second request and record nothing.
        var port = FreePort();
        var (listener, served) = Serve(port, 2);
        using (listener)
        {
            var first = await VerifyAsync($"127.0.0.1:{port}");
            var second = await VerifyAsync($"127.0.0.1:{port}");
            await served;

            Assert.Equal(IPAddress.Loopback, first.ConnectedAddress);
            Assert.Equal(IPAddress.Loopback, second.ConnectedAddress);
        }
    }

    [Fact]
    public void TheChallengeClient_NeverReusesAConnection()
    {
        HttpMessageHandler? handler = provider.GetRequiredService<IHttpMessageHandlerFactory>().CreateHandler("acme-challenge");
        while (handler is DelegatingHandler delegating) handler = delegating.InnerHandler;

        var sockets = Assert.IsType<SocketsHttpHandler>(handler);
        Assert.Equal(TimeSpan.Zero, sockets.PooledConnectionIdleTimeout);
        Assert.Equal(TimeSpan.Zero, sockets.PooledConnectionLifetime);
    }

    [Fact]
    public void AFailedOrDns01Result_HasNoAddress()
    {
        Assert.Null(AcmeVerificationResult.Valid.ConnectedAddress);
        Assert.Null(AcmeVerificationResult.Failed(AcmeChallengeFailure.Timeout, "x").ConnectedAddress);
    }

    public async ValueTask DisposeAsync()
    {
        await provider.DisposeAsync();
        await connection.DisposeAsync();
    }
}
