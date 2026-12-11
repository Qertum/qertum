using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class SiteCommandTests
{
    private static readonly SiteId Id = new(Guid.Parse("5a5a5a5a-0000-0000-0000-000000000000"));
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private const string OneSite = """
        {"id":"5a5a5a5a-0000-0000-0000-000000000000","name":"HQ","latitude":60.17,"longitude":24.94,
         "ranges":["10.0.0.0/8","fd00::/8"],"createdAtUtc":"2026-12-09T00:00:00Z","updatedAtUtc":"2026-12-09T00:00:00Z"}
        """;

    private sealed class Api(HttpStatusCode status, string body) : HttpMessageHandler
    {
        public List<(string Method, string Path, string? Body)> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add((request.Method.Method, request.RequestUri!.PathAndQuery, request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult()));
            return new HttpResponseMessage(status) { Content = new StringContent(body, Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private static (CertificateRequestsApiClient Client, Api Api) Client(HttpStatusCode status, string body)
    {
        var api = new Api(status, body);
        return (new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider()), api);
    }

    [Fact]
    public async Task List_PrintsOneRowPerSite()
    {
        var (client, api) = Client(HttpStatusCode.OK, $"[{OneSite}]");
        using var output = new StringWriter();

        Assert.Equal(0, await SiteCommands.RunListAsync(client, json: false, output, Ct));

        Assert.Equal(("GET", "/v1/sites"), (api.Calls[0].Method, api.Calls[0].Path));
        Assert.Contains(output.ToString().Split('\n'), l => l.Contains("HQ") && l.Contains("60.17") && l.Contains("10.0.0.0/8, fd00::/8"));
    }

    [Fact]
    public async Task Create_SendsTheWholeSite()
    {
        var (client, api) = Client(HttpStatusCode.Created, OneSite);
        using var output = new StringWriter();

        Assert.Equal(0, await SiteCommands.RunSaveAsync(client, null, "HQ", 60.17, 24.94, ["10.0.0.0/8", "fd00::/8"], json: false, output, Ct));

        var call = Assert.Single(api.Calls);
        Assert.Equal(("POST", "/v1/sites"), (call.Method, call.Path));
        Assert.Contains("\"ranges\":[\"10.0.0.0/8\",\"fd00::/8\"]", call.Body);
        Assert.Contains("\"latitude\":60.17", call.Body);
        Assert.Contains("HQ", output.ToString());
    }

    [Fact]
    public async Task Update_PutsToTheSite()
    {
        var (client, api) = Client(HttpStatusCode.OK, OneSite);
        using var output = new StringWriter();

        Assert.Equal(0, await SiteCommands.RunSaveAsync(client, Id, "HQ", 60.17, 24.94, ["10.0.0.0/8"], json: false, output, Ct));

        Assert.Equal(("PUT", $"/v1/sites/{Id}"), (api.Calls[0].Method, api.Calls[0].Path));
    }

    [Fact]
    public async Task Delete_NotConfirmed_CallsNothing()
    {
        var (client, api) = Client(HttpStatusCode.NoContent, "");
        using var output = new StringWriter();
        using var error = new StringWriter();

        Assert.Equal(1, await SiteCommands.RunDeleteAsync(client, Id, yes: false, _ => false, output, error, Ct));

        Assert.Empty(api.Calls);
    }

    [Fact]
    public async Task Delete_WithYes_Deletes()
    {
        var (client, api) = Client(HttpStatusCode.NoContent, "");
        using var output = new StringWriter();
        using var error = new StringWriter();

        Assert.Equal(0, await SiteCommands.RunDeleteAsync(client, Id, yes: true, _ => throw new InvalidOperationException("no prompt with --yes"), output, error, Ct));

        Assert.Equal(("DELETE", $"/v1/sites/{Id}"), (api.Calls[0].Method, api.Calls[0].Path));
    }

    [Fact]
    public async Task Show_Unknown_Exits1()
    {
        var (client, _) = Client(HttpStatusCode.NotFound, "");
        using var output = new StringWriter();
        using var error = new StringWriter();

        Assert.Equal(1, await SiteCommands.RunShowAsync(client, Id, json: false, output, error, Ct));
        Assert.Contains("no site", error.ToString());
    }
}
