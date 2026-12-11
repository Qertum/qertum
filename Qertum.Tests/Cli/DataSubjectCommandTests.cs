using System.Net;
using System.Text;
using Microsoft.Extensions.Time.Testing;
using Qertum.Cli.Commands;
using Qertum.Services;

namespace Qertum.Tests.Cli;

public sealed class DataSubjectCommandTests
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    private sealed class Api(Func<HttpRequestMessage, string> answer) : HttpMessageHandler
    {
        public List<(string Call, string? Body)> Calls { get; } = [];

        protected override HttpResponseMessage Send(HttpRequestMessage request, CancellationToken cancellationToken)
        {
            Calls.Add(($"{request.Method} {request.RequestUri!.PathAndQuery}", request.Content?.ReadAsStringAsync(cancellationToken).GetAwaiter().GetResult()));
            return new HttpResponseMessage(HttpStatusCode.OK) { Content = new StringContent(answer(request), Encoding.UTF8, "application/json") };
        }

        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            Task.FromResult(Send(request, cancellationToken));
    }

    private const string Report = """
        {"generatedAtUtc":"2026-12-09T12:00:00Z","truncated":false,
         "records":[
          {"store":"CertificateRequests","recordId":"1","field":"Metadata.ContactEmail","value":"alice@contoso.example","context":"www.contoso.example","atUtc":null,"erasable":true,"keptReason":null},
          {"store":"CertificateRequests","recordId":"1","field":"RequestedBy","value":"alice","context":"www.contoso.example","atUtc":null,"erasable":false,"keptReason":"Issued-certificate record."}],
         "notCovered":["Backups of /data, until they expire under your retention plan."]}
        """;

    private const string ErasureId = "3f1d9c0e-0000-4000-8000-000000000001";

    private static string Answer(HttpRequestMessage request) => request.RequestUri!.AbsolutePath switch
    {
        "/v1/data-subjects/export" => Report,
        "/v1/data-subjects/erasures" => $$"""{"id":"{{ErasureId}}","preview":{{Report}}}""",
        _ => $$"""{"id":"{{ErasureId}}","erased":{"CertificateRequests":1,"DeploymentObservations":0},"keptCount":1}"""
    };

    private static (CertificateRequestsApiClient Client, Api Api) Client()
    {
        var api = new Api(Answer);
        return (new CertificateRequestsApiClient(new HttpClient(api) { BaseAddress = new Uri("https://api.test/") }, new FakeTimeProvider()), api);
    }

    private static readonly DataSubjectQuery Alice = new(Name: "alice", Email: "alice@contoso.example");

    [Fact]
    public async Task Export_PostsTheQuery_AndPrintsWhatIsErasableAndWhatIsKept()
    {
        var (client, api) = Client();
        using var output = new StringWriter();

        var exit = await DataSubjectCommands.RunExportAsync(client, Alice, false, output, Ct);

        Assert.Equal(0, exit);
        var (call, body) = Assert.Single(api.Calls);
        Assert.Equal("POST /v1/data-subjects/export", call);
        Assert.Contains("\"email\":\"alice@contoso.example\"", body);
        var text = output.ToString();
        Assert.Contains("Metadata.ContactEmail", text);
        Assert.Contains("erase", text);
        Assert.Contains("kept: Issued-certificate record.", text);
        Assert.Contains("Not covered", text);
        Assert.Contains("Backups of /data", text);
    }

    [Fact]
    public async Task Erase_WithoutYes_CreatesAndStopsAtThePreview()
    {
        var (client, api) = Client();
        using var output = new StringWriter();

        var exit = await DataSubjectCommands.RunEraseAsync(client, Alice, yes: false, json: false, output, Ct);

        Assert.Equal(0, exit);
        Assert.Equal(["POST /v1/data-subjects/erasures"], api.Calls.Select(c => c.Call));
        Assert.Contains("1 erasable, 1 kept", output.ToString());
        Assert.Contains($"qca data-subject execute {ErasureId}", output.ToString());
    }

    [Fact]
    public async Task Erase_WithYes_ExecutesStraightAway()
    {
        var (client, api) = Client();
        using var output = new StringWriter();

        var exit = await DataSubjectCommands.RunEraseAsync(client, Alice, yes: true, json: false, output, Ct);

        Assert.Equal(0, exit);
        Assert.Equal(["POST /v1/data-subjects/erasures", $"POST /v1/data-subjects/erasures/{ErasureId}/execute"], api.Calls.Select(c => c.Call));
        Assert.Contains("CertificateRequests: 1", output.ToString());
        Assert.Contains("Kept: 1", output.ToString());
    }

    [Fact]
    public async Task Execute_PrintsTheCounts()
    {
        var (client, api) = Client();
        using var output = new StringWriter();

        var exit = await DataSubjectCommands.RunExecuteAsync(client, Guid.Parse(ErasureId), false, output, Ct);

        Assert.Equal(0, exit);
        Assert.Equal($"POST /v1/data-subjects/erasures/{ErasureId}/execute", Assert.Single(api.Calls).Call);
        Assert.Contains("CertificateRequests: 1", output.ToString());
        Assert.DoesNotContain("DeploymentObservations", output.ToString()); // nothing erased there
    }

    [Fact]
    public async Task Export_WithNoField_Is2_AndCallsNothing()
    {
        var (client, api) = Client();
        using var error = new StringWriter();

        Assert.Equal(2, DataSubjectCommands.CheckQuery(new DataSubjectQuery(), error));
        Assert.Contains("--name, --subject, --email or --address", error.ToString());
        Assert.Empty(api.Calls);
        await Task.CompletedTask;
    }
}
