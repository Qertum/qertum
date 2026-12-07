using System.Net;
using System.Text.Json;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Auth;

/// <summary>
/// The Development host serves the OpenAPI document and the Scalar page built on it. Both come from
/// packages that move with the framework, so a version that cannot describe the API shows here.
/// </summary>
public sealed class OpenApiDocumentTests
{
    [Fact]
    public async Task Document_DescribesTheApi_AndScalarServesItsPage()
    {
        await using var host = new IssuerApiHost(_ => { });
        using var client = host.Factory.CreateClient();
        var ct = TestContext.Current.CancellationToken;

        using var response = await client.GetAsync("/openapi/v1.json", ct);
        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var document = JsonDocument.Parse(await response.Content.ReadAsStringAsync(ct));
        Assert.StartsWith("3.", document.RootElement.GetProperty("openapi").GetString());
        Assert.True(document.RootElement.GetProperty("paths").TryGetProperty("/v1/certificate-requests", out _));

        using var page = await client.GetAsync("/scalar/v1", ct);
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
    }
}
