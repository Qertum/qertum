using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Qertum.Tests.Issuers;

namespace Qertum.Tests.Auth;

/// <summary>
/// ApiService has no fallback authorization policy, so a route mapped without <c>RequireAuthorization</c> is
/// public. This pins the public set: a new route is either authorized or added here on purpose.
/// </summary>
public sealed class AnonymousRouteTests
{
    /// <summary>
    /// Routes anyone may call: revocation data (CRL, OCSP), issuer certificates for chain building, and what a
    /// Development host adds (health, OpenAPI, Scalar; the test host runs as Development).
    /// </summary>
    private static readonly string[] Public =
    [
        "ANY /alive",
        "ANY /health",
        "GET /openapi/{documentName}.json",
        "GET /scalar/favicon.svg",
        "GET /scalar/scalar.aspnetcore.js",
        "GET /scalar/scalar.js",
        "GET /scalar/{documentName?}",
        "GET /crl",
        "GET /crl/delta",
        "GET /crl/{issuerId:guid}",
        "GET /crl/{issuerId:guid}/delta",
        "GET /crl/delta/{issuerId:guid}",
        "GET /ocsp/{encodedRequest}",
        "POST /ocsp",
        "GET /v1/crl",
        "GET /v1/crl/delta",
        "GET /v1/crl/{issuerId:guid}",
        "GET /v1/crl/{issuerId:guid}/delta",
        "GET /v1/crl/delta/{issuerId:guid}",
        "GET /v1/ocsp/{encodedRequest}",
        "POST /v1/ocsp",
        "GET /v1/issuers/trust-bundle",
        "GET /v1/issuers/{id:guid}/certificate",
        "GET /v1/issuers/{id:guid}/chain",
    ];

    [Fact]
    public async Task EveryRoute_RequiresAuthorization_ExceptThePublicSet()
    {
        await using var host = new IssuerApiHost(_ => { });
        var endpoints = host.Factory.Services.GetRequiredService<EndpointDataSource>().Endpoints.OfType<RouteEndpoint>();

        var anonymous = endpoints
            .Where(e => e.Metadata.GetMetadata<IAuthorizeData>() is null || e.Metadata.GetMetadata<IAllowAnonymous>() is not null)
            .SelectMany(e => (e.Metadata.GetMetadata<IHttpMethodMetadata>()?.HttpMethods ?? ["ANY"])
                .Select(method => $"{method} {e.RoutePattern.RawText}"))
            .ToList();

        var unexpected = anonymous.Except(Public).Order(StringComparer.Ordinal).ToList();
        var missing = Public.Except(anonymous).Order(StringComparer.Ordinal).ToList();
        Assert.True(unexpected.Count == 0, "Public without being listed: " + string.Join(", ", unexpected));
        Assert.True(missing.Count == 0, "Listed as public but not a public route: " + string.Join(", ", missing));
    }
}
