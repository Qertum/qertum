using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Qertum.Services.Deployment.Geolocation;

/// <summary>REST surface of the embedded geolocation database.</summary>
public static class GeolocationEndpointMappings
{
    /// <summary>Maps <c>GET /v1/geolocation</c> (<c>certificates.view</c>): availability, build date and attribution.</summary>
    public static RouteGroupBuilder MapGeolocationApi(this RouteGroupBuilder v1)
    {
        v1.MapGet("/geolocation", (IGeoLocator locator) => Results.Ok(locator.Info))
            .WithTags("Geolocation").RequireAuthorization(AppPermissions.CertificatesView);
        return v1;
    }
}
