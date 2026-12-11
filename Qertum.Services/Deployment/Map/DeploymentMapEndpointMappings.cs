using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;

namespace Qertum.Services.Deployment.Map;

/// <summary>REST surface of the deployment map.</summary>
public static class DeploymentMapEndpointMappings
{
    /// <summary>Maps <c>GET /v1/deployment-map</c> (<c>certificates.view</c>).</summary>
    public static RouteGroupBuilder MapDeploymentMapApi(this RouteGroupBuilder v1)
    {
        v1.MapGet("/deployment-map", async (Guid? issuerId, string? template, string? ownerTeam, string? state,
                DeploymentMapService maps, CancellationToken ct) =>
            {
                DeploymentMapState? wanted = null;
                if (!string.IsNullOrWhiteSpace(state))
                {
                    if (!Enum.TryParse<DeploymentMapState>(state, ignoreCase: true, out var parsed) || !Enum.IsDefined(parsed))
                        return ApiProblem.BadRequest($"Unknown state '{state}'. Use one of: {string.Join(", ", Enum.GetNames<DeploymentMapState>())}.");
                    wanted = parsed;
                }
                var filter = new DeploymentMapFilter(issuerId is { } i ? new IssuerId(i) : null,
                    string.IsNullOrWhiteSpace(template) ? null : template.Trim(),
                    string.IsNullOrWhiteSpace(ownerTeam) ? null : ownerTeam.Trim(), wanted);
                return Results.Ok(await maps.BuildAsync(filter, ct));
            })
            .WithTags("Deployment map").RequireAuthorization(AppPermissions.CertificatesView);
        return v1;
    }
}
