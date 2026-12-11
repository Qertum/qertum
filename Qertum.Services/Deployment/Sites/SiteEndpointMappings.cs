using FluentValidation;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Qertum.Services.Auth;

namespace Qertum.Services.Deployment.Sites;

/// <summary>REST surface of sites under <c>/v1/sites</c>.</summary>
public static class SiteEndpointMappings
{
    /// <summary>
    /// Maps list and get (<c>certificates.view</c>) and create, replace and delete (<c>admin-role</c>). Not on the
    /// step-up or approval tables: a site places addresses on a map and removes no protection.
    /// </summary>
    /// <param name="v1">The <c>/v1</c> group.</param>
    /// <returns>The same group.</returns>
    public static RouteGroupBuilder MapSiteApi(this RouteGroupBuilder v1)
    {
        var group = v1.MapGroup("/sites").WithTags("Sites").RequireAuthorization(AppPermissions.CertificatesView);

        group.MapGet("/", async (SiteService sites, CancellationToken ct) => Results.Ok(await sites.ListAsync(ct)));

        group.MapGet("/{id:guid}", async (Guid id, SiteService sites, CancellationToken ct) =>
            await sites.GetAsync(new SiteId(id), ct) is { } site ? Results.Ok(site) : ApiProblem.NotFound());

        group.MapPost("/", async (SaveSiteRequest body, IValidator<SaveSiteRequest> validator, SiteService sites,
            HttpContext http, IIdentityClaimsMapper claims, CancellationToken ct) =>
        {
            var validation = await validator.ValidateAsync(body, ct);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToErrorDictionary());
            var result = await sites.CreateAsync(body, claims.GetName(http.User), ct);
            return result.Outcome == SiteOutcome.Done
                ? Results.Created($"/v1/sites/{result.Site!.Id}", result.Site)
                : ApiProblem.Conflict(result.Detail!);
        }).RequireAuthorization("admin-role");

        group.MapPut("/{id:guid}", async (Guid id, SaveSiteRequest body, IValidator<SaveSiteRequest> validator, SiteService sites,
            HttpContext http, IIdentityClaimsMapper claims, CancellationToken ct) =>
        {
            if (await sites.GetAsync(new SiteId(id), ct) is null) return ApiProblem.NotFound();
            var validation = await validator.ValidateAsync(body, ct);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToErrorDictionary());
            var result = await sites.UpdateAsync(new SiteId(id), body, claims.GetName(http.User), ct);
            return result.Outcome switch
            {
                SiteOutcome.Done => Results.Ok(result.Site),
                SiteOutcome.NotFound => ApiProblem.NotFound(),
                _ => ApiProblem.Conflict(result.Detail!)
            };
        }).RequireAuthorization("admin-role");

        group.MapDelete("/{id:guid}", async (Guid id, SiteService sites, HttpContext http, IIdentityClaimsMapper claims, CancellationToken ct) =>
            await sites.DeleteAsync(new SiteId(id), claims.GetName(http.User), ct) == SiteOutcome.Done
                ? Results.NoContent() : ApiProblem.NotFound()).RequireAuthorization("admin-role");

        return v1;
    }
}
