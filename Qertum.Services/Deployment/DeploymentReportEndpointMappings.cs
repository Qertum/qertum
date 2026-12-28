using FluentValidation;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Qertum.Services.Auth;

namespace Qertum.Services.Deployment;

/// <summary>Routes of the reporting agents.</summary>
public static class DeploymentReportEndpointMappings
{
    /// <summary>Maps <c>POST /v1/deployment-reports</c> (<c>deployments.report</c>) and <c>/v1/deployment-agents</c> (<c>settings.edit</c>).</summary>
    public static RouteGroupBuilder MapDeploymentReportsApi(this RouteGroupBuilder v1)
    {
        // By fingerprint: any certificate, no ownership check, so the answer says nothing beyond the state of the
        // certificate the caller named and the caller's own excess permissions.
        v1.MapPost("/deployment-reports", async (DeploymentReportRequest body, IValidator<DeploymentReportRequest> validator, DeploymentReports reports,
            DeploymentAgents agents, HttpContext httpContext, IIdentityClaimsMapper claimsMapper, CancellationToken ct) =>
        {
            var validation = await validator.ValidateAsync(body, ct);
            if (!validation.IsValid)
                return Results.ValidationProblem(validation.ToErrorDictionary());
            var name = claimsMapper.GetName(httpContext.User);
            var subject = claimsMapper.GetSubject(httpContext.User) ?? name;
            if (subject.Length > DeploymentReport.MaxReporterLength) return Results.Forbid();

            var state = await reports.ReportAsync(body, subject, name, ct);
            var excess = await agents.ExcessAsync(claimsMapper.GetRoles(httpContext.User), claimsMapper.IsAdmin(httpContext.User), ct);
            if (body.IntervalMinutes is { } interval) await agents.SeenAsync(subject, name, interval, excess, ct);
            return Results.Ok(new DeploymentReportResponse(state, excess.Count > 0 ? excess : null));
        }).WithTags("Deployment").RequireAuthorization(AppPermissions.DeploymentsReport).RequireRateLimiting("api");

        var group = v1.MapGroup("/deployment-agents").WithTags("Deployment").RequireAuthorization(AppPermissions.SettingsEdit).RequireRateLimiting("api");
        group.MapGet("/", async (DeploymentAgents agents, CancellationToken ct) => Results.Ok(await agents.ListAsync(ct)));
        group.MapDelete("/{id:guid}", async (Guid id, DeploymentAgents agents, HttpContext http, IIdentityClaimsMapper claims, CancellationToken ct) =>
            await agents.RemoveAsync(id, claims.GetName(http.User), ct) ? Results.NoContent() : ApiProblem.NotFound());
        return v1;
    }
}
