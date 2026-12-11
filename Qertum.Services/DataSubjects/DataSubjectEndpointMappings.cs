using System.Globalization;
using FluentValidation;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Qertum.Services.Auth;

namespace Qertum.Services.DataSubjects;

/// <summary>REST surface of data-subject export and erasure under <c>/v1/data-subjects</c>, admin only.</summary>
public static class DataSubjectEndpointMappings
{
    /// <summary>
    /// Maps export (POST, so the values stay out of URLs and access logs), erasure create, read and execute. Export and
    /// execute are on the step-up table; execute also on the approval table (<c>data-subject-erase</c>).
    /// </summary>
    /// <param name="v1">The <c>/v1</c> group.</param>
    /// <returns>The same group.</returns>
    public static RouteGroupBuilder MapDataSubjectApi(this RouteGroupBuilder v1)
    {
        var group = v1.MapGroup("/data-subjects").WithTags("DataSubjects").RequireAuthorization("admin-role");

        group.MapPost("/export", async (DataSubjectQuery body, IValidator<DataSubjectQuery> validator, DataSubjectService subjects,
            IAuditLogService auditLog, HttpContext http, IIdentityClaimsMapper claims, CancellationToken ct) =>
        {
            var validation = await validator.ValidateAsync(body, ct);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToErrorDictionary());
            var report = await subjects.ExportAsync(body, ct);
            await auditLog.LogAsync("DataSubjectExported", claims.GetName(http.User), detail: string.Create(CultureInfo.InvariantCulture,
                $"fields: {DataSubjectErasures.FieldsOf(body)}; records: {report.Records.Count}"), cancellationToken: ct);
            return Results.Ok(report);
        });

        group.MapPost("/erasures", async (DataSubjectQuery body, IValidator<DataSubjectQuery> validator, DataSubjectErasures erasures,
            HttpContext http, IIdentityClaimsMapper claims, CancellationToken ct) =>
        {
            var validation = await validator.ValidateAsync(body, ct);
            if (!validation.IsValid) return Results.ValidationProblem(validation.ToErrorDictionary());
            var created = await erasures.CreateAsync(body, claims.GetName(http.User), ct);
            return Results.Created($"/v1/data-subjects/erasures/{created.Id}", created);
        });

        group.MapGet("/erasures/{id:guid}", async (Guid id, DataSubjectErasures erasures, CancellationToken ct) =>
            await erasures.GetAsync(id, ct) is { } erasure ? Results.Ok(erasure) : ApiProblem.NotFound());

        group.MapPost("/erasures/{id:guid}/execute", async (Guid id, DataSubjectErasures erasures, HttpContext http,
            IIdentityClaimsMapper claims, CancellationToken ct) =>
        {
            var (outcome, result) = await erasures.ExecuteAsync(id, claims.GetName(http.User), ct);
            return outcome switch
            {
                DataSubjectErasureOutcome.Executed => Results.Ok(result),
                DataSubjectErasureOutcome.NotFound => ApiProblem.NotFound(),
                DataSubjectErasureOutcome.Expired => ApiProblem.Conflict("The erasure expired: create a new one and execute it within 24 hours."),
                _ => ApiProblem.Conflict("The erasure was already executed or has expired.")
            };
        });

        return v1;
    }
}
