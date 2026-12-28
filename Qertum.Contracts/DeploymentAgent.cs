using System.ComponentModel.DataAnnotations;

namespace Qertum.Services;

/// <summary>A running <c>qca agent</c>, known from its reports: one row per client.</summary>
public sealed class DeploymentAgent
{
    /// <summary>Row identifier.</summary>
    public Guid Id { get; set; } = Guid.NewGuid();

    /// <summary>The client's token subject.</summary>
    [StringLength(DeploymentReport.MaxReporterLength)]
    public string Subject { get; set; } = string.Empty;

    /// <summary>The client's name as the token gives it.</summary>
    [StringLength(DeploymentReport.MaxReporterLength)]
    public string Name { get; set; } = string.Empty;

    /// <summary>Minutes between its checks, as it reports them.</summary>
    public int IntervalMinutes { get; set; }

    /// <summary>When it first reported (UTC).</summary>
    public DateTime FirstReportUtc { get; set; }

    /// <summary>When its latest report arrived (UTC).</summary>
    public DateTime LastReportUtc { get; set; }

    /// <summary>Permissions its token has beyond <c>deployments.report</c>, comma-separated; empty when it is as it should be.</summary>
    [StringLength(1000)]
    public string ExcessPermissions { get; set; } = string.Empty;
}

/// <summary>An agent in <c>GET /v1/deployment-agents</c>.</summary>
/// <param name="Id">Identifier for removing it.</param>
/// <param name="Name">The client's name.</param>
/// <param name="Subject">The client's token subject.</param>
/// <param name="IntervalMinutes">Minutes between its checks.</param>
/// <param name="FirstReportUtc">When it first reported.</param>
/// <param name="LastReportUtc">When its latest report arrived.</param>
/// <param name="Silent">No report for more than two intervals.</param>
/// <param name="ExcessPermissions">Permissions it holds and does not need; empty when it is as it should be.</param>
/// <param name="Targets">Targets it reports.</param>
/// <param name="RenewalAvailable">Of these, how many use a certificate that has a newer renewal.</param>
/// <param name="Unknown">Of these, how many use a certificate Qertum did not issue.</param>
public sealed record DeploymentAgentInfo(Guid Id, string Name, string Subject, int IntervalMinutes, DateTime FirstReportUtc,
    DateTime LastReportUtc, bool Silent, IReadOnlyList<string> ExcessPermissions, int Targets, int RenewalAvailable, int Unknown);
