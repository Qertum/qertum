using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.Logging;

namespace Qertum.Services.Deployment;

/// <summary>
/// The running agents: when each last reported, and whether its credential allows more than reporting. An agent announces
/// itself by sending its interval, so scripts and <c>--once</c> runs are not expected to keep reporting.
/// </summary>
public sealed class DeploymentAgents(CertificateRequestDbContext db, IRolePermissionService permissions, IAuditLogService auditLog,
    ILogger<DeploymentAgents> logger, TimeProvider? timeProvider = null)
{
    private readonly TimeProvider clock = timeProvider ?? TimeProvider.System;

    /// <summary>
    /// True after two missed intervals and ten minutes: one late or lost report is not silence. An agent that finds no
    /// certificate at any target has nothing to report and turns silent too.
    /// </summary>
    public static bool IsSilent(DeploymentAgent agent, DateTime nowUtc) =>
        nowUtc > agent.LastReportUtc.AddMinutes(2.0 * agent.IntervalMinutes + 10);

    /// <summary>What <paramref name="roles"/> allow beyond <c>deployments.report</c>.</summary>
    public async Task<IReadOnlyList<string>> ExcessAsync(IEnumerable<string> roles, bool isAdmin, CancellationToken ct = default) =>
        [.. (isAdmin ? AppPermissions.All : await permissions.GetEffectivePermissionsAsync(roles, ct))
            .Where(p => p != AppPermissions.DeploymentsReport).Order(StringComparer.Ordinal)];

    /// <summary>
    /// Notes that an agent reported now. Audits <c>AgentAccessTooBroad</c> and logs a warning when its excess
    /// permissions appear or change, not on every report.
    /// </summary>
    public async Task SeenAsync(string subject, string name, int intervalMinutes, IReadOnlyList<string> excess, CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        name = name.Length > DeploymentReport.MaxReporterLength ? name[..DeploymentReport.MaxReporterLength] : name;
        var broad = string.Join(",", excess);

        var previous = await db.DeploymentAgents.AsNoTracking().Where(a => a.Subject == subject).Select(a => a.ExcessPermissions).SingleOrDefaultAsync(ct);
        // One statement, so an agent's first two reports arriving together make one row.
        await db.Database.ExecuteSqlAsync($"""
            INSERT INTO DeploymentAgents (Id, Subject, Name, IntervalMinutes, FirstReportUtc, LastReportUtc, ExcessPermissions)
            VALUES ({Guid.NewGuid()}, {subject}, {name}, {intervalMinutes}, {now}, {now}, {broad})
            ON CONFLICT (Subject) DO UPDATE SET Name = excluded.Name, IntervalMinutes = excluded.IntervalMinutes,
                LastReportUtc = excluded.LastReportUtc, ExcessPermissions = excluded.ExcessPermissions
            """, ct);

        if (broad.Length == 0 || broad == previous) return;
        logger.LogWarning("The agent {Agent} has more permissions than deployments.report: {Permissions}. Give it a reporting-only client.", name, broad);
        await auditLog.LogAsync("AgentAccessTooBroad", name, null, null, $"the agent's credential also allows: {string.Join(", ", excess)}", ct);
    }

    /// <summary>Every agent: those that need attention first, then by name.</summary>
    public async Task<IReadOnlyList<DeploymentAgentInfo>> ListAsync(CancellationToken ct = default)
    {
        var now = clock.GetUtcNow().UtcDateTime;
        var counts = (await db.DeploymentReports.AsNoTracking().GroupBy(r => new { r.ReporterSubject, r.State })
            .Select(g => new { g.Key.ReporterSubject, g.Key.State, Count = g.Count() }).ToListAsync(ct)).ToLookup(c => c.ReporterSubject);
        return [.. (await db.DeploymentAgents.AsNoTracking().ToListAsync(ct))
            .Select(a => new DeploymentAgentInfo(a.Id, a.Name, a.Subject, a.IntervalMinutes, a.FirstReportUtc, a.LastReportUtc, IsSilent(a, now),
                a.ExcessPermissions.Split(',', StringSplitOptions.RemoveEmptyEntries), counts[a.Subject].Sum(c => c.Count),
                counts[a.Subject].Where(c => c.State == DeploymentReportState.RenewalAvailable).Sum(c => c.Count),
                counts[a.Subject].Where(c => c.State == DeploymentReportState.Unknown).Sum(c => c.Count)))
            .OrderByDescending(a => a.Silent || a.ExcessPermissions.Count > 0).ThenBy(a => a.Name, StringComparer.OrdinalIgnoreCase)];
    }

    /// <summary>
    /// Forgets an agent that was taken out of use, with its reports; false when there is none. It does not block the
    /// client: an agent that still runs comes back with its next report.
    /// </summary>
    public async Task<bool> RemoveAsync(Guid id, string performedBy, CancellationToken ct = default)
    {
        if (await db.DeploymentAgents.SingleOrDefaultAsync(a => a.Id == id, ct) is not { } agent) return false;
        db.DeploymentAgents.Remove(agent);
        db.DeploymentReports.RemoveRange(await db.DeploymentReports.Where(r => r.ReporterSubject == agent.Subject).ToListAsync(ct));
        await db.SaveChangesAsync(ct);
        await auditLog.LogAsync("DeploymentAgentRemoved", performedBy, null, null, agent.Name, ct);
        return true;
    }
}
