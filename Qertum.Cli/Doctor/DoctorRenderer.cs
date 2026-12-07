using System.Text;

namespace Qertum.Cli.Doctor;

/// <summary>The two output forms: a text block per check, and camelCase-ready JSON.</summary>
internal static class DoctorRenderer
{
    public static string Table(DoctorReport report)
    {
        var text = new StringBuilder();
        foreach (var result in report.Results)
        {
            text.AppendLine($"{Label(result.Status),-5} {result.Id,-15} {result.Summary}");
            if (result.Status == DoctorStatus.Skipped)
                continue;
            foreach (var finding in result.Findings)
                text.AppendLine($"        - {finding}");
            if (result.Verified.Count > 0)
                text.AppendLine($"        verified:     {string.Join("; ", result.Verified)}");
            if (result.NotVerified.Count > 0)
                text.AppendLine($"        not verified: {string.Join("; ", result.NotVerified)}");
            if (result.Hint is not null)
                text.AppendLine($"        hint:         {result.Hint}");
        }

        text.AppendLine($"Summary: {report.Passed} passed, {report.Warnings} warning(s), {report.Failed} failed, {report.Skipped} skipped");
        return text.ToString();
    }

    public static DoctorJsonReport Json(DoctorReport report) => new(
        report.Results.Select(r => new DoctorJsonCheck(r.Id, r.Status.ToString().ToLowerInvariant(), r.Summary,
            r.Verified, r.NotVerified, r.Findings, r.Hint, r.Reason)).ToList(),
        new DoctorJsonSummary(report.Passed, report.Warnings, report.Failed, report.Skipped),
        report.ExitCode);

    private static string Label(DoctorStatus status) => status switch
    {
        DoctorStatus.Pass => "PASS",
        DoctorStatus.Warn => "WARN",
        DoctorStatus.Fail => "FAIL",
        _ => "SKIP"
    };
}

/// <summary><c>qca doctor --output json</c>: every check, the counts and the exit code.</summary>
internal sealed record DoctorJsonReport(List<DoctorJsonCheck> Checks, DoctorJsonSummary Summary, int ExitCode);

/// <summary>One check of <see cref="DoctorJsonReport"/>; <c>status</c> is <c>pass|warn|fail|skipped</c>.</summary>
internal sealed record DoctorJsonCheck(string Id, string Status, string Summary, IReadOnlyList<string> Verified,
    IReadOnlyList<string> NotVerified, IReadOnlyList<string> Findings, string? Hint, string? Reason);

/// <summary>The counts of <see cref="DoctorJsonReport"/>.</summary>
internal sealed record DoctorJsonSummary(int Passed, int Warnings, int Failed, int Skipped);
