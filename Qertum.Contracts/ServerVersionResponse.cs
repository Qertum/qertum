namespace Qertum.Services;

/// <summary>Build identity and release notes of the running API server.</summary>
public sealed record ServerVersionResponse(
    string Version,
    string? Commit,
    string? ReleaseNotes)
{
    /// <summary>The optional update check's state; null where the server does not report it.</summary>
    public UpdateCheckInfo? Update { get; init; }
}
