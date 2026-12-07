namespace Qertum.Services;

/// <summary>Build identity and release notes of the running API server.</summary>
public sealed record ServerVersionResponse(
    string Version,
    string? Commit,
    string? ReleaseNotes);
