using System.Text.Json;
using Qertum.IdentityService.Stores;

namespace Qertum.IdentityService.Services;

/// <summary>The algorithm new tokens are signed with, and since when; kept in <c>token-signing.json</c> under the data path.</summary>
/// <param name="Algorithm">One of <see cref="Algorithms"/>.</param>
/// <param name="SinceUtc">When it was switched to; null when it was never switched.</param>
internal sealed record TokenSigningState(string Algorithm, DateTimeOffset? SinceUtc)
{
    public const string Rs256 = "RS256";

    /// <summary>The values <c>IdentityService:TokenSigningAlgorithm</c> takes.</summary>
    public static readonly IReadOnlyList<string> Algorithms = [Rs256, MlDsaSigningKey.Algorithm];

    /// <summary>
    /// How long the previous algorithm's keys stay published and accepted after a switch: longer than the longest-lived
    /// token (a refresh token, 14 days), so nobody is signed out, and finite, so the old algorithm ends.
    /// </summary>
    public static readonly TimeSpan Overlap = TimeSpan.FromDays(15);

    private const string FileName = "token-signing.json";

    /// <summary>True while the other algorithm's keys are still accepted.</summary>
    public bool OverlapsAt(DateTimeOffset now) => SinceUtc is { } since && now < since + Overlap;

    /// <summary>
    /// Records <paramref name="configured"/> when it differs from what is stored (nothing stored: RS256, what every
    /// earlier version used) and returns the state and the algorithm it replaced, if any.
    /// </summary>
    /// <exception cref="InvalidOperationException">The file cannot be read: guessing could end the overlap early.</exception>
    public static (TokenSigningState State, string? Replaced) Apply(string dataPath, string configured, DateTimeOffset now)
    {
        var path = Path.Combine(dataPath, FileName);
        var stored = new TokenSigningState(Rs256, null);
        if (File.Exists(path))
        {
            try
            {
                stored = JsonSerializer.Deserialize<TokenSigningState>(File.ReadAllBytes(path));
            }
            catch (JsonException)
            {
                stored = null;
            }
            if (stored is null || !Algorithms.Contains(stored.Algorithm))
                throw new InvalidOperationException(
                    $"{path} is damaged. Restore it from a backup, or delete it: everyone then signs in again if the algorithm was changed in the last {Overlap.Days} days.");
        }
        if (stored.Algorithm == configured) return (stored, null);

        var state = new TokenSigningState(configured, now);
        PrivateStoreFile.Write(path, stream => JsonSerializer.Serialize(stream, state));
        return (state, stored.Algorithm);
    }
}
