using System.Globalization;

namespace Qertum.Services;

/// <summary>
/// A release version <c>X.Y.Z</c> or <c>X.Y.Z-label</c>, ordered by Semantic Versioning precedence.
/// Parsing is strict: numeric parts without leading zeros, a label of <c>[0-9A-Za-z.-]</c> with no empty
/// identifier, an optional leading <c>v</c>, at most <see cref="MaxLength"/> characters, no build metadata.
/// </summary>
/// <param name="Major">Major version.</param>
/// <param name="Minor">Minor version.</param>
/// <param name="Patch">Patch version.</param>
/// <param name="Label">Prerelease label without the hyphen, or null for a final release.</param>
public sealed record ReleaseVersion(int Major, int Minor, int Patch, string? Label) : IComparable<ReleaseVersion>
{
    /// <summary>Longest accepted text, including a leading <c>v</c>.</summary>
    public const int MaxLength = 64;

    /// <summary>Parses <paramref name="text"/>; false (and null) for anything that is not a strict release version.</summary>
    public static bool TryParse(string? text, out ReleaseVersion? version)
    {
        version = null;
        if (string.IsNullOrEmpty(text) || text.Length > MaxLength) return false;
        var span = text.AsSpan();
        if (span[0] == 'v') span = span[1..];

        string? label = null;
        var dash = span.IndexOf('-');
        if (dash >= 0)
        {
            var labelSpan = span[(dash + 1)..];
            if (labelSpan.Length == 0) return false;
            foreach (var part in labelSpan.ToString().Split('.'))
            {
                if (part.Length == 0) return false;
                foreach (var c in part)
                    if (!char.IsAsciiLetterOrDigit(c) && c != '-') return false;
            }
            label = labelSpan.ToString();
            span = span[..dash];
        }

        var numbers = span.ToString().Split('.');
        if (numbers.Length != 3) return false;
        var values = new int[3];
        for (var i = 0; i < 3; i++)
            if (!TryNumber(numbers[i], out values[i])) return false;

        version = new ReleaseVersion(values[0], values[1], values[2], label);
        return true;
    }

    private static bool TryNumber(string text, out int value)
    {
        value = 0;
        if (text.Length == 0 || (text.Length > 1 && text[0] == '0')) return false;
        foreach (var c in text)
            if (!char.IsAsciiDigit(c)) return false;
        return int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value);
    }

    /// <inheritdoc />
    public int CompareTo(ReleaseVersion? other)
    {
        if (other is null) return 1;
        var c = Major.CompareTo(other.Major);
        if (c != 0) return c;
        c = Minor.CompareTo(other.Minor);
        if (c != 0) return c;
        c = Patch.CompareTo(other.Patch);
        if (c != 0) return c;
        if (Label is null) return other.Label is null ? 0 : 1;
        if (other.Label is null) return -1;

        var left = Label.Split('.');
        var right = other.Label.Split('.');
        for (var i = 0; i < Math.Min(left.Length, right.Length); i++)
        {
            var leftNumeric = left[i].All(char.IsAsciiDigit);
            var rightNumeric = right[i].All(char.IsAsciiDigit);
            if (leftNumeric && rightNumeric)
            {
                // Compare by length first so identifiers longer than an int never overflow.
                c = left[i].TrimStart('0').Length.CompareTo(right[i].TrimStart('0').Length);
                if (c == 0) c = string.CompareOrdinal(left[i].TrimStart('0'), right[i].TrimStart('0'));
            }
            else if (leftNumeric) c = -1;
            else if (rightNumeric) c = 1;
            else c = string.CompareOrdinal(left[i], right[i]);
            if (c != 0) return c;
        }
        return left.Length.CompareTo(right.Length);
    }

    /// <summary>The canonical text, without a leading <c>v</c>.</summary>
    public override string ToString() =>
        string.Create(CultureInfo.InvariantCulture, $"{Major}.{Minor}.{Patch}") + (Label is null ? "" : "-" + Label);
}
