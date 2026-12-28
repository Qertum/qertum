namespace Qertum.Services.Deployment.Probe;

/// <summary>What an endpoint served: the SHA-256 (lowercase hex) of its leaf and of each certificate it sent after the leaf.</summary>
public sealed record ServedCertificate(string LeafSha256, IReadOnlyList<string> ChainSha256)
{
    /// <summary>The names of the served leaf, read when the probe captured it (<see cref="CertificateMatchData.Names"/>).</summary>
    public IReadOnlyList<string> LeafNames { get; init; } = [];
}

/// <summary>A certificate Qertum issued for the probed name: its request, leaf fingerprint and start of validity.</summary>
public sealed record KnownLeaf(CertificateRequestId Id, string LeafSha256, DateTime ValidFrom);

/// <summary>Classifies a served certificate against the probe target's request.</summary>
public static class ProbeClassifier
{
    /// <summary>The state, whether Qertum issued what was served, and whether the served chain is one Qertum publishes.</summary>
    public sealed record Result(ProbeState State, bool ServedByQertum, bool? ChainMatches);

    /// <summary>
    /// <c>Current</c>: the target's leaf (or its PQC leaf). <c>Stale</c>: a Qertum leaf for the name that started before
    /// the target (an older renewal). <c>Other</c>: anything else; <see cref="Result.ServedByQertum"/> is true when it is a
    /// Qertum leaf at least as new as the target (another chain, such as an ACME re-order). <paramref name="publishedChainsSha256"/>
    /// lists each chain Qertum publishes for the issuer, intermediates first and the root last; the served chain matches
    /// one when it is equal, with or without the root.
    /// </summary>
    public static Result Classify(ServedCertificate served, CertificateRequest target, IReadOnlyList<KnownLeaf> knownForName,
        IReadOnlyList<IReadOnlyList<string>> publishedChainsSha256)
    {
        var leaf = served.LeafSha256;
        var chainMatches = ChainMatches(served.ChainSha256, publishedChainsSha256);
        if (Same(leaf, target.LeafSha256) || Same(leaf, target.PqcLeafSha256))
            return new Result(ProbeState.Current, true, chainMatches);

        var known = knownForName.FirstOrDefault(k => Same(leaf, k.LeafSha256));
        if (known is null)
            return new Result(ProbeState.Other, false, chainMatches);
        return target.ValidFrom is { } targetFrom && known.ValidFrom < targetFrom
            ? new Result(ProbeState.Stale, true, chainMatches)
            : new Result(ProbeState.Other, true, chainMatches);
    }

    private static bool Same(string a, string? b) => b is not null && string.Equals(a, b, StringComparison.OrdinalIgnoreCase);

    private static bool ChainMatches(IReadOnlyList<string> served, IReadOnlyList<IReadOnlyList<string>> published)
    {
        foreach (var chain in published)
        {
            if (chain.Count == 0) continue;
            // With or without the root; for a leaf signed by the root itself, "without" is the leaf alone.
            if (Equal(served, chain) || Equal(served, chain.Take(chain.Count - 1).ToList()))
                return true;
        }
        return false;
    }

    private static bool Equal(IReadOnlyList<string> a, IReadOnlyList<string> b) =>
        a.Count == b.Count && a.Zip(b).All(p => string.Equals(p.First, p.Second, StringComparison.OrdinalIgnoreCase));
}
