using Qertum.Services;
using Qertum.Services.Deployment.Probe;
using CertificateRequest = Qertum.Services.CertificateRequest;

namespace Qertum.Tests.Deployment;

public sealed class ProbeClassifierTests
{
    private static readonly DateTime Issued = new(2026, 12, 1, 0, 0, 0, DateTimeKind.Utc);
    private static readonly CertificateRequest Target = new()
    {
        CommonName = "www.contoso.local", RequestedBy = "seed", Status = CertificateRequestStatus.Issued,
        LeafSha256 = "aa", PqcLeafSha256 = "bb", ValidFrom = Issued
    };

    private static readonly KnownLeaf Older = new(new CertificateRequestId(Guid.NewGuid()), "old", Issued.AddDays(-90));
    private static readonly KnownLeaf Newer = new(new CertificateRequestId(Guid.NewGuid()), "new", Issued.AddDays(3));
    private static readonly IReadOnlyList<IReadOnlyList<string>> Published = [["int", "root"]];

    private static ProbeClassifier.Result Classify(string leaf, params string[] chain) =>
        ProbeClassifier.Classify(new ServedCertificate(leaf, chain), Target, [Older, Newer], Published);

    [Fact]
    public void ServedThisLeaf_IsCurrent() =>
        Assert.Equal(new ProbeClassifier.Result(ProbeState.Current, true, true), Classify("aa", "int"));

    [Fact]
    public void ServedPqcLeaf_IsCurrent() => Assert.Equal(ProbeState.Current, Classify("bb").State);

    [Fact]
    public void ServedOlderQertumLeaf_IsStale()
    {
        var result = Classify("old", "int");
        Assert.Equal(ProbeState.Stale, result.State);
        Assert.True(result.ServedByQertum);
    }

    [Fact]
    public void ServedNewerQertumLeafFromAnotherChain_IsOther_ServedByQertum()
    {
        var result = Classify("new", "int");
        Assert.Equal(ProbeState.Other, result.State);
        Assert.True(result.ServedByQertum);
    }

    [Fact]
    public void ServedUnknown_IsOther()
    {
        var result = Classify("someone-else", "their-int");
        Assert.Equal(ProbeState.Other, result.State);
        Assert.False(result.ServedByQertum);
        Assert.False(result.ChainMatches);
    }

    [Theory]
    [InlineData(true, "int")]
    [InlineData(true, "int", "root")]
    [InlineData(false)]
    [InlineData(false, "root")]
    [InlineData(false, "int", "extra")]
    public void ChainEqualToAnyPublishedChain_Matches(bool matches, params string[] chain) =>
        Assert.Equal(matches, Classify("aa", chain).ChainMatches);

    // A leaf signed by the root itself: the correct server sends the leaf alone, or the leaf and the root.
    [Theory]
    [InlineData(true)]
    [InlineData(true, "root")]
    [InlineData(false, "int")]
    public void RootIssuer_ServedChainWithOrWithoutTheRoot_Matches(bool matches, params string[] chain) =>
        Assert.Equal(matches, ProbeClassifier.Classify(new ServedCertificate("aa", chain), Target, [], [["root"]]).ChainMatches);

    [Fact]
    public void FingerprintsCompareIgnoringCase() => Assert.Equal(ProbeState.Current, Classify("AA").State);
}
