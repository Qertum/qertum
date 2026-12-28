using Microsoft.IdentityModel.Tokens;

namespace Qertum.Services.Auth;

/// <summary>Which signature algorithms a host accepts on tokens from its identity provider.</summary>
public enum TokenSignaturePolicy
{
    /// <summary>RSA, ECDSA and ML-DSA signatures: any provider, also while it moves from one to the other.</summary>
    Compatible,

    /// <summary>ML-DSA only: a token with a classical signature is refused, whatever keys the provider publishes.</summary>
    PostQuantum
}

/// <summary>
/// The one place that decides how token signatures are checked, for the API's bearer tokens and the Web app's ID tokens.
/// Adds ML-DSA (RFC 9964) to what the token library verifies on its own.
/// </summary>
public static class TokenSignatures
{
    /// <summary>The ML-DSA algorithms of RFC 9964.</summary>
    public static IReadOnlyList<string> PostQuantumAlgorithms { get; } = ["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];

    private static readonly string[] Classical =
    [
        SecurityAlgorithms.RsaSha256, SecurityAlgorithms.RsaSha384, SecurityAlgorithms.RsaSha512,
        SecurityAlgorithms.RsaSsaPssSha256, SecurityAlgorithms.RsaSsaPssSha384, SecurityAlgorithms.RsaSsaPssSha512,
        SecurityAlgorithms.EcdsaSha256, SecurityAlgorithms.EcdsaSha384, SecurityAlgorithms.EcdsaSha512
    ];

    /// <summary>The algorithms <paramref name="policy"/> accepts. Never <c>none</c> or a shared-secret (HS) algorithm.</summary>
    public static IReadOnlyList<string> Allowed(TokenSignaturePolicy policy) => policy switch
    {
        TokenSignaturePolicy.Compatible => [.. Classical, .. PostQuantumAlgorithms],
        TokenSignaturePolicy.PostQuantum => PostQuantumAlgorithms,
        _ => throw new ArgumentOutOfRangeException(nameof(policy), policy, "Unknown token signature policy.")
    };

    /// <summary>Applies <paramref name="policy"/> and the ML-DSA verifier to <paramref name="parameters"/>.</summary>
    public static void Apply(TokenValidationParameters parameters, TokenSignaturePolicy policy)
    {
        parameters.ValidAlgorithms = Allowed(policy);
        parameters.CryptoProviderFactory = new CryptoProviderFactory { CustomCryptoProvider = new MlDsaCryptoProvider() };
    }
}
