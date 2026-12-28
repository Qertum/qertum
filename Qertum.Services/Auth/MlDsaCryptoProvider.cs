using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Qertum.Services.Auth;

/// <summary>
/// Verifies ML-DSA token signatures with the public keys of a provider's key set (RFC 9964, <c>kty</c> <c>AKP</c>).
/// Bouncy Castle on every platform: .NET's own ML-DSA is missing on some (macOS), and one path behaves the same
/// everywhere. It never signs.
/// </summary>
internal sealed class MlDsaCryptoProvider : ICryptoProvider
{
    private const string KeyType = "AKP";

    private static MLDsaParameters? ParametersOf(string? algorithm) => algorithm switch
    {
        "ML-DSA-44" => MLDsaParameters.ml_dsa_44,
        "ML-DSA-65" => MLDsaParameters.ml_dsa_65,
        "ML-DSA-87" => MLDsaParameters.ml_dsa_87,
        _ => null
    };

    /// <summary>
    /// True only for verifying with a public key whose own <c>alg</c> is the token's: the key decides the algorithm, so a
    /// token cannot pick another one. Everything else falls through to the library, which knows no ML-DSA for such a key.
    /// </summary>
    public bool IsSupportedAlgorithm(string algorithm, params object[] args) =>
        args is [JsonWebKey key, ..] && args is not [_, true, ..] && PublicKey(key, algorithm) is not null;

    /// <inheritdoc />
    public object Create(string algorithm, params object[] args) =>
        args is [JsonWebKey key, ..] && args is not [_, true, ..] && PublicKey(key, algorithm) is { } publicKey
            ? new Verifier(key, algorithm, publicKey)
            : throw new NotSupportedException($"No ML-DSA verifier for algorithm '{algorithm}' and this key.");

    /// <inheritdoc />
    public void Release(object cryptoInstance) => (cryptoInstance as IDisposable)?.Dispose();

    /// <summary>The key's public part, or null when it is not a well-formed public ML-DSA key for <paramref name="algorithm"/>.</summary>
    private static MLDsaPublicKeyParameters? PublicKey(JsonWebKey key, string algorithm)
    {
        if (ParametersOf(algorithm) is not { } parameters || key.Kty != KeyType || key.Alg != algorithm || string.IsNullOrEmpty(key.Pub)
            || !string.IsNullOrEmpty(key.Priv))   // a published private key is compromised
            return null;
        try
        {
            return MLDsaPublicKeyParameters.FromEncoding(parameters, Base64UrlEncoder.DecodeBytes(key.Pub));
        }
        catch (Exception ex) when (ex is FormatException or ArgumentException)
        {
            return null;
        }
    }

    private sealed class Verifier(SecurityKey key, string algorithm, MLDsaPublicKeyParameters publicKey) : SignatureProvider(key, algorithm)
    {
        public override bool Verify(byte[] input, byte[] signature) => Verify(input, 0, input.Length, signature, 0, signature.Length);

        public override bool Verify(byte[] input, int inputOffset, int inputLength, byte[] signature, int signatureOffset, int signatureLength)
        {
            var verifier = new MLDsaSigner(publicKey.Parameters, deterministic: false);
            verifier.Init(forSigning: false, publicKey);
            verifier.BlockUpdate(input, inputOffset, inputLength);
            return verifier.VerifySignature(signature.AsSpan(signatureOffset, signatureLength).ToArray());
        }

        public override byte[] Sign(byte[] input) => throw new NotSupportedException("This provider only verifies.");

        protected override void Dispose(bool disposing) { }
    }
}
