using System.Security.Cryptography;
using System.Text;
using Microsoft.IdentityModel.Tokens;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Signers;

namespace Qertum.IdentityService.Services;

/// <summary>
/// An ML-DSA-65 token-signing key (RFC 9964) for OpenIddict. Bouncy Castle on every platform, because .NET's own ML-DSA
/// is missing on some. <see cref="PublicJwk"/> is the only form that leaves the process.
/// </summary>
internal sealed class MlDsaSigningKey : AsymmetricSecurityKey
{
    public const string Algorithm = "ML-DSA-65";

    private static readonly MLDsaParameters Parameters = MLDsaParameters.ml_dsa_65;
    private readonly MLDsaPrivateKeyParameters _privateKey;
    private readonly MLDsaPublicKeyParameters _publicKey;
    private readonly string _public;

    /// <param name="seed">The 32-byte private seed all key material is derived from (FIPS 204).</param>
    public MlDsaSigningKey(byte[] seed)
    {
        _privateKey = MLDsaPrivateKeyParameters.FromSeed(Parameters, seed);
        _publicKey = _privateKey.GetPublicKey();
        _public = Base64UrlEncoder.Encode(_publicKey.GetEncoded());
        // The RFC 7638 thumbprint, over the members RFC 9964 names, in lexicographic order.
        KeyId = Base64UrlEncoder.Encode(SHA256.HashData(
            Encoding.UTF8.GetBytes($$"""{"alg":"{{Algorithm}}","kty":"AKP","pub":"{{_public}}"}""")));
        CryptoProviderFactory = new Factory();
    }

    /// <summary>The key set entry: public members only.</summary>
    public IReadOnlyDictionary<string, string> PublicJwk => new Dictionary<string, string>
    {
        ["kty"] = "AKP", ["use"] = "sig", ["alg"] = Algorithm, ["kid"] = KeyId, ["pub"] = _public
    };

    public override int KeySize => 192;

    public override PrivateKeyStatus PrivateKeyStatus => PrivateKeyStatus.Exists;

    [Obsolete("Overrides an obsolete member; use PrivateKeyStatus.")]
    public override bool HasPrivateKey => true;

    private sealed class Factory : CryptoProviderFactory
    {
        public override bool IsSupportedAlgorithm(string algorithm, SecurityKey key) => algorithm == Algorithm && key is MlDsaSigningKey;

        public override SignatureProvider CreateForSigning(SecurityKey key, string algorithm) => Create(key, algorithm);

        public override SignatureProvider CreateForSigning(SecurityKey key, string algorithm, bool cacheProvider) => Create(key, algorithm);

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm) => Create(key, algorithm);

        public override SignatureProvider CreateForVerifying(SecurityKey key, string algorithm, bool cacheProvider) => Create(key, algorithm);

        // The base class releases by its cache; these are never cached and hold nothing to free.
        public override void ReleaseSignatureProvider(SignatureProvider signatureProvider) => signatureProvider.Dispose();

        private SignatureProvider Create(SecurityKey key, string algorithm) =>
            IsSupportedAlgorithm(algorithm, key)
                ? new Provider((MlDsaSigningKey)key)
                : throw new NotSupportedException($"An ML-DSA key does not support the algorithm '{algorithm}'.");
    }

    private sealed class Provider(MlDsaSigningKey key) : SignatureProvider(key, MlDsaSigningKey.Algorithm)
    {
        public override byte[] Sign(byte[] input)
        {
            var signer = new MLDsaSigner(Parameters, deterministic: false);
            signer.Init(forSigning: true, key._privateKey);
            signer.BlockUpdate(input, 0, input.Length);
            return signer.GenerateSignature();
        }

        public override bool Sign(ReadOnlySpan<byte> data, Span<byte> destination, out int bytesWritten)
        {
            var signature = Sign(data.ToArray());
            bytesWritten = signature.Length;
            return signature.AsSpan().TryCopyTo(destination);
        }

        public override bool Verify(byte[] input, byte[] signature) => Verify(input, 0, input.Length, signature, 0, signature.Length);

        public override bool Verify(byte[] input, int inputOffset, int inputLength, byte[] signature, int signatureOffset, int signatureLength)
        {
            var verifier = new MLDsaSigner(Parameters, deterministic: false);
            verifier.Init(forSigning: false, key._publicKey);
            verifier.BlockUpdate(input, inputOffset, inputLength);
            return verifier.VerifySignature(signature.AsSpan(signatureOffset, signatureLength).ToArray());
        }

        protected override void Dispose(bool disposing) { }
    }
}
