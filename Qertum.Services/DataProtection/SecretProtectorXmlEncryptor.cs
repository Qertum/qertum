using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.Internal;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Qertum.ServiceDefaults.Secrets;

namespace Qertum.Services.DataProtection;

/// <summary>
/// Adapts <see cref="ISecretProtector"/> to ASP.NET Data Protection's key-ring encryption
/// extension point. The key ring's own XML files are otherwise unencrypted on disk — this is
/// what closes that gap, and by extension protects everything the key ring itself decrypts (the
/// CA private key, webhook secrets, EAB MAC keys), since those flow through the same key ring.
/// </summary>
internal sealed class SecretProtectorXmlEncryptor : IXmlEncryptor, IXmlDecryptor
{
    private readonly ISecretProtector protector;

    public SecretProtectorXmlEncryptor(ISecretProtector protector) => this.protector = protector;

    /// <summary>
    /// What Data Protection calls to build the decryptor named in a key file: it activates the type with a constructor
    /// taking <see cref="IServiceProvider"/>, or a parameterless one.
    /// </summary>
    public SecretProtectorXmlEncryptor(IServiceProvider services) : this(services.GetRequiredService<ISecretProtector>()) { }

    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        var plaintextBytes = System.Text.Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        var ciphertextBytes = protector.Protect(plaintextBytes);

        var encryptedElement = new XElement("encryptedSecret",
            new XAttribute("provider", "Qertum.ISecretProtector"),
            Convert.ToBase64String(ciphertextBytes));

        return new EncryptedXmlInfo(encryptedElement, typeof(SecretProtectorXmlEncryptor));
    }

    public XElement Decrypt(XElement encryptedElement)
    {
        var ciphertextBytes = Convert.FromBase64String(encryptedElement.Value);
        var plaintextBytes = protector.Unprotect(ciphertextBytes);
        return XElement.Parse(System.Text.Encoding.UTF8.GetString(plaintextBytes));
    }
}

public static class DataProtectionBuilderExtensions
{
    /// <summary>
    /// Encrypts the Data Protection key ring's own XML files with <paramref name="protector"/>. Data Protection takes its
    /// encryptor from <see cref="KeyManagementOptions.XmlEncryptor"/> only; an <c>IXmlEncryptor</c> registered as a
    /// service is ignored, which left every key file in plain text until 1.0.0-rc4. Decrypting activates
    /// <see cref="SecretProtectorXmlEncryptor"/> from the service provider by the type name written into each file, so
    /// the protector is registered as a service as well.
    /// </summary>
    public static IDataProtectionBuilder ProtectKeysWithSecretProtector(
        this IDataProtectionBuilder builder, ISecretProtector protector)
    {
        builder.Services.AddSingleton(protector);
        builder.Services.Configure<KeyManagementOptions>(options => options.XmlEncryptor = new SecretProtectorXmlEncryptor(protector));
        // Data Protection's own activator stays in charge of every other type; it is wrapped, not replaced.
        var inner = builder.Services.LastOrDefault(d => d.ServiceType == typeof(IActivator));
        builder.Services.Replace(ServiceDescriptor.Singleton<IActivator>(services =>
            new VersionTolerantActivator(services, inner is null ? null : CreateInner(services, inner))));
        return builder;
    }

    private static IActivator CreateInner(IServiceProvider services, ServiceDescriptor descriptor) =>
        descriptor.ImplementationInstance as IActivator
        ?? descriptor.ImplementationFactory?.Invoke(services) as IActivator
        ?? (IActivator)ActivatorUtilities.CreateInstance(services, descriptor.ImplementationType!);
}

/// <summary>
/// Builds the decryptor a key file names. Data Protection writes the decryptor's assembly-qualified name into every
/// key file, and release images carry the release as assembly version, so a key file from 1.1.0 names
/// <c>Qertum.Services, Version=1.1.0.0</c>: an image whose <c>Qertum.Services</c> has a lower version (a dev build is
/// 1.0.0.0, a rollback is older) could not load it and the CA key became unreadable. Qertum's own decryptor is
/// therefore matched by type and assembly name with the version ignored; any other name, Qertum's or not, goes to
/// Data Protection's activator unchanged, so no other type becomes loadable from a key file.
/// </summary>
internal sealed class VersionTolerantActivator(IServiceProvider services, IActivator? inner) : IActivator
{
    private static readonly string DecryptorType = typeof(SecretProtectorXmlEncryptor).FullName!;
    private static readonly string DecryptorAssembly = typeof(SecretProtectorXmlEncryptor).Assembly.GetName().Name!;

    public object CreateInstance(Type expectedBaseType, string implementationTypeName)
    {
        if (IsOurDecryptor(implementationTypeName) && expectedBaseType.IsAssignableFrom(typeof(SecretProtectorXmlEncryptor)))
            return new SecretProtectorXmlEncryptor(services);
        if (inner is not null)
            return inner.CreateInstance(expectedBaseType, implementationTypeName);
        throw new InvalidOperationException($"No activator for '{implementationTypeName}'.");
    }

    /// <summary>The name is SecretProtectorXmlEncryptor in Qertum.Services, whatever version, culture or key token follows.</summary>
    internal static bool IsOurDecryptor(string implementationTypeName)
    {
        var parts = implementationTypeName.Split(',', StringSplitOptions.TrimEntries);
        return parts.Length >= 2 && parts[0] == DecryptorType && parts[1] == DecryptorAssembly;
    }
}
