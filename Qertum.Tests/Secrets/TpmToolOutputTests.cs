using System.Security.Cryptography;
using Qertum.ServiceDefaults.Secrets;

namespace Qertum.Tests.Secrets;

[CollectionDefinition("TPM tool environment", DisableParallelization = true)]
public sealed class TpmToolEnvironmentCollection;

// PATH belongs to the process, so these tests run without any other test collection in parallel.
[Collection("TPM tool environment")]
public sealed class TpmToolOutputTests : IDisposable
{
    private readonly string _directory = Path.Combine(Path.GetTempPath(), "tpm tool output " + Guid.NewGuid().ToString("N"));
    private readonly string? _previousPath = Environment.GetEnvironmentVariable("PATH");

    [Fact]
    public void Unseal_ReadsBinaryKeyThroughAPipe_WithoutAPlaintextOutputFile()
    {
        var key = Enumerable.Range(0, 32).Select(i => (byte)(i * 7)).ToArray();
        PrepareTools(key);

        var protector = new TpmSecretProtector(_directory);

        Assert.DoesNotContain("-o", File.ReadAllLines(Path.Combine(_directory, "arguments")));
        var encrypted = protector.Protect("protected by piped key"u8.ToArray());
        var plain = new byte[encrypted.Length - 28];
        using var aes = new AesGcm(key, 16);
        aes.Decrypt(encrypted.AsSpan(0, 12), encrypted.AsSpan(28), encrypted.AsSpan(12, 16), plain);
        Assert.Equal("protected by piped key"u8.ToArray(), plain);
    }

    [Fact]
    public void Unseal_RejectsAnUnexpectedKeyLength()
    {
        PrepareTools(new byte[31]);

        Assert.Throws<InvalidOperationException>(() => new TpmSecretProtector(_directory));
    }

    [Fact]
    public void SealingANewWrappingKey_PassesTheSecretThroughStdin()
    {
        PrepareTools(new byte[32]);
        File.Delete(Path.Combine(_directory, "secret-storage", "tpm-sealed.blob"));
        WriteTool("tpm2_create", "dir=${0%/*}\nprintf '%s\\n' \"$@\" > \"$dir/create-arguments\"\n"
            + "while [ $# -gt 0 ]; do\ncase \"$1\" in -i) input=$2;; -u) pub=$2;; -r) priv=$2;; esac\nshift 2\ndone\n"
            + "if [ \"$input\" = - ]; then /bin/cat > \"$dir/key-fixture\"; else /bin/cat \"$input\" > \"$dir/key-fixture\"; fi\n"
            + "printf p > \"$pub\"\nprintf s > \"$priv\"\n");

        var protector = new TpmSecretProtector(_directory);

        var arguments = File.ReadAllLines(Path.Combine(_directory, "create-arguments"));
        Assert.Equal("-", arguments[Array.IndexOf(arguments, "-i") + 1]);
        var encrypted = protector.Protect("new TPM key"u8.ToArray());
        Assert.Equal("new TPM key"u8.ToArray(), protector.Unprotect(encrypted));
    }

    private void PrepareTools(byte[] key)
    {
        if (OperatingSystem.IsWindows())
        {
            Assert.Skip("TPM tool process stubs require a Unix shell.");
            return;
        }
        Directory.CreateDirectory(Path.Combine(_directory, "secret-storage"));
        File.WriteAllBytes(Path.Combine(_directory, "key-fixture"), key);
        using (var blob = new BinaryWriter(File.Create(Path.Combine(_directory, "secret-storage", "tpm-sealed.blob"))))
        {
            blob.Write(1); blob.Write((byte)1);
            blob.Write(1); blob.Write((byte)2);
        }
        WriteTool("tpm2_createprimary", "exit 0\n");
        WriteTool("tpm2_load", "exit 0\n");
        WriteTool("tpm2_unseal", "dir=${0%/*}\nprintf '%s\\n' \"$@\" > \"$dir/arguments\"\n"
            + "if [ \"${3:-}\" = -o ]; then /bin/cat \"$dir/key-fixture\" > \"$4\"; else /bin/cat \"$dir/key-fixture\"; fi\n");
        Environment.SetEnvironmentVariable("PATH", _directory + Path.PathSeparator + _previousPath);
    }

    private void WriteTool(string name, string script)
    {
        var path = Path.Combine(_directory, name);
        File.WriteAllText(path, "#!/bin/sh\n" + script);
        if (!OperatingSystem.IsWindows())
            File.SetUnixFileMode(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    public void Dispose()
    {
        Environment.SetEnvironmentVariable("PATH", _previousPath);
        if (Directory.Exists(_directory)) Directory.Delete(_directory, recursive: true);
    }
}
