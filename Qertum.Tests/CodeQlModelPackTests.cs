using System.Reflection;
using System.Text.RegularExpressions;
using Qertum.QueueConsumer.UpdateCheck;
using Qertum.Services;

namespace Qertum.Tests;

/// <summary>
/// The CodeQL model pack (.github/codeql/extensions/qertum-csharp-models) tells CodeQL which of our functions make a
/// value safe for a log line. A model that names a method that no longer exists silently stops working, and a model
/// on an instance method also covers every call CodeQL might dispatch to it (a ToString() model made every
/// object.ToString() call a barrier), so both are pinned here; what each modelled method does is pinned by its own
/// tests (LogTextTests, AuditSingleLineTests, UpdateCheckJobHandlerTests).
/// </summary>
public sealed partial class CodeQlModelPackTests
{
    private static readonly Assembly[] Assemblies =
        [typeof(LogText).Assembly, typeof(UpdateCheckJobHandler).Assembly];

    [Fact]
    public void EveryBarrierModel_NamesAStaticMethodThatExists()
    {
        var rows = BarrierRows();
        Assert.NotEmpty(rows);
        foreach (var (ns, type, name, signature) in rows)
        {
            var found = Assemblies.Select(a => a.GetType($"{ns}.{type}")).FirstOrDefault(t => t is not null);
            Assert.True(found is not null, $"model names {ns}.{type}, which no assembly defines");
            var parameters = signature.Trim('(', ')').Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries);
            var method = found!.GetMethods(BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Static | BindingFlags.Instance | BindingFlags.DeclaredOnly)
                .FirstOrDefault(m => m.Name == name
                    && m.GetParameters().Select(p => p.ParameterType.FullName).SequenceEqual(parameters));
            Assert.True(method is not null, $"model names {ns}.{type}.{name}{signature}, which does not exist");
            Assert.True(method!.IsStatic, $"model names the instance method {ns}.{type}.{name}: model static methods only");
            Assert.Equal(typeof(string), method.ReturnType);
        }
    }

    private static List<(string Namespace, string Type, string Name, string Signature)> BarrierRows()
    {
        var path = Path.Combine(FindRepoRoot(), ".github", "codeql", "extensions", "qertum-csharp-models", "models",
            "log-injection-barriers.model.yml");
        return File.ReadLines(path)
            .Select(line => BarrierRow().Match(line))
            .Where(m => m.Success)
            .Select(m => (m.Groups[1].Value, m.Groups[2].Value, m.Groups[3].Value, m.Groups[4].Value))
            .ToList();
    }

    [GeneratedRegex("""^\s*- \["([^"]+)", "([^"]+)", false, "([^"]+)", "(\([^"]*\))", "", "ReturnValue", "log-injection", "manual"\]""")]
    private static partial Regex BarrierRow();

    private static string FindRepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "Qertum.sln")))
                return dir.FullName;
        }

        throw new InvalidOperationException("Could not locate Qertum.sln above " + AppContext.BaseDirectory);
    }
}
