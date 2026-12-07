using System.Reflection;
using System.Reflection.Emit;
using Qertum.Cli.Api;

namespace Qertum.Tests.Cli;

/// <summary>
/// qca is published with Native AOT, so it has no reflection-based JSON: every type it prints through
/// <see cref="CliApi.PrintJson{T}(T)"/> or <see cref="CliJson.PrintInfo{T}"/> needs source-generated metadata. Those two
/// look the type up at run time (the compiler cannot check it), so this test reads every call to them out of the
/// compiled CLI and checks each type argument resolves. An anonymous type or a contract type missing from
/// <c>ApiJsonContext</c>/<c>CliJsonContext</c> fails here rather than as "metadata was not provided" in a command.
/// </summary>
public sealed class CliJsonCoverageTests
{
    private static readonly Dictionary<short, OpCode> OpCodesByValue = typeof(OpCodes)
        .GetFields(BindingFlags.Public | BindingFlags.Static)
        .Select(f => (OpCode)f.GetValue(null)!)
        .ToDictionary(o => o.Value);

    [Fact]
    public void Every_type_qca_prints_has_source_generated_metadata()
    {
        var printed = PrintedTypes().ToList();

        // Guards the scan itself: qca prints dozens of types; finding none means the scan broke, not that all is well.
        Assert.True(printed.Count > 30, $"found only {printed.Count} printed types; the IL scan is broken");
        var missing = printed.Where(t => !CliJson.Print.TryGetTypeInfo(t, out _)).Select(t => t.ToString()).Distinct().ToList();
        Assert.True(missing.Count == 0, "no JSON metadata for: " + string.Join(", ", missing));
    }

    private static IEnumerable<Type> PrintedTypes()
    {
        var module = typeof(CliApi).Assembly.ManifestModule;
        const BindingFlags all = BindingFlags.Public | BindingFlags.NonPublic | BindingFlags.Instance | BindingFlags.Static | BindingFlags.DeclaredOnly;
        foreach (var type in module.GetTypes())
        {
            var methods = type.GetMethods(all).Cast<MethodBase>().Concat(type.GetConstructors(all));
            foreach (var method in methods)
            {
                var il = method.GetMethodBody()?.GetILAsByteArray();
                if (il is null) continue;
                var typeArgs = type.IsGenericType ? type.GetGenericArguments() : null;
                var methodArgs = method.IsGenericMethod ? method.GetGenericArguments() : null;
                foreach (var token in MethodTokens(il))
                {
                    MethodBase? callee;
                    try { callee = module.ResolveMethod(token, typeArgs, methodArgs); }
                    catch (ArgumentException) { continue; }
                    if (callee is MethodInfo { IsGenericMethod: true } m
                        && ((m.DeclaringType == typeof(CliApi) && m.Name == nameof(CliApi.PrintJson))
                            || (m.DeclaringType == typeof(CliJson) && m.Name == nameof(CliJson.PrintInfo))))
                    {
                        var arg = m.GetGenericArguments()[0];
                        if (!arg.IsGenericParameter) yield return arg;
                    }
                }
            }
        }
    }

    /// <summary>The metadata tokens of every call, callvirt, newobj and ldftn in a method body.</summary>
    private static IEnumerable<int> MethodTokens(byte[] il)
    {
        var i = 0;
        while (i < il.Length)
        {
            short value = il[i] == 0xFE ? (short)(0xFE00 | il[i + 1]) : il[i];
            i += il[i] == 0xFE ? 2 : 1;
            var op = OpCodesByValue[value];
            if (op == OpCodes.Call || op == OpCodes.Callvirt || op == OpCodes.Newobj || op == OpCodes.Ldftn)
                yield return BitConverter.ToInt32(il, i);
            i += op.OperandType switch
            {
                OperandType.InlineNone => 0,
                OperandType.ShortInlineBrTarget or OperandType.ShortInlineI or OperandType.ShortInlineVar => 1,
                OperandType.InlineVar => 2,
                OperandType.InlineI8 or OperandType.InlineR => 8,
                OperandType.InlineSwitch => 4 + 4 * BitConverter.ToInt32(il, i),
                _ => 4,
            };
        }
    }
}
