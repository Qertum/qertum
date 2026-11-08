using System.Text;

namespace Qertum.Cli;

/// <summary>
/// Wraps qca's stdout and stderr so text from the server cannot drive the terminal. Common names, notes, problem
/// details and other fields can be set by a lower-privileged API caller (or an ACME/EST client); printed raw, an
/// escape sequence could recolour, hide or rewrite what the operator sees, or trigger terminal features. Every C0
/// and C1 control character except line feed and tab, and the bidirectional overrides that reorder text, is
/// printed as <c>?</c>. JSON output is unaffected: the serializer already escapes control characters.
/// </summary>
internal sealed class TerminalSafeWriter(TextWriter inner) : TextWriter
{
    // Carriage return is kept only where the platform's own line ending uses it (Windows); elsewhere a lone CR in
    // server text would move the cursor to column 0 and overwrite what was printed before it.
    private static readonly bool KeepCarriageReturn = Environment.NewLine.Contains('\r');

    public override Encoding Encoding => inner.Encoding;
    public override IFormatProvider FormatProvider => inner.FormatProvider;
    [System.Diagnostics.CodeAnalysis.AllowNull]
    public override string NewLine { get => inner.NewLine; set => inner.NewLine = value; }

    /// <summary>The character as qca prints it: unchanged, or <c>?</c> for one that would steer the terminal.</summary>
    internal static char Neutralize(char c) =>
        c switch
        {
            '\n' or '\t' => c,
            '\r' when KeepCarriageReturn => c,
            < ' ' or (>= '\u007f' and <= '\u009f') => '?',
            >= '‪' and <= '‮' => '?',
            >= '⁦' and <= '⁩' => '?',
            _ => c
        };

    /// <summary>Returns <paramref name="text"/> with every character passed through <see cref="Neutralize"/>.</summary>
    internal static string Neutralize(string text)
    {
        foreach (var c in text)
        {
            if (Neutralize(c) != c)
                return string.Create(text.Length, text, static (span, source) =>
                {
                    for (var i = 0; i < source.Length; i++) span[i] = Neutralize(source[i]);
                });
        }
        return text;
    }

    public override void Write(char value) => inner.Write(Neutralize(value));
    public override void Write(string? value) { if (value is not null) inner.Write(Neutralize(value)); }
    public override void Write(char[] buffer, int index, int count) => Write(new string(buffer, index, count));
    public override void WriteLine(string? value) { Write(value); inner.WriteLine(); }
    public override void WriteLine() => inner.WriteLine();
    public override Task WriteAsync(char value) { Write(value); return Task.CompletedTask; }
    public override Task WriteAsync(string? value) { Write(value); return Task.CompletedTask; }
    public override Task WriteAsync(char[] buffer, int index, int count) { Write(buffer, index, count); return Task.CompletedTask; }
    public override Task WriteLineAsync(string? value) { WriteLine(value); return Task.CompletedTask; }
    public override Task WriteLineAsync() { WriteLine(); return Task.CompletedTask; }
    public override void Flush() => inner.Flush();
    public override Task FlushAsync() => inner.FlushAsync();
}
