using Qertum.Cli;
using Qertum.Cli.Api;

namespace Qertum.Tests.Cli;

/// <summary>
/// Common names and other server fields can be set by a lower-privileged caller. qca printed them raw, so an ANSI
/// escape or a newline in a common name could recolour, hide or forge what an operator's `qca requests list` shows.
/// </summary>
public sealed class TerminalSafeWriterTests
{
    [Fact]
    public void EscapeSequencesAndBidiOverrides_PrintAsQuestionMarks()
    {
        using var inner = new StringWriter();
        using var writer = new TerminalSafeWriter(inner);

        writer.Write("a\u001b[2Jb\u0007c\u009bd‮e⁦f\r");

        Assert.Equal(Environment.NewLine.Contains('\r') ? "a?[2Jb?c?d?e?f\r" : "a?[2Jb?c?d?e?f?", inner.ToString());
    }

    [Fact]
    public void LineBreaksTabsAndOrdinaryText_PassUnchanged()
    {
        using var inner = new StringWriter();
        using var writer = new TerminalSafeWriter(inner);

        writer.WriteLine("Common Name\t: grön.example.com — ✓");

        Assert.Equal("Common Name\t: grön.example.com — ✓" + inner.NewLine, inner.ToString());
    }

    [Fact]
    public void TableCells_TurnLineBreaksIntoSpaces_SoARowCannotBeForged()
    {
        Assert.Equal("evil.example.com ok-looking", CliApi.Trunc("evil.example.com\nok-looking", 40));
        Assert.Equal("a ?[31mred", CliApi.Trunc("a\r\u001b[31mred", 40));
        Assert.Equal("abc…", CliApi.Trunc("abcdefgh", 4));
        Assert.Equal("-", CliApi.Trunc(null, 4));
    }
}
