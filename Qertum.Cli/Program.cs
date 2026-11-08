using Qertum.Cli;

// Server-supplied text must not reach the terminal as control sequences (see TerminalSafeWriter).
Console.SetOut(new TerminalSafeWriter(Console.Out));
Console.SetError(new TerminalSafeWriter(Console.Error));

var parseResult = CliRoot.Build().Parse(args);
return await parseResult.InvokeAsync();
