// Entry point. Spike modes that need no terminal run over a bare AppKit window; everything else,
// including the `--self-test` and `--launch-check` regression checks, runs the real app.
let mode = CommandLine.arguments.dropFirst().first
if let mode, ["--agent-test", "--ai-test", "--eject-test"].contains(mode) {
    Spike.run(mode)
} else {
    SShailerApp.main()
}
