import NIO
@preconcurrency import NIOSSH

extension SSHClient {
    /// Runs a command with access to **both** its output and its standard input.
    ///
    /// `executeCommandStream` gives you output only, and `withPTY` gives you a
    /// writer but allocates a pseudo-terminal — which echoes everything written
    /// back to the client and applies line-discipline translation. Neither is
    /// usable for piping bytes into a remote command: the echo alone doubles the
    /// traffic, and CR/LF translation corrupts anything binary.
    ///
    /// This is a plain `exec` channel with no PTY, so what is written is what
    /// arrives.
    ///
    /// Close the input with `finishInput()` when done, or a command reading
    /// until EOF — `cat`, `wc`, `dd` — never returns.
    public func withExecCommandStream<T>(
        _ command: String,
        environment: [SSHChannelRequestEvent.EnvironmentRequest] = [],
        perform: (_ stdin: ExecCommandInput, _ output: AsyncThrowingStream<ExecCommandOutput, Error>) async throws -> T
    ) async throws -> T {
        let (channel, output) = try await _executeCommandStream(
            environment: environment,
            mode: .command(command)
        )
        let input = ExecCommandInput(channel: channel)
        do {
            let result = try await perform(input, output)
            try? await channel.close()
            return result
        } catch {
            try? await channel.close()
            throw error
        }
    }
}

/// Writes to a running command's standard input.
public struct ExecCommandInput: Sendable {
    internal let channel: Channel

    /// Writes raw bytes to the command's stdin.
    public func write(_ buffer: ByteBuffer) async throws {
        try await channel.writeAndFlush(SSHChannelData(type: .channel, data: .byteBuffer(buffer)))
    }

    /// Sends EOF, so a command reading until end-of-input can finish.
    ///
    /// Half-close rather than a full close: the command still has output to send
    /// and its exit status to report, and closing the whole channel would
    /// discard both.
    public func finishInput() async throws {
        try await channel.close(mode: .output)
    }
}
