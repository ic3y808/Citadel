import NIO
@preconcurrency import NIOSSH

extension SSHClient {
    /// Serves an SSH agent to the remote host for the duration of `perform`.
    ///
    /// This is the client half of OpenSSH's `ssh -A`. Once registered, ask for
    /// forwarding on a session with `withPTY(..., requestAgentForwarding: true)`;
    /// the server then opens `auth-agent@openssh.com` channels back, and
    /// `handleChannel` answers the agent protocol on each one.
    ///
    /// The private key never travels. The remote host can ask this agent for
    /// signatures; it can never ask it for a key. That is the whole security
    /// argument for agent forwarding, and it only holds if the agent is careful
    /// about which requests it honours — see the note on forwarding to hosts you
    /// do not trust in OpenSSH's own documentation.
    ///
    /// Registration is scoped to `perform` and torn down afterwards, so an
    /// agent channel arriving later is refused rather than silently served.
    public func withAgentForwarding<T: Sendable>(
        handleChannel: @escaping @Sendable (Channel) -> EventLoopFuture<Void>,
        perform: () async throws -> T
    ) async throws -> T {
        session.inboundChannelHandler.registerAuthAgent(handler: handleChannel)
        defer { session.inboundChannelHandler.unregisterAuthAgent() }
        return try await perform()
    }

    /// Registers the agent without a scope, for callers whose session lifetime
    /// is managed elsewhere. Pair with `disableAgentForwarding()`.
    public func enableAgentForwarding(
        handleChannel: @escaping @Sendable (Channel) -> EventLoopFuture<Void>
    ) {
        session.inboundChannelHandler.registerAuthAgent(handler: handleChannel)
    }

    public func disableAgentForwarding() {
        session.inboundChannelHandler.unregisterAuthAgent()
    }
}
