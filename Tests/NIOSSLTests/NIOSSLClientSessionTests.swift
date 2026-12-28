//===----------------------------------------------------------------------===//
//
// This source file is an addition of the fork crusell/swift-nio-ssl and is not part of the
// SwiftNIO open source project.
//
// Licensed under Apache License v2.0
//
// See LICENSE.txt for license information
//
// SPDX-License-Identifier: Apache-2.0
//
//===----------------------------------------------------------------------===//

import NIOConcurrencyHelpers
import NIOCore
import NIOEmbedded
import NIOTLS
import Testing

@_implementationOnly import CNIOBoringSSL

@testable import NIOSSL

@Suite
struct NIOSSLClientSessionTests {
    /// Connects a client and a server in memory. Returns whether the session was resumed and the sessions received.
    private func connect(
        _ contexts: (client: NIOSSLContext, server: NIOSSLContext),
        offering session: NIOSSLClientSession?
    ) throws -> (resumed: Bool, sessions: [NIOSSLClientSession]) {
        let sessions = NIOLockedValueBox<[NIOSSLClientSession]>([])
        let handler = try NIOSSLClientHandler(context: contexts.client, serverHostname: "localhost")
        handler.configureSessionResumption(offering: session) { new in sessions.withLockedValue { $0.append(new) } }
        let channel = BackToBackEmbeddedChannel()
        try channel.client.pipeline.syncOperations.addHandler(handler)
        try channel.server.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: contexts.server))
        try channel.connectInMemory()
        let resumed = handler.resumedSession
        // A TLS 1.3 server sends its tickets with its first data.
        channel.server.writeAndFlush(ByteBuffer(string: "x"), promise: nil)
        try channel.interactInMemory()
        channel.client.close(promise: nil)
        try channel.interactInMemory()
        return (resumed, sessions.withLockedValue { $0 })
    }

    private func contexts(version: TLSVersion) throws -> (client: NIOSSLContext, server: NIOSSLContext) {
        (
            client: try NIOSSLContext(configuration: certificateClientConfiguration(maximumTLSVersion: version)),
            server: try NIOSSLContext(configuration: certificateServerConfiguration(maximumTLSVersion: version))
        )
    }

    @Test(arguments: [TLSVersion.tlsv12, .tlsv13])
    func anOfferedSessionIsResumed(version: TLSVersion) throws {
        let contexts = try self.contexts(version: version)
        let first = try self.connect(contexts, offering: nil)
        #expect(!first.resumed)
        let session = try #require(first.sessions.last)
        #expect(try self.connect(contexts, offering: session).resumed)
    }

    @Test(arguments: [TLSVersion.tlsv12, .tlsv13])
    func aServerThatDoesNotKnowTheSessionGetsAFullHandshake(version: TLSVersion) throws {
        let contexts = try self.contexts(version: version)
        let session = try #require(try self.connect(contexts, offering: nil).sessions.last)
        // Same certificate, but new ticket keys.
        let other = (client: contexts.client, server: try NIOSSLContext(configuration: contexts.server.configuration))
        #expect(try !self.connect(other, offering: session).resumed)
    }

    @Test func aSessionFromAnotherContextIsRefused() async {
        await #expect(processExitsWith: .failure) {
            let tests = NIOSSLClientSessionTests()
            let contexts = try tests.contexts(version: .tlsv13)
            let session = try #require(try tests.connect(contexts, offering: nil).sessions.last)
            let other = (client: try tests.contexts(version: .tlsv13).client, server: contexts.server)
            _ = try tests.connect(other, offering: session)
        }
    }

    @Test func theCallbackMayCloseTheChannel() throws {
        final class Recorder: ChannelInboundHandler {
            typealias InboundIn = ByteBuffer
            let events: NIOLockedValueBox<[String]>
            init(_ events: NIOLockedValueBox<[String]>) { self.events = events }
            func userInboundEventTriggered(context: ChannelHandlerContext, event: Any) {
                if case .some(.handshakeCompleted) = event as? TLSUserEvent {
                    self.events.withLockedValue { $0.append("handshake") }
                }
            }
            func channelInactive(context: ChannelHandlerContext) {
                self.events.withLockedValue { $0.append("inactive") }
            }
        }
        let contexts = try self.contexts(version: .tlsv12)
        let events = NIOLockedValueBox<[String]>([])
        let channel = BackToBackEmbeddedChannel()
        let pipeline = channel.client.pipeline
        let handler = try NIOSSLClientHandler(context: contexts.client, serverHostname: "localhost")
        handler.configureSessionResumption(offering: nil) { _ in
            events.withLockedValue { $0.append("session") }
            pipeline.close(promise: nil)
        }
        try pipeline.syncOperations.addHandlers([handler, Recorder(events)])
        try channel.server.pipeline.syncOperations.addHandler(NIOSSLServerHandler(context: contexts.server))
        try channel.connectInMemory()
        try channel.interactInMemory()
        #expect(events.withLockedValue { $0 } == ["handshake", "session", "inactive"])
    }

    @Test func serverCachingStaysOn() throws {
        let mode = try self.contexts(version: .tlsv13).server._testOnly_withUnsafeSSLContext {
            SSL_CTX_get_session_cache_mode($0)
        }
        // Server caching is BoringSSL's default. No other flag may be set, such as one that turns its store off.
        #expect(mode == SSL_SESS_CACHE_BOTH)
    }

    @Test func aClosedConnectionReleasesTheCallback() throws {
        final class Token: Sendable {}
        weak var weakToken: Token?
        let handler = try NIOSSLClientHandler(
            context: self.contexts(version: .tlsv13).client,
            serverHostname: "localhost"
        )
        try {
            let token = Token()
            weakToken = token
            handler.configureSessionResumption(offering: nil) { _ in withExtendedLifetime(token) {} }
            let channel = EmbeddedChannel()
            try channel.pipeline.syncOperations.addHandler(handler)
            channel.pipeline.syncOperations.removeHandler(handler, promise: nil)
            channel.embeddedEventLoop.run()
        }()
        withExtendedLifetime(handler) { #expect(weakToken == nil) }
    }
}
