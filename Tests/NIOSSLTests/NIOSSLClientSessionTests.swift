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
        let (certificate, key) = generateSelfSignedCert()
        var server = TLSConfiguration.makeServerConfiguration(
            certificateChain: [.certificate(certificate)],
            privateKey: .privateKey(key)
        )
        server.minimumTLSVersion = version
        server.maximumTLSVersion = version
        var client = TLSConfiguration.makeClientConfiguration()
        client.minimumTLSVersion = version
        client.maximumTLSVersion = version
        client.trustRoots = .certificates([certificate])
        client.certificateVerification = .noHostnameVerification
        return (try NIOSSLContext(configuration: client), try NIOSSLContext(configuration: server))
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

    @Test func serverCachingKeepsItsDefault() throws {
        let context = try #require(SSL_CTX_new(TLS_method()))
        defer { SSL_CTX_free(context) }
        let before = SSL_CTX_get_session_cache_mode(context)
        NIOSSLContext.enableClientSessionCallback(context: context)
        let after = SSL_CTX_get_session_cache_mode(context)
        #expect(before == SSL_SESS_CACHE_SERVER)
        #expect(after == before | SSL_SESS_CACHE_CLIENT)
    }
}
