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

import NIOCore

@_implementationOnly import CNIOBoringSSL

/// A TLS session received by a client, that a later client connection can offer to resume.
///
/// Resuming a session skips certificate verification: the new connection inherits the outcome of the
/// verification done when the session was established. Only offer it to the same server.
public final class NIOSSLClientSession: @unchecked Sendable {
    // Sendable: an SSL_SESSION is immutable once the new-session callback has delivered it, and its
    // reference count is atomic.
    fileprivate let session: OpaquePointer
    fileprivate let context: NIOSSLContext

    fileprivate init(takingOwnership session: OpaquePointer, context: NIOSSLContext) {
        self.session = session
        self.context = context
    }

    deinit {
        SSL_SESSION_free(self.session)
    }
}

extension NIOSSLClientHandler {
    /// Offers `session` for resumption, and calls `onNewSession` for each session the server issues.
    ///
    /// Call this before adding the handler to a pipeline. A `session` from a handler that used another
    /// ``NIOSSLContext`` is a fatal error, because its certificate may have been verified by other rules.
    ///
    /// TLS 1.2 delivers a session when the handshake completes; TLS 1.3 delivers one per ticket, some
    /// time after it. `onNewSession` runs on the channel's event loop.
    public func configureSessionResumption(
        offering session: NIOSSLClientSession?,
        onNewSession: (@Sendable (NIOSSLClientSession) -> Void)? = nil
    ) {
        self.sessionConnection.onNewClientSession = onNewSession
        if let session {
            precondition(
                session.context === self.sessionConnection.parentContext,
                "A TLS session can only be offered with the NIOSSLContext it was received with."
            )
            let returnCode = SSL_set_session(self.sessionConnection.ssl, session.session)
            precondition(returnCode == 1)
        }
    }

    /// Whether the handshake resumed the offered session. Only meaningful once the handshake has completed.
    ///
    /// This variable **is not thread-safe**: you **must** call it from the correct event loop thread.
    public var resumedSession: Bool {
        SSL_session_reused(self.sessionConnection.ssl) == 1
    }
}

extension NIOSSLContext {
    static func enableClientSessionCallback(context: OpaquePointer) {
        // A context can serve both roles. "Both" adds the client callback and keeps the default server caching;
        // BoringSSL never stores client sessions itself.
        SSL_CTX_set_session_cache_mode(context, SSL_SESS_CACHE_BOTH)
        SSL_CTX_sess_set_new_cb(context) { ssl, session in
            guard let ssl, let session else { return 0 }
            let connection = SSLConnection.loadConnectionFromSSL(ssl)
            guard let onNewSession = connection.onNewClientSession, let eventLoop = connection.eventLoop else {
                return 0
            }
            // Returning 1 takes over BoringSSL's reference to the session.
            let newSession = NIOSSLClientSession(takingOwnership: session, context: connection.parentContext)
            // BoringSSL is in the middle of a call here, so user code has to wait until that has returned.
            eventLoop.execute { onNewSession(newSession) }
            return 1
        }
    }
}
