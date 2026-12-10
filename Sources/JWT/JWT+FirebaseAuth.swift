import HTTPTypes
public import JWTKit
import Logging
import Synchronization
public import Vapor

#if canImport(FoundationEssentials)
public import FoundationEssentials
#else
public import Foundation
#endif

extension JWTService {
    /// Verifies Firebase Authentication identity tokens using the provider's signing keys.
    ///
    /// Pass either a single `applicationIdentifier` or a list of `expectedAudiences` when verifying a token.
    /// If both arguments are omitted, verification uses the configured `applicationIdentifier`.
    /// At least one expected audience must appear in the token. Every other audience must be expected or explicitly trusted.
    /// The first audience must be an expected project ID, and the issuer must match that project.
    public final class FirebaseAuth: Sendable {
        /// The default Firebase Authentication project ID to require in the token's audience.
        public var applicationIdentifier: String? {
            get {
                self._applicationIdentifier.withLock { $0 }
            }
            set {
                self._applicationIdentifier.withLock { $0 = newValue }
            }
        }

        /// The URI of the provider's JSON Web Key Set (JWKS).
        /// Setting this property resets the key cache.
        public var jwksEndpoint: URI {
            get {
                self.endpointCache.withLock { $0.0 }
            }
            set {
                let newCache = JWKSCache(uri: newValue, client: self.client)
                self.endpointCache.withLock { $0 = (newValue, newCache) }
            }
        }

        private let _applicationIdentifier: Mutex<String?> = .init(nil)
        private let endpointCache: Mutex<(URI, JWKSCache)>
        private let client: any Client

        init(client: any Client) {
            let endpoint: URI = "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"
            let cache = JWKSCache(uri: endpoint, client: client)
            self.endpointCache = .init((endpoint, cache))
            self.client = client
        }

        /// Verifies the Firebase Authentication identity token in the request's bearer authorization header.
        ///
        /// - Parameters:
        ///   - request: The request containing the bearer token.
        ///   - applicationIdentifier: A single nonempty project ID to require in the token's audience.
        ///   - expectedAudiences: A nonempty list of acceptable project IDs, each of which must be nonempty.
        ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
        /// - Returns: The verified identity token.
        /// - Throws: `Abort(.unauthorized)` if the bearer token is missing, or an error from key retrieval or verification.
        public func verify(
            _ request: Request,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> FirebaseAuthIdentityToken {
            guard let token = request.headers.bearerAuthorization?.token else {
                Logger.current.debug("Request is missing JWT bearer header.")
                throw Abort(.unauthorized)
            }
            return try await self.verify(
                token,
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences)
        }

        /// Verifies the Firebase Authentication identity token from a serialized JWT string.
        ///
        /// - Parameters:
        ///   - message: The serialized JWT string.
        ///   - applicationIdentifier: A single nonempty project ID to require in the token's audience.
        ///   - expectedAudiences: A nonempty list of acceptable project IDs, each of which must be nonempty.
        ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
        /// - Returns: The verified identity token.
        /// - Throws: `Abort(.internalServerError)` if the audience configuration is invalid,
        ///   or an error from key retrieval or verification.
        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> FirebaseAuthIdentityToken {
            try await self.verify(
                [UInt8](message.utf8),
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences)
        }

        /// Verifies the Firebase Authentication identity token from serialized JWT bytes.
        ///
        /// - Parameters:
        ///   - message: The serialized JWT bytes.
        ///   - applicationIdentifier: A single nonempty project ID to require in the token's audience.
        ///   - expectedAudiences: A nonempty list of acceptable project IDs, each of which must be nonempty.
        ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
        /// - Returns: The verified identity token.
        /// - Throws: `Abort(.internalServerError)` if the audience configuration is invalid,
        ///   or an error from key retrieval or verification.
        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> FirebaseAuthIdentityToken {
            guard applicationIdentifier == nil || expectedAudiences == nil else {
                Logger.current.warning("You must configure either the applicationIdentifier or expectedAudiences, not both")
                throw Abort(.internalServerError, reason: "Pass only one of applicationIdentifier and expectedAudiences")
            }
            let audiences = expectedAudiences ?? (applicationIdentifier ?? self.applicationIdentifier).map { [$0] }

            guard let audiences, !audiences.isEmpty, !audiences.contains("") else {
                Logger.current.warning("You must pass a nonempty expected audience")
                throw Abort(.internalServerError, reason: "Firebase verification requires a nonempty expected audience")
            }

            let keys = try await self.keys()

            let token = try await keys.verify(
                message,
                as: FirebaseAuthIdentityToken.self,
                expectedAudiences: audiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences)

            guard let projectID = token.audience.value.first, audiences.contains(projectID) else {
                throw JWTError.claimVerificationFailure(
                    failedClaim: token.audience,
                    reason: "Audience claim does not match expected value")
            }
            guard token.issuer.value == "https://securetoken.google.com/\(projectID)" else {
                throw JWTError.claimVerificationFailure(
                    failedClaim: token.issuer,
                    reason: "Issuer claim does not match expected value")
            }
            return token
        }

        private func keys() async throws -> JWTKeyCollection {
            let collection = JWTKeyCollection()
            let jwks = try await self.endpointCache.withLock { $0.1 }.get(using: self.client)
            try await collection.add(jwks: jwks)
            return collection
        }
    }
}
