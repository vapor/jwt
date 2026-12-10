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
    /// Verifies Google identity tokens using the provider's signing keys.
    ///
    /// Pass either a single `applicationIdentifier` or a list of `expectedAudiences` when verifying a token.
    /// If both arguments are omitted, verification uses the configured `applicationIdentifier`.
    /// At least one expected audience must appear in the token. Every other audience must be expected or explicitly trusted.
    public final class Google: Sendable {
        /// The default Google client ID to require in the token's audience.
        public var applicationIdentifier: String? {
            get {
                self._applicationIdentifier.withLock { $0 }
            }
            set {
                self._applicationIdentifier.withLock { $0 = newValue }
            }
        }

        /// The default hosted domain to require in the token's `hd` claim.
        /// When unset, verification checks the hosted domain only if a domain is passed to `verify`.
        public var gSuiteDomainName: String? {
            get {
                self._gSuiteDomainName.withLock { $0 }
            }
            set {
                self._gSuiteDomainName.withLock { $0 = newValue }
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
        private let _gSuiteDomainName: Mutex<String?> = .init(nil)
        private let client: any Client

        init(client: any Client) {
            let endpoint: URI = "https://www.googleapis.com/oauth2/v3/certs"
            let cache = JWKSCache(uri: endpoint, client: client)
            self.endpointCache = .init((endpoint, cache))
            self.client = client
        }

        /// Verifies the Google identity token in the request's bearer authorization header.
        ///
        /// - Parameters:
        ///   - request: The request containing the bearer token.
        ///   - applicationIdentifier: A single nonempty client ID to require in the token's audience.
        ///   - gSuiteDomainName: A hosted domain to require in the `hd` claim, overriding the configured domain.
        ///   - expectedAudiences: A nonempty list of acceptable client IDs, each of which must be nonempty.
        ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
        ///   - trustedAuthorizedPresenters: Additional client IDs accepted as the token's authorized presenter (`azp`).
        ///     Expected audience IDs are also accepted. Pass `nil` to skip the presenter check.
        /// - Returns: The verified identity token.
        /// - Throws: `Abort(.unauthorized)` if the bearer token is missing, or an error from key retrieval or verification.
        public func verify(
            _ request: Request,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil
        ) async throws -> GoogleIdentityToken {
            guard let token = request.headers.bearerAuthorization?.token else {
                Logger.current.debug("Request is missing JWT bearer header.")
                throw Abort(.unauthorized)
            }
            return try await self.verify(
                token,
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters)
        }

        /// Verifies the Google identity token from a serialized JWT string.
        ///
        /// - Parameters:
        ///   - message: The serialized JWT string.
        ///   - applicationIdentifier: A single nonempty client ID to require in the token's audience.
        ///   - gSuiteDomainName: A hosted domain to require in the `hd` claim, overriding the configured domain.
        ///   - expectedAudiences: A nonempty list of acceptable client IDs, each of which must be nonempty.
        ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
        ///   - trustedAuthorizedPresenters: Additional client IDs accepted as the token's authorized presenter (`azp`).
        ///     Expected audience IDs are also accepted. Pass `nil` to skip the presenter check.
        /// - Returns: The verified identity token.
        /// - Throws: `Abort(.internalServerError)` if the audience configuration is invalid,
        ///   or an error from key retrieval or verification.
        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil
        ) async throws -> GoogleIdentityToken {
            try await self.verify(
                [UInt8](message.utf8),
                applicationIdentifier: applicationIdentifier,
                gSuiteDomainName: gSuiteDomainName,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences,
                trustedAuthorizedPresenters: trustedAuthorizedPresenters)
        }

        /// Verifies the Google identity token from serialized JWT bytes.
        ///
        /// - Parameters:
        ///   - message: The serialized JWT bytes.
        ///   - applicationIdentifier: A single nonempty client ID to require in the token's audience.
        ///   - gSuiteDomainName: A hosted domain to require in the `hd` claim, overriding the configured domain.
        ///   - expectedAudiences: A nonempty list of acceptable client IDs, each of which must be nonempty.
        ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
        ///   - trustedAuthorizedPresenters: Additional client IDs accepted as the token's authorized presenter (`azp`).
        ///     Expected audience IDs are also accepted. Pass `nil` to skip the presenter check.
        /// - Returns: The verified identity token.
        /// - Throws: `Abort(.internalServerError)` if the audience configuration is invalid,
        ///   or an error from key retrieval or verification.
        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            gSuiteDomainName: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = [],
            trustedAuthorizedPresenters: Set<String>? = nil
        ) async throws -> GoogleIdentityToken {
            guard applicationIdentifier == nil || expectedAudiences == nil else {
                Logger.current.warning("You must configure either the applicationIdentifier or expectedAudiences, not both")
                throw Abort(.internalServerError, reason: "Pass only one of applicationIdentifier and expectedAudiences")
            }
            let audiences = expectedAudiences ?? (applicationIdentifier ?? self.applicationIdentifier).map { [$0] }

            guard let audiences, !audiences.isEmpty, !audiences.contains("") else {
                Logger.current.warning("You must pass a nonempty expected audience")
                throw Abort(.internalServerError, reason: "Google verification requires a nonempty expected audience")
            }

            let keys = try await self.keys()

            let token: GoogleIdentityToken

            if let trustedAuthorizedPresenters {
                token = try await keys.verify(
                    message,
                    as: GoogleIdentityToken.self,
                    expectedAudiences: audiences,
                    trustedAdditionalAudiences: trustedAdditionalAudiences,
                    trustedAuthorizedPresenters: trustedAuthorizedPresenters)
            } else {
                token = try await keys.verify(
                    message,
                    as: GoogleIdentityToken.self,
                    expectedAudiences: audiences,
                    trustedAdditionalAudiences: trustedAdditionalAudiences)
            }

            if let gSuiteDomainName = gSuiteDomainName ?? self.gSuiteDomainName {
                guard let hd = token.hostedDomain, hd.value == gSuiteDomainName else {
                    throw JWTError.claimVerificationFailure(
                        failedClaim: token.hostedDomain,
                        reason: "Hosted domain claim does not match gSuite domain name"
                    )
                }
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
