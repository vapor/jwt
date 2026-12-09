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
    public final class Microsoft: Sendable {
        public var applicationIdentifier: String? {
            get {
                self._applicationIdentifier.withLock { $0 }
            }
            set {
                self._applicationIdentifier.withLock { $0 = newValue }
            }
        }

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
            let endpoint: URI = "https://login.microsoftonline.com/common/discovery/keys"
            let cache = JWKSCache(uri: endpoint, client: client)
            self.endpointCache = .init((endpoint, cache))
            self.client = client
        }

        public func verify(
            _ request: Request,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> MicrosoftIdentityToken {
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

        public func verify(
            _ message: String,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> MicrosoftIdentityToken {
            try await self.verify(
                [UInt8](message.utf8),
                applicationIdentifier: applicationIdentifier,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences)
        }

        public func verify(
            _ message: some DataProtocol & Sendable,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> MicrosoftIdentityToken {
            guard applicationIdentifier == nil || expectedAudiences == nil else {
                Logger.current.warning("You must configure either the applicationIdentifier or expectedAudiences, not both")
                throw Abort(.internalServerError, reason: "Pass only one of applicationIdentifier and expectedAudiences")
            }
            let audiences = expectedAudiences ?? (applicationIdentifier ?? self.applicationIdentifier).map { [$0] }

            guard let audiences, !audiences.isEmpty, !audiences.contains("") else {
                Logger.current.warning("You must pass a nonempty expected audience")
                throw Abort(.internalServerError, reason: "Microsoft verification requires a nonempty expected audience")
            }

            let keys = try await self.keys()

            return try await keys.verify(
                message,
                as: MicrosoftIdentityToken.self,
                expectedAudiences: audiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences)
        }

        private func keys() async throws -> JWTKeyCollection {
            let collection = JWTKeyCollection()
            let jwks = try await self.endpointCache.withLock { $0.1 }.get(using: self.client)
            try await collection.add(jwks: jwks)
            return collection
        }
    }
}
