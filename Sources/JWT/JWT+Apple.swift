import Logging
public import Vapor
public import JWTKit
import Synchronization
import HTTPTypes
#if canImport(FoundationEssentials)
public import FoundationEssentials
#else
public import Foundation
#endif

extension JWTService {
    public final class Apple: Sendable {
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
                self._jwksEndpoint.withLock { $0 }
            }
            set {
                self._jwksEndpoint.withLock { $0 = newValue }
                self.cache.withLock { $0 = .init(uri: newValue, client: self.client) }
            }
        }

        private let _applicationIdentifier: Mutex<String?> = .init(nil)
        private let _jwksEndpoint: Mutex<URI> = .init("https://appleid.apple.com/auth/keys")
        private let cache: Mutex<JWKSCache>
        private let client: any Client

        init(client: any Client) {
            self.cache =  .init(.init(uri: _jwksEndpoint.withLock({ $0 }), client: client))
            self.client = client
        }

        public func verify(
            _ request: Request,
            applicationIdentifier: String? = nil,
            expectedAudiences: [String]? = nil,
            trustedAdditionalAudiences: Set<String> = []
        ) async throws -> AppleIdentityToken {
            guard let token = request.headers.bearerAuthorization?.token else {
                Logger.current.error("Request is missing JWT bearer header.")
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
        ) async throws -> AppleIdentityToken {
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
        ) async throws -> AppleIdentityToken {
            guard applicationIdentifier == nil || expectedAudiences == nil, applicationIdentifier != nil || expectedAudiences != nil else {
                throw JWTError.generic(
                    identifier: "Audience",
                    reason: "Pass one and only one of applicationIdentifier or expectedAudiences")
            }
            let keys = try await self.keys()
            let configuredID = applicationIdentifier ?? self.applicationIdentifier
            guard let expectedAudiences = expectedAudiences ?? configuredID.map({ [$0] }) else {
                // We should never hit this error
                throw Abort(.internalServerError)
            }

            return try await keys.verify(
                message,
                as: AppleIdentityToken.self,
                expectedAudiences: expectedAudiences,
                trustedAdditionalAudiences: trustedAdditionalAudiences)
        }

        private func keys() async throws -> JWTKeyCollection {
            let collection = JWTKeyCollection()
            let jwks = try await self.cache.withLock { $0 }.get()
            try await collection.add(jwks: jwks)
            return collection
        }
    }
}
