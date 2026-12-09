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
        private let _applicationIdentifier: Mutex<String?> = .init(nil)
        let cache: JWKSCache
        let jwksEndpoint: URI = "https://appleid.apple.com/auth/keys"

        init(client: any Client) {
            self.cache =  .init(uri: jwksEndpoint, client: client)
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
            try await collection.add(jwks: self.cache.get())
            return collection
        }
    }
}
