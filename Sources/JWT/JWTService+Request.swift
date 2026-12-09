public import Vapor
import Logging
import HTTPTypes
public import JWTKit

// MARK: - Request specific functions
extension JWTService {
    @discardableResult
    public func verifyApplicationToken<Payload>(_ token: String, as type: Payload.Type = Payload.self) async throws -> Payload where Payload: JWTPayload {
        guard !(Payload.self is any JWTIdentityToken.Type) else {
            Logger.current.info("You must verify identity tokens with an expected audience")
            throw Abort(.internalServerError)
        }
        return try await self.keys.verify(token, as: Payload.self)
    }

    @discardableResult
    public func verifyApplicationToken<Payload>(_ request: Request, as type: Payload.Type = Payload.self) async throws -> Payload where Payload: JWTPayload {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.debug("Request header is missing a bearer token")
            throw Abort(.unauthorized)
        }
        return try await self.verifyApplicationToken(token, as: Payload.self)
    }

    @discardableResult
    public func verify<Payload>(_ request: Request, as type: Payload.Type = Payload.self, expectedAudience: String, trustedAdditionalAudiences: Set<String> = []) async throws -> Payload where Payload: JWTIdentityToken {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.debug("Request header is missing a bearer token")
            throw Abort(.unauthorized)
        }
        return try await self.keys.verify(token, as: Payload.self, expectedAudience: expectedAudience, trustedAdditionalAudiences: trustedAdditionalAudiences)
    }

    @discardableResult
    public func verify<Payload>(_ request: Request, as type: Payload.Type = Payload.self, expectedAudiences: some Sequence<String>, trustedAdditionalAudiences: Set<String> = []) async throws -> Payload where Payload: JWTIdentityToken {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.debug("Request header is missing a bearer token")
            throw Abort(.unauthorized)
        }
        return try await self.keys.verify(token, as: Payload.self, expectedAudiences: Set(expectedAudiences), trustedAdditionalAudiences: trustedAdditionalAudiences)
    }
}
