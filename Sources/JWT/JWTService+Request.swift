import HTTPTypes
public import JWTKit
import Logging
public import Vapor

// MARK: - Request specific functions
extension JWTService {
    /// Verifies an application-issued JWT using the service's key collection.
    ///
    /// Use an audience-aware `verify` overload for payload types that conform to `JWTIdentityToken`.
    ///
    /// - Parameters:
    ///   - token: The serialized JWT.
    ///   - type: The type to decode the verified payload as.
    /// - Returns: The verified payload.
    /// - Throws: An error if verification fails, or `Abort(.internalServerError)` for an identity-token payload type.
    @discardableResult
    public func verifyApplicationToken<Payload>(_ token: String, as type: Payload.Type = Payload.self) async throws -> Payload
    where Payload: JWTPayload {
        guard !(Payload.self is any JWTIdentityToken.Type) else {
            Logger.current.warning("You must verify identity tokens with an expected audience")
            throw Abort(.internalServerError)
        }
        return try await self.keys.verify(token, as: Payload.self)
    }

    /// Verifies the application-issued JWT in a request's bearer authorization header.
    ///
    /// - Parameters:
    ///   - request: The request containing the bearer token.
    ///   - type: The type to decode the verified payload as.
    /// - Returns: The verified payload.
    /// - Throws: `Abort(.unauthorized)` if the bearer token is missing, or an error from application-token verification.
    @discardableResult
    public func verifyApplicationToken<Payload>(_ request: Request, as type: Payload.Type = Payload.self) async throws -> Payload
    where Payload: JWTPayload {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.debug("Request header is missing a bearer token")
            throw Abort(.unauthorized)
        }
        return try await self.verifyApplicationToken(token, as: Payload.self)
    }

    /// Verifies the request's bearer token as an identity token for one expected audience.
    ///
    /// The token must include the expected audience. Any other audience must be explicitly trusted.
    ///
    /// - Parameters:
    ///   - request: The request containing the bearer token.
    ///   - type: The expected identity-token payload type.
    ///   - expectedAudience: The nonempty audience identifier that must appear in the token.
    ///   - trustedAdditionalAudiences: Other audiences the token may contain.
    /// - Returns: The verified identity token.
    /// - Throws: `Abort(.unauthorized)` if the bearer token is missing, or an error from identity-token verification.
    @discardableResult
    public func verify<Payload>(
        _ request: Request, as type: Payload.Type = Payload.self, expectedAudience: String, trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.debug("Request header is missing a bearer token")
            throw Abort(.unauthorized)
        }
        return try await self.keys.verify(
            token, as: Payload.self, expectedAudience: expectedAudience, trustedAdditionalAudiences: trustedAdditionalAudiences)
    }

    /// Verifies the request's bearer token as an identity token for a list of expected audiences.
    ///
    /// At least one expected audience must appear in the token. Every other audience must be expected or explicitly trusted.
    ///
    /// - Parameters:
    ///   - request: The request containing the bearer token.
    ///   - type: The expected identity-token payload type.
    ///   - expectedAudiences: A nonempty sequence of nonempty audience identifiers.
    ///   - trustedAdditionalAudiences: Other audiences the token may contain.
    /// - Returns: The verified identity token.
    /// - Throws: `Abort(.unauthorized)` if the bearer token is missing, or an error from identity-token verification.
    @discardableResult
    public func verify<Payload>(
        _ request: Request, as type: Payload.Type = Payload.self, expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) async throws -> Payload where Payload: JWTIdentityToken {
        guard let token = request.headers.bearerAuthorization?.token else {
            Logger.current.debug("Request header is missing a bearer token")
            throw Abort(.unauthorized)
        }
        return try await self.keys.verify(
            token, as: Payload.self, expectedAudiences: Set(expectedAudiences), trustedAdditionalAudiences: trustedAdditionalAudiences)
    }
}
