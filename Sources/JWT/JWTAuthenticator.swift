public import JWTKit
public import Vapor

extension JWTPayload where Self: Authenticatable {
    /// Creates middleware that verifies an application-issued bearer token and stores its payload in `request.auth`.
    ///
    /// Use an audience-aware `authenticator` overload when authenticating an identity token.
    ///
    /// - Parameter jwtService: The service with the application's verification keys.
    /// - Returns: The authenticator middleware.
    public static func applicationTokenAuthenticator(jwtService: JWTService) -> any RequestAuthenticator {
        JWTPayloadAuthenticator<Self>(jwtService: jwtService)
    }
}

extension JWTIdentityToken where Self: Authenticatable {
    /// Creates middleware that verifies an identity token for one expected audience and stores it in `request.auth`.
    ///
    /// - Parameters:
    ///   - jwtService: The service with the provider's signing keys registered in its key collection.
    ///   - expectedAudience: The nonempty audience identifier that must appear in the token.
    ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to the expected audience.
    /// - Returns: The authenticator middleware.
    public static func authenticator(
        jwtService: JWTService,
        expectedAudience: String,
        trustedAdditionalAudiences: Set<String> = []
    ) -> any RequestAuthenticator {
        JWTIdentityTokenAuthenticator<Self>(
            jwtService: jwtService,
            expectedAudiences: [expectedAudience],
            trustedAdditionalAudiences: trustedAdditionalAudiences)
    }

    /// Creates middleware that verifies an identity token for a list of expected audiences and stores it in `request.auth`.
    ///
    /// At least one expected audience must appear in the token. Every other audience must be expected or explicitly trusted.
    ///
    /// - Parameters:
    ///   - jwtService: The service with the provider's signing keys registered in its key collection.
    ///   - expectedAudiences: A nonempty sequence of nonempty audience identifiers.
    ///   - trustedAdditionalAudiences: Other audiences the token may contain in addition to an expected audience.
    /// - Returns: The authenticator middleware.
    public static func authenticator(
        jwtService: JWTService,
        expectedAudiences: some Sequence<String>,
        trustedAdditionalAudiences: Set<String> = []
    ) -> any RequestAuthenticator {
        JWTIdentityTokenAuthenticator<Self>(
            jwtService: jwtService,
            expectedAudiences: Set(expectedAudiences),
            trustedAdditionalAudiences: trustedAdditionalAudiences)
    }
}

private struct JWTIdentityTokenAuthenticator<Payload>: BearerAuthenticator
where Payload: JWTIdentityToken & Authenticatable {
    let jwtService: JWTService
    let expectedAudiences: Set<String>
    let trustedAdditionalAudiences: Set<String>

    func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        let token: Payload = try await jwtService.keys.verify(
            bearer.token,
            as: Payload.self,
            expectedAudiences: self.expectedAudiences,
            trustedAdditionalAudiences: self.trustedAdditionalAudiences)
        request.auth.login(token)
    }
}

private struct JWTPayloadAuthenticator<Payload>: JWTAuthenticator where Payload: JWTPayload & Authenticatable {
    let jwtService: JWTService
    func authenticate(jwt: Payload, for request: Request) async throws {
        request.auth.login(jwt)
    }
}

/// A bearer authenticator that verifies an application token before passing the decoded payload to a custom handler.
///
/// The default implementation rejects identity-token payloads, which require an audience-aware authenticator.
public protocol JWTAuthenticator: BearerAuthenticator {
    /// The expected payload type of the application token.
    associatedtype Payload: JWTPayload

    /// The service that holds the verification keys for the application token.
    var jwtService: JWTService { get }

    /// Handles the verified application-token payload for the request.
    ///
    /// - Parameters:
    ///   - jwt: The decoded, verified payload.
    ///   - request: The request to authenticate.
    func authenticate(jwt: Payload, for request: Request) async throws
}

extension JWTAuthenticator {
    /// Verifies the bearer token and passes its payload to the authenticator's handler.
    ///
    /// - Parameters:
    ///   - bearer: The bearer authorization supplied with the request.
    ///   - request: The request to authenticate.
    /// - Throws: An error from application-token verification or the payload handler.
    public func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        try await self.authenticate(jwt: jwtService.verifyApplicationToken(bearer.token), for: request)
    }
}
