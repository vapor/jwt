public import Vapor
public import JWTKit

extension JWTPayload where Self: Authenticatable {
    public static func applicationTokenAuthenticator(jwtService: JWTService) -> any RequestAuthenticator {
        JWTPayloadAuthenticator<Self>(jwtService: jwtService)
    }
}

extension JWTIdentityToken where Self: Authenticatable {
    /// Authenticates an identity token only when it was issued for this audience.
    /// The signing keys must be registered in the `JWTService`.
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

    /// Authenticates an identity token for any of the configured audiences.
    /// The signing keys must be registered in the `JWTService`.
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

public protocol JWTAuthenticator: BearerAuthenticator {
    associatedtype Payload: JWTPayload
    var jwtService: JWTService { get }
    func authenticate(jwt: Payload, for request: Request) async throws
}

extension JWTAuthenticator {
    public func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        try await self.authenticate(jwt: jwtService.verifyApplicationToken(bearer.token), for: request)
    }
}
