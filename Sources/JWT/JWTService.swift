public import JWTKit
public import Vapor

/// Holds the key collection and identity providers for an application's JWT integration.
public struct JWTService: Sendable {
    /// The registered keys used to sign tokens and verify application and generic identity tokens.
    ///
    /// The provider helpers fetch their signing keys from their own JWKS endpoints.
    public let keys: JWTKeyCollection

    /// The Apple identity-token verifier and its configuration.
    public let apple: JWTService.Apple

    /// The Firebase Authentication identity-token verifier and its configuration.
    public let firebaseAuth: JWTService.FirebaseAuth

    /// The Microsoft identity-token verifier and its configuration.
    public let microsoft: JWTService.Microsoft

    /// The Google identity-token verifier and its configuration.
    public let google: JWTService.Google

    /// Creates a JWT service with an HTTP client and a key collection.
    ///
    /// - Parameters:
    ///   - client: The HTTP client for fetching provider signing keys.
    ///   - keys: The key collection to use. The default is a new, empty collection.
    public init(client: any Client, keys: JWTKeyCollection = .init()) {
        self.keys = keys
        self.apple = JWTService.Apple(client: client)
        self.firebaseAuth = JWTService.FirebaseAuth(client: client)
        self.microsoft = JWTService.Microsoft(client: client)
        self.google = JWTService.Google(client: client)
    }
}
