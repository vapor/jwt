public import JWTKit
public import Vapor

/// Holds the key collection and HTTP client for an application's JWT integration.
public struct JWTService: Sendable {
    let client: any Client
    /// The key collection used to sign and verify tokens.
    public let keys: JWTKeyCollection

    /// Configuration for the Apple Identity Provider
    public let apple: JWTService.Apple

    /// Configuration for the Firebase Auth Identity Provider
    public let firebaseAuth: JWTService.FirebaseAuth

    /// Configuration for the Microsoft Identity Provider
    public let microsoft: JWTService.Microsoft

    /// Configuration for the Google Identity Provider
    public let google: JWTService.Google

    /// Creates a JWT service with an HTTP client and a key collection.
    ///
    /// - Parameters:
    ///   - client: The HTTP client for fetching provider signing keys.
    ///   - keys: The key collection to use. The default is a new, empty collection.
    public init(client: any Client, keys: JWTKeyCollection = .init()) {
        self.keys = keys
        self.client = client
        self.apple = JWTService.Apple(client: client)
        self.firebaseAuth = JWTService.FirebaseAuth(client: client)
        self.microsoft = JWTService.Microsoft(client: client)
        self.google = JWTService.Google(client: client)
    }
}
