public import Vapor
public import JWTKit

// Service to configure keys and identity-provider configuration for applications
public struct JWTService: Sendable {
    let client: any Client
    public let keys: JWTKeyCollection

    public init(client: any Client, keys: JWTKeyCollection = .init()) {
        self.keys = keys
        self.client = client
    }
}
