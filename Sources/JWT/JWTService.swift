public import Vapor
import JWTKit

// Service to configure keys and identity-provider configuration for applications
public struct JWTService: Sendable {
    let client: any Client

    public init(client: any Client) {

    }
}
