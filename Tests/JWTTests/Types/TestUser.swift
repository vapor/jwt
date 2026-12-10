import JWT
import JWTKit
import Vapor

struct TestUser: Content, Authenticatable, JWTPayload {
    var name: String

    func verify(using _: some JWTAlgorithm) throws {
        // nothing to verify
    }
}
