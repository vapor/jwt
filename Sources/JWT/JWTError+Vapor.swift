public import HTTPTypes
public import JWTKit
public import Vapor

extension JWTError: @retroactive AbortError {
    /// The HTTP status used when Vapor handles a JWT error, `.unauthorized`.
    public var status: HTTPResponse.Status {
        .unauthorized
    }

    /// The reason reported to Vapor, falling back to the error description when no reason is set.
    @_implements(AbortError,reason) public var abortErrorReason: String {
        self.reason ?? self.description
    }
}
