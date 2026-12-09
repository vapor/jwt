public import Vapor
public import JWTKit

/// A `Sendable` type for retrieving JSON Web Key Sets which honors the
/// HTTP `Cache-Control`, `Expires` and `Etag` headers.
public typealias JWKSCache = EndpointCache<JWKS>
