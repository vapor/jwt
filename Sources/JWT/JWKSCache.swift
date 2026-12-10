public import JWTKit
public import Vapor

/// A Vapor `EndpointCache` that retrieves and caches a JSON Web Key Set from an HTTP endpoint.
public typealias JWKSCache = EndpointCache<JWKS>
