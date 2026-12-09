# ``JWT``

JWT provides integrations between [JWTKit](https://github.com/vapor/jwt-kit) and [Vapor](https://github.com/vapor/vapor) to make it easy to work with JWTs in your Vapor application.

For more details, see the [Vapor Docs](https://docs.vapor.codes/security/jwt/).

## Using a `JWTService`

The `JWTService` wraps the ``JWTKit/JWTKeyCollection`` and provides identity providers on top. To create one, you just need to pass it a `Client`:

```swift
let jwtService = JWTService(client: app.client)
```

Then pass that to the controller or services where you need it.

## Verifying identity tokens

Identity tokens must be verified against the audience identifiers accepted by the application (client IDs for Apple, Google, and Microsoft; project IDs for Firebase). Provider helpers accept `applicationIdentifier`, or use the identifier configured on `jwtService.apple`, `jwtService.google`, `jwtService.microsoft`, or `jwtService.firebaseAuth`:

```swift
let token = try await jwtService.apple.verify(request, applicationIdentifier: appleClientID)
```

To use `jwtService.apple.verify(_:)` without passing the ID each time, configure it first:

```swift
jwtService.apple.applicationIdentifier = appleClientID
```

For an endpoint that accepts several audience identifiers, use `expectedAudiences`:

```swift
let token = try await jwtService.google.verify(
    request, expectedAudiences: [webClientID, mobileClientID]
)
```

Generic identity-token verification accepts `expectedAudience` or `expectedAudiences` and checks signatures using keys registered in the `JWTService`:

```swift
let token = try await jwtService.verify(
    request,
    as: AppleIdentityToken.self,
    expectedAudience: appleClientID
)
```

At least one expected ID must appear in `aud`. Any other audience values must be expected IDs or explicitly trusted through `trustedAdditionalAudiences`.

In Google mobile sign-in, a token requested for a backend server client ID can have that ID in `aud` and the mobile client ID in `azp`. Verify the server client ID as the audience. The default does not restrict `azp`; use `trustedAuthorizedPresenters` on the Google helper if the application needs to restrict presenting clients.

### Authenticating identity tokens

The `JWTPayload.applicationTokenAuthenticator(jwtService:)` uses generic verification and does not check the audience. If you try to verify a `JWTIdentityToken` using this authenticator, it will fail. For an identity token type that conforms to `Authenticatable`, when the provider's signing keys are registered in the `JWTService`, use the audience-aware overload:

```swift
let protected = app.grouped(
    AppleIdentityToken.authenticator(jwtService: jwtService, expectedAudience: appleClientID),
    AppleIdentityToken.guardMiddleware()
)
```

If you have a custom `JWTAuthenticator` whose `Payload` is an identity token, replace it with a bearer authenticator that checks the audience. When using a provider helper to fetch its signing keys, call that helper with an expected audience. For example, with an `AppleUser` type conforming to `Authenticatable`:

```swift
struct AppleAuthenticator: BearerAuthenticator {
    let clientID: String
    let jwtService: JWTService

    func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
        let token = try await jwtService.apple.verify(bearer.token, applicationIdentifier: clientID)
        request.auth.login(AppleUser(subject: token.subject.value))
    }
}
```

Pass either `applicationIdentifier` or `expectedAudiences` in a provider helper call. An explicit audience list overrides an identifier configured on `jwtService.<provider>` for that call.
