import Foundation
import HTTPTypes
import JWT
import JWTKit
import RoutingKit
import Testing
import Vapor
import VaporTesting

@Suite("JWTTests")
struct JWTTests {
    @Test("Test Docs")
    func docs() async throws {
        struct TestPayload: JWTPayload {
            enum CodingKeys: String, CodingKey {
                case subject = "sub"
                case expiration = "exp"
                case isAdmin = "admin"
            }

            var subject: SubjectClaim

            var expiration: ExpirationClaim

            var isAdmin: Bool

            func verify(using _: some JWTAlgorithm) async throws {
                try self.expiration.verifyNotExpired()
            }
        }

        try await withApp { app in
            let jwtService = JWTService(client: app.client)
            await jwtService.keys.add(hmac: "a-string-secret-at-least-256-bits-long", digestAlgorithm: .sha256)

            await jwtService.keys.add(hmac: "another-string-secret-at-least-256-bits-long", digestAlgorithm: .sha256, kid: "a")
            await jwtService.keys.add(hmac: "a-third-string-secret-at-least-256-bits-long", digestAlgorithm: .sha256, kid: "b")

            //            app.jwt.apple.applicationIdentifier = "..."
            app.get("apple") { req async throws -> HTTPResponse.Status in
                //                _ = try await req.jwt.apple.verify()
                return .ok
            }

            //            app.jwt.google.applicationIdentifier = "..."
            //            app.jwt.google.gSuiteDomainName = "..."
            app.get("google") { req async throws -> HTTPResponse.Status in
                //                _ = try await req.jwt.google.verify()
                return .ok
            }

            //            app.jwt.microsoft.applicationIdentifier = "..."
            app.get("microsoft") { req async throws -> HTTPResponse.Status in
                //                _ = try await req.jwt.microsoft.verify()
                return .ok
            }

            //            app.jwt.firebaseAuth.applicationIdentifier = "..."
            app.get("firebase") { req async throws -> HTTPResponse.Status in
                //                _ = try await req.jwt.firebaseAuth.verify()
                return .ok
            }

            // Fetch and verify JWT from incoming request.
            app.get("me") { req async throws -> HTTPResponse.Status in
                try await jwtService.verifyApplicationToken(req, as: TestPayload.self)
                return .ok
            }

            // Generate and return a new JWT.
            app.post("login") { req async throws -> [String: String] in
                // Create a new instance of our JWTPayload
                let payload = TestPayload(
                    subject: "vapor",
                    expiration: .init(value: .distantFuture),
                    isAdmin: true
                )
                // Return the signed JWT
                return try await [
                    "token": jwtService.keys.sign(payload, kid: "a")
                ]
            }

            // middleware-based authentication
            // using req.auth.require
            let secure = app.grouped(TestUser.applicationTokenAuthenticator(jwtService: jwtService), TestUser.guardMiddleware())
            secure.get("auth") { req -> TestUser in
                if let user = req.auth.get(TestUser.self) {
                    return user
                } else {
                    // throw something other than unauthorized to prove the guard middleware let us get here (it shouldn't)
                    Issue.record("Shouldn't get here if the guard middleware is working.")
                    throw Abort(.internalServerError)
                }
            }

            let token =
                "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ2YXBvciIsImV4cCI6NjQwOTIyMTEyMDAsImFkbWluIjp0cnVlfQ.023MpwVrTea_vZ7uzgZGN1dB-XK88BSC0oyLnQDbxSI"

            try await app.testing { client in
                let meResponse = try await client.get("me", headers: [.authorization: "Bearer \(token)"])
                #expect(meResponse.status == .ok)

                let loginResponse = try await client.post("login")
                #expect(loginResponse.status == .ok)
                _ = try await #require(loginResponse.content.decode([String: String].self)["token"])
            }
        }
    }

    // Manual authentication using jwtService.verify
    @Test("Test Manual Authentication")
    func manualAuthentication() async throws {
        try await withApp { app in
            // configures an es512 signer using random key
            let jwtService = JWTService(client: app.client)
            await jwtService.keys.add(ecdsa: ES512PrivateKey())

            // sign a token
            app.post("login") { req async throws -> LoginResponse in
                let credentials = try await req.content.decode(LoginCredentials.self)
                return try await LoginResponse(
                    token: jwtService.keys.sign(TestUser(name: credentials.name))
                )
            }

            app.get("me") { req async throws -> String in
                try await jwtService.verifyApplicationToken(req, as: TestUser.self).name
            }

            try await app.testing { client in
                // test login
                let tokenResponse = try await client.post("login") { req in
                    try req.content.encode(LoginCredentials(name: "foo"))
                }
                let login = try await tokenResponse.content.decode(LoginResponse.self)
                let token = login.token

                let authResponse = try await client.get("me", headers: [.authorization: "Bearer \(token)"])
                #expect(authResponse.status == .ok)
                #expect(authResponse.body.string == "foo")

                // create a token from a different signer
                let fakeToken = try await JWTKeyCollection()
                    .add(ecdsa: ES512PrivateKey()).sign(TestUser(name: "bob"))
                let fakeTokenResponse = try await client.get("me", headers: [.authorization: "Bearer \(fakeToken)"])
                #expect(fakeTokenResponse.status == .unauthorized)
            }
        }
    }

    // Test middleware-based authentication using req.auth.require
    @Test("Test Middleware Authentication")
    func middlewareAuthentication() async throws {
        try await withApp { app in
            // configures an es512 signer using random key
            let jwtService = JWTService(client: app.client)
            await jwtService.keys.add(ecdsa: ES512PrivateKey())

            app.post("login") { req async throws -> LoginResponse in
                let credentials = try await req.content.decode(LoginCredentials.self)
                let token = try await jwtService.keys.sign(TestUser(name: credentials.name))
                return LoginResponse(
                    token: token
                )
            }

            // middleware-based authentication
            // using req.auth.require
            let secure = app.grouped(UserAuthenticator(jwtService: jwtService), TestUser.guardMiddleware())
            secure.get("me") { req -> TestUser in
                if let user = req.auth.get(TestUser.self) {
                    return user
                } else {
                    // throw something other than unauthorized to prove the guard middleware let us get here (it shouldn't)
                    Issue.record("Shouldn't get here if the guard middleware is working.")
                    throw Abort(.internalServerError)
                }
            }

            try await app.testing { client in
                // test login
                let tokenResponse = try await client.post("login") { req in
                    try req.content.encode(LoginCredentials(name: "foo"))
                }
                let login = try await tokenResponse.content.decode(LoginResponse.self)
                let token = login.token

                let authResponse = try await client.get("me", headers: [.authorization: "Bearer \(token)"])
                #expect(authResponse.status == .ok)
                let user = try await authResponse.content.decode(TestUser.self)
                #expect(user.name == "foo")

                // token from same signer but for a different user
                // this tests that the guard middleware catches the failure to auth before it reaches the route handler
                let wrongNameToken = try await jwtService.keys.sign(TestUser(name: "bob"))
                let wrongNameResponse = try await client.get("me", headers: [.authorization: "Bearer \(wrongNameToken)"])
                #expect(wrongNameResponse.status == .unauthorized)

                // create a token from a different signer
                let fakeToken = try await JWTKeyCollection().add(ecdsa: ES512PrivateKey()).sign(TestUser(name: "bob"))
                let fakeTokenResponse = try await client.get("me", headers: [.authorization: "Bearer \(fakeToken)"])
                #expect(fakeTokenResponse.status == .unauthorized)
            }
        }
    }

    /// Exercises provider verification through a mock JWKS endpoint.
    @Test("Test Identity Tokens with Mock JWKS")
    func testIdentityTokensWithMockJWKS() async throws {
        struct ProviderFixture: JWTPayload {
            enum CodingKeys: String, CodingKey {
                case issuer = "iss"
                case audience = "aud"
                case subject = "sub"
                case authorizedPresenter = "azp"
                case issuedAt = "iat"
                case expires = "exp"
                case notBefore = "nbf"
                case tenantId = "tid"
                case objectId = "oid"
                case userID = "user_id"
            }

            var issuer: String
            var audience: AudienceClaim
            var subject = "test-user"
            var authorizedPresenter = "mobile-client"
            var issuedAt = Int(Date().timeIntervalSince1970)
            var expires = Int(Date().addingTimeInterval(3600).timeIntervalSince1970)
            var notBefore = Int(Date().addingTimeInterval(-60).timeIntervalSince1970)
            var tenantId = "11111111-2222-3333-4444-555555555555"
            var objectId = "test-object"
            var userID = "test-user"

            func verify(using _: some JWTAlgorithm) async throws {}
        }
        struct AppleLogin: Authenticatable {
            let subject: String
        }

        struct AppleAuthenticator: BearerAuthenticator {
            let clientID: String

            func authenticate(bearer: BearerAuthorization, for request: Request) async throws {
                //                let token = try await request.jwt.apple.verify(bearer.token, applicationIdentifier: clientID)
                //                request.auth.login(AppleLogin(subject: token.subject.value))
            }
        }

        // JWKS JSON with RSA key taken from JWTKit Tests
        let mockJWKS = """
            {
                "keys": [
                    {
                        "kty": "RSA",
                        "kid": "test-apple-key",
                        "use": "sig",
                        "alg": "RS256",
                        "n": "y_FtQ_cOcx6ZgyaqU54CESfkpttXuNnEZ07nYXXo8ylIiUFpB0r0Fecgv_tIhF1LFCWBHUsqyoSRQz0_iBRnYyIsG-yF_q1K3ll5Q_2GAS9_28jBuJGKDuKIj6dgPlr33si6bjeePTl4ZO6OZFxGYyn4x035pwGwjKGFuQRKYh0AtxwHiWeRIsAJ_B2Z-VGOpcSXH-x_YUfN8Q9FuyGUzcsVLuGizbooRSMSSoD_y_8veWOnXWbMsh0KKTON_-yTmAcLn2tOzFmsYgHQXatW0f2XjrdmmWl4VfiekFKFDvGenxum9nEJrzIJOMm6qHnIiyCNA3xbMqmr7oqeIUa-fQ",
                        "e": "AQAB"
                    }
                ]
            }
            """

        let rsaPrivateKeyPEM = """
            -----BEGIN PRIVATE KEY-----
            MIIEvAIBADANBgkqhkiG9w0BAQEFAASCBKYwggSiAgEAAoIBAQDL8W1D9w5zHpmD
            JqpTngIRJ+Sm21e42cRnTudhdejzKUiJQWkHSvQV5yC/+0iEXUsUJYEdSyrKhJFD
            PT+IFGdjIiwb7IX+rUreWXlD/YYBL3/byMG4kYoO4oiPp2A+WvfeyLpuN549OXhk
            7o5kXEZjKfjHTfmnAbCMoYW5BEpiHQC3HAeJZ5EiwAn8HZn5UY6lxJcf7H9hR83x
            D0W7IZTNyxUu4aLNuihFIxJKgP/L/y95Y6ddZsyyHQopM43/7JOYBwufa07MWaxi
            AdBdq1bR/ZeOt2aZaXhV+J6QUoUO8Z6fG6b2cQmvMgk4ybqoeciLII0DfFsyqavu
            ip4hRr59AgMBAAECggEAUIw994XwMw922hG/W98gOd5jtHMVJnD73UGQqTGEm+VG
            PM+Ux8iWtr/ec3Svo3elW4OkhwlVET9ikAf0u64zVzf769ty4K9YzpDQEEZlUrqL
            6SZVPKxetppKDVKx9G7BT0BAQZ+947h7EIIXwxOeyTOeijkFzSwhqqlwwy4qoqzV
            FTQS20QHE62hxzwuS5HBqw8ds183qAg9NbzR0Cp4za9qTiBB6C8KEcLqeatO+q+d
            VCDsJcAMZOvW14N6BozKgbQ/WXZQ/3kNUPBndZLzzqaILFNmB1Zf2DVVJ9gU7+EK
            xOac60StIfG81NllCTBrmRVq8yitNqwmutHMlxrIkQKBgQDvp39MkEHtNunFGkI5
            R8IB5BZjtx5OdRBKkmPasmNU8U0XoQAJUKY/9piIpCtRi87tMXv8WWmlbULi66pu
            4BnMIisw78xlIWRZTSizFrkFcEoVgEnbZBtSrOg/J5PAcjLEGCQoAdmMXAekR2/m
            htv7FPijHPNUjyIFLaxwjl9izwKBgQDZ2mQeKNRHjIb5ZBzB0ZCvUy2y4+kaLrhZ
            +CWMN1flL4dd1KuZKvCEfHY9kWOjqw6XneN4yT0aPmbBft4fihiiNW0Sm8i+fSpy
            g0klw2HJl49wnwctBpRgTdMKGo9n14OGeu0xKOAy7I4j1tKrUXiRWnP9R583Ti7c
            w7YHgdHM8wKBgEV147SaPzF08A6bzMPzY2zO4hpmsdcFoQIsKdryR04QXkrR9EO+
            52C0pYM9Kf0Jq6Ed7ZS3iaJT58YDjjNyqqd648/cQP6yzfYAIiK+HERSRnay5zU6
            b5zn1qyvWOi3cLVbVedumdJPvjtEJU/ImKvOaT5FntVMYwzjLw60hTsLAoGAZJnt
            UeAY51GFovUQMpDL96q5l7qXknewuhtVe4KzHCrun+3tsDWcDBJNp/DTymjbvDg1
            KzoC9XOLkB8+A+KJrZ5uWAGImi7Cw07NIJsxNR7AJonJjolTS4Wkxy2su49SNW/e
            yKzPm7SRjwtNDb/5pWXX2kaQx8Fa8qeOD7lrYPECgYAwQ6o0vYmr+L1tOZZgMVv9
            Jusa8beVUH5hyduJjmxbYOtFTkggAozdx7rs4BgyRsmDlV48cEmcVf/7IH4gMJLb
            O+bbERwCYUChe+piANhnwfwDHzbRd8mmQus54P06X7bWu6Rmi7gbQGVN/Z6VhbIm
            D2cOo0w4bk/3yb01xz1MEw==
            -----END PRIVATE KEY-----
            """

        try await withApp { app in
            let jwtService = JWTService(client: app.client)

            app.get("mock-apple-jwks") { _ in
                Response(
                    status: .ok,
                    headers: [.contentType: "application/json"],
                    body: .init(string: mockJWKS)
                )
            }

            app.get("apple-verify") { req async throws -> String in
                //                let token = try await req.jwt.apple.verify()
                //                return token.subject.value
                return ""
            }

            let protectedApple = app.grouped(
                AppleAuthenticator(clientID: "com.example.app"),
                AppleLogin.guardMiddleware())
            protectedApple.get("apple-auth") { req -> String in
                try req.auth.require(AppleLogin.self).subject
            }

            app.get("apple-verify-custom") { req async throws -> String in
                //                let token = try await req.jwt.apple.verify(applicationIdentifier: "com.custom.app")
                //                return token.subject.value
                return ""
            }
            app.get("apple-verify-conflict") { req async throws -> String in
                //                try await req.jwt.apple.verify(
                //                    applicationIdentifier: "com.example.app",
                //                    expectedAudiences: ["com.example.app"]
                //                ).subject.value
                return ""
            }

            app.get("apple-verify-multi") { req async throws -> String in
                //                try await req.jwt.apple.verify(expectedAudiences: ["com.example.app", "com.wrong.app"]).subject.value
                return ""
            }
            app.get("apple-verify-trusted") { req async throws -> String in
                //                try await req.jwt.apple.verify(
                //                    expectedAudiences: ["com.example.app"],
                //                    trustedAdditionalAudiences: ["com.wrong.app"]
                //                ).subject.value
                return ""
            }
            app.get("generic-verify") { req async throws -> String in
                try await jwtService.verify(req, as: AppleIdentityToken.self, expectedAudience: "com.example.app")
                return ""
            }
            app.get("generic-verify-multi") { req async throws -> String in
                try await jwtService.verify(
                    req,
                    as: AppleIdentityToken.self,
                    expectedAudiences: ["com.example.app", "com.wrong.app"]
                ).subject.value
            }
            app.get("generic-verify-unchecked") { req async throws -> String in
                func verifyAsPayload<Payload: JWTPayload>(_ request: Request, as _: Payload.Type) async throws -> Payload {
                    try await jwtService.verifyApplicationToken(request, as: Payload.self)
                }
                return try await verifyAsPayload(req, as: AppleIdentityToken.self).subject.value
            }
            app.get("google-verify") { req async throws -> String in
                //                try await req.jwt.google.verify().subject.value
                return ""
            }
            app.get("google-verify-conflict") { req async throws -> String in
                //                try await req.jwt.google.verify(
                //                    applicationIdentifier: "server-client",
                //                    expectedAudiences: ["server-client"]
                //                ).subject.value
                return ""
            }
            app.get("google-verify-presenter") { req async throws -> String in
                //                try await req.jwt.google.verify(trustedAuthorizedPresenters: ["mobile-client"]).subject.value
                return ""
            }
            app.get("google-verify-wrong-presenter") { req async throws -> String in
                //                try await req.jwt.google.verify(trustedAuthorizedPresenters: ["other-client"]).subject.value
                return ""
            }
            app.get("microsoft-verify") { req async throws -> String in
                //                try await req.jwt.microsoft.verify().subject.value
                return ""
            }
            app.get("microsoft-verify-conflict") { req async throws -> String in
                //                try await req.jwt.microsoft.verify(
                //                    applicationIdentifier: "microsoft-client",
                //                    expectedAudiences: ["microsoft-client"]
                //                ).subject.value
                return ""
            }
            app.get("firebase-verify") { req async throws -> String in
                //                try await req.jwt.firebaseAuth.verify().subject.value
                return ""
            }
            app.get("firebase-verify-conflict") { req async throws -> String in
                //                try await req.jwt.firebaseAuth.verify(
                //                    applicationIdentifier: "project-one",
                //                    expectedAudiences: ["project-one"]
                //                ).subject.value
                return ""
            }
            app.get("firebase-verify-multi") { req async throws -> String in
                //                try await req.jwt.firebaseAuth.verify(expectedAudiences: ["project-one", "project-two"]).subject.value
                return ""
            }

            let privateKey = try Insecure.RSA.PrivateKey(pem: rsaPrivateKeyPEM)
            let signingKeys = await JWTKeyCollection().add(
                rsa: privateKey,
                digestAlgorithm: .sha256,
                kid: "test-apple-key"
            )

            await jwtService.keys.add(rsa: privateKey.publicKey, digestAlgorithm: .sha256, kid: "test-apple-key")

            // Valid token with correct application identifier
            let validPayload = AppleIdentityToken(
                issuer: "https://appleid.apple.com",
                audience: "com.example.app",
                expires: .init(value: Date().addingTimeInterval(3600)),
                issuedAt: .init(value: Date()),
                subject: "001234.abcdef1234567890.1234",
                email: "test@privaterelay.appleid.com",
                emailVerified: true
            )
            let validToken = try await signingKeys.sign(validPayload, kid: "test-apple-key")

            try await app.testing(.running) { client in
                guard let port = try await app.server.listeningAddress.port else {
                    Issue.record("Failed to get port")
                    return
                }
                //                app.jwt.apple.jwksEndpoint = "http://localhost:\(port)/mock-apple-jwks"
                //                app.jwt.apple.applicationIdentifier = "com.example.app"

                let verifyResponse = try await client.get("apple-verify", headers: [.authorization: "Bearer \(validToken)"])
                #expect(verifyResponse.status == .ok)
                #expect(verifyResponse.body.string == "001234.abcdef1234567890.1234")

                // Token with wrong application identifier should fail
                let wrongAudiencePayload = AppleIdentityToken(
                    issuer: "https://appleid.apple.com",
                    audience: "com.wrong.app",
                    expires: .init(value: Date().addingTimeInterval(3600)),
                    issuedAt: .init(value: Date()),
                    subject: "001234.abcdef1234567890.1234"
                )
                let wrongAudienceToken = try await signingKeys.sign(wrongAudiencePayload, kid: "test-apple-key")

                let wrongAudienceResponse = try await client.get("apple-verify", headers: [.authorization: "Bearer \(wrongAudienceToken)"])
                #expect(wrongAudienceResponse.status == .unauthorized)

                // Expired token should fail
                let expiredPayload = AppleIdentityToken(
                    issuer: "https://appleid.apple.com",
                    audience: "com.example.app",
                    expires: .init(value: Date().addingTimeInterval(-3600)),
                    issuedAt: .init(value: Date().addingTimeInterval(-7200)),
                    subject: "001234.abcdef1234567890.1234"
                )
                let expiredToken = try await signingKeys.sign(expiredPayload, kid: "test-apple-key")

                let expiredTokenResponse = try await client.get("apple-verify", headers: [.authorization: "Bearer \(expiredToken)"])
                #expect(expiredTokenResponse.status == .unauthorized)

                // Token with wrong issuer should fail
                let wrongIssuerPayload = AppleIdentityToken(
                    issuer: "https://notapple.com",
                    audience: "com.example.app",
                    expires: .init(value: Date().addingTimeInterval(3600)),
                    issuedAt: .init(value: Date()),
                    subject: "001234.abcdef1234567890.1234"
                )
                let wrongIssuerToken = try await signingKeys.sign(wrongIssuerPayload, kid: "test-apple-key")

                let wrongIssuerResponse = try await client.get("apple-verify", headers: [.authorization: "Bearer \(wrongIssuerToken)"])
                #expect(wrongIssuerResponse.status == .unauthorized)

                // Missing authorization header should fail
                let missingAuthHeaderResponse = try await client.get("apple-verify")
                #expect(missingAuthHeaderResponse.status == .unauthorized)

                // Verify application identifier can be overridden per-request
                let customAudiencePayload = AppleIdentityToken(
                    issuer: "https://appleid.apple.com",
                    audience: "com.custom.app",
                    expires: .init(value: Date().addingTimeInterval(3600)),
                    issuedAt: .init(value: Date()),
                    subject: "custom-user-id"
                )
                let customToken = try await signingKeys.sign(customAudiencePayload, kid: "test-apple-key")

                let customKidResponse = try await client.get("apple-verify-custom", headers: [.authorization: "Bearer \(customToken)"])
                #expect(customKidResponse.status == .ok)
                #expect(customKidResponse.body.string == "custom-user-id")

                func expectStatus(
                    _ route: String, token: String, status: HTTPResponse.Status, sourceLocation: SourceLocation = #_sourceLocation
                ) async throws {
                    let response = try await client.get(
                        "http://localhost:\(port)/\(route)",
                        headers: [.authorization: "Bearer \(token)"])
                    #expect(response.status == status, sourceLocation: sourceLocation)
                }

                try await expectStatus("apple-auth", token: validToken, status: .ok)
                try await expectStatus("apple-auth", token: wrongAudienceToken, status: .unauthorized)
                try await expectStatus("apple-verify-conflict", token: validToken, status: .unauthorized)
                try await expectStatus("generic-verify", token: validToken, status: .ok)
                try await expectStatus("generic-verify", token: wrongAudienceToken, status: .unauthorized)
                try await expectStatus("generic-verify-unchecked", token: wrongAudienceToken, status: .internalServerError)

                let mixedAudienceToken = try await signingKeys.sign(
                    ProviderFixture(
                        issuer: "https://appleid.apple.com",
                        audience: .init(value: ["com.example.app", "com.wrong.app"])),
                    kid: "test-apple-key")
                try await expectStatus("apple-verify", token: mixedAudienceToken, status: .unauthorized)
                try await expectStatus("apple-verify-multi", token: mixedAudienceToken, status: .ok)
                try await expectStatus("apple-verify-trusted", token: mixedAudienceToken, status: .ok)
                try await expectStatus("generic-verify-multi", token: mixedAudienceToken, status: .ok)

                //                app.jwt.google.jwksEndpoint = "http://localhost:\(port)/mock-apple-jwks"
                //                app.jwt.google.applicationIdentifier = "server-client"
                let googleToken = try await signingKeys.sign(
                    ProviderFixture(issuer: "https://accounts.google.com", audience: "server-client"),
                    kid: "test-apple-key")
                try await expectStatus("google-verify", token: googleToken, status: .ok)
                try await expectStatus("google-verify-conflict", token: googleToken, status: .unauthorized)
                try await expectStatus("google-verify-presenter", token: googleToken, status: .ok)
                try await expectStatus("google-verify-wrong-presenter", token: googleToken, status: .unauthorized)
                let otherGoogleToken = try await signingKeys.sign(
                    ProviderFixture(issuer: "https://accounts.google.com", audience: "other-client"),
                    kid: "test-apple-key")
                try await expectStatus("google-verify", token: otherGoogleToken, status: .unauthorized)

                //                app.jwt.microsoft.jwksEndpoint = "http://localhost:\(port)/mock-apple-jwks"
                //                app.jwt.microsoft.applicationIdentifier = "microsoft-client"
                let microsoftIssuer = "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
                let microsoftToken = try await signingKeys.sign(
                    ProviderFixture(issuer: microsoftIssuer, audience: "microsoft-client"),
                    kid: "test-apple-key")
                try await expectStatus("microsoft-verify", token: microsoftToken, status: .ok)
                try await expectStatus("microsoft-verify-conflict", token: microsoftToken, status: .unauthorized)
                let otherMicrosoftToken = try await signingKeys.sign(
                    ProviderFixture(issuer: microsoftIssuer, audience: "other-client"),
                    kid: "test-apple-key")
                try await expectStatus("microsoft-verify", token: otherMicrosoftToken, status: .unauthorized)

                //                app.jwt.firebaseAuth.jwksEndpoint = "http://localhost:\(port)/mock-apple-jwks"
                //                app.jwt.firebaseAuth.applicationIdentifier = "project-one"
                let firebaseToken = try await signingKeys.sign(
                    ProviderFixture(issuer: "https://securetoken.google.com/project-one", audience: "project-one"),
                    kid: "test-apple-key")
                try await expectStatus("firebase-verify", token: firebaseToken, status: .ok)
                try await expectStatus("firebase-verify-conflict", token: firebaseToken, status: .unauthorized)
                let otherFirebaseToken = try await signingKeys.sign(
                    ProviderFixture(issuer: "https://securetoken.google.com/project-two", audience: "project-two"),
                    kid: "test-apple-key")
                try await expectStatus("firebase-verify", token: otherFirebaseToken, status: .unauthorized)
                try await expectStatus("firebase-verify-multi", token: otherFirebaseToken, status: .ok)

                //                app.jwt.apple.applicationIdentifier = nil
                try await expectStatus("apple-verify", token: wrongAudienceToken, status: .ok)
            }
        }
    }

    @Test("Test Microsoft Endpoint Switch")
    func testMicrosoftEndpointSwitch() async throws {
        try await withApp { app in
            let jwtService = JWTService(client: app.client)
            await jwtService.keys.add(hmac: "a-string-secret-at-least-256-bits-long", digestAlgorithm: .sha256)

            let testUser = TestUser(name: "foo")
            let token = try await jwtService.keys.sign(testUser)

            //            app.jwt.microsoft.applicationIdentifier = ""
            app.get("microsoft") { req async throws in
                //                let token = try await req.jwt.microsoft.verify()
                //                return token.name ?? "none"
                return ""
            }

            try await app.testing { client in
                let response1 = try await client.get("microsoft", headers: [.authorization: "Bearer \(token)"])
                #expect(response1.status == .unauthorized)

                //                app.jwt.microsoft.jwksEndpoint = "https://login.microsoftonline.com/common/discovery/v2.0/keys"
                let response2 = try await client.get("microsoft", headers: [.authorization: "Bearer \(token)"])
                #expect(response2.status == .unauthorized)

                // Use a non-existent endpoint to show that endpoint switching works
                //                app.jwt.microsoft.jwksEndpoint = "https://login.microsoftonline.com/nonexistent/endpoint"
                let response3 = try await client.get("microsoft", headers: [.authorization: "Bearer \(token)"])
                #expect(response3.status == .internalServerError)
            }
        }
    }
}
