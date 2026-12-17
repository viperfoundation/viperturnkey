//
//  TurnkeyLite.swift
//  Ported from tkhq/sdk@b460d84571ea6fd135d9f5061f608824e14655cb, Apache-2.0, modified:
//    packages/core/src/__generated__/sdk-client-base.ts (request, activity + polling, authProxyRequest,
//      proxyInitOtpV2, proxyVerifyOtpV2, proxyGetAccount, proxyOtpLoginV2, proxySignupV2,
//      getWalletAccounts, createWallet, exportWalletAccount, deleteSubOrganization)
//    packages/core/src/__clients__/core.ts (initOtp, verifyOtp, loginWithOtp, signUpWithOtp, completeOtp)
//    packages/core/src/utils.ts (decodeVerificationToken, getClientSignatureMessageForLogin/Signup,
//      buildSignUpBody, parseSession)
//  Modified: one email login only; the session key lives in memory (never the Keychain, never logged);
//  login goes through the Auth Proxy's otp_login_v2 with a client signature, as signup does.
//

import CryptoKit
import Foundation

/// An email OTP waiting for its code. Neither field is secret without the code.
public struct OtpChallenge: Sendable, Codable, Equatable {
    public let otpId: String
    public let targetBundle: String
    public init(otpId: String, targetBundle: String) { (self.otpId, self.targetBundle) = (otpId, targetBundle) }
}

public struct WalletAccount: Sendable, Equatable {
    public let address: String
    public let publicKey: String
}

/// A logged-in sub-organization: the session JWT and its P-256 key, in memory only. clear() drops the key.
public final class TurnkeySession: @unchecked Sendable {
    public let organizationId: String
    public let expiresAt: Date
    let publicKeyHex: String
    private var key: P256.Signing.PrivateKey?
    private let lock = NSLock()

    init(organizationId: String, expiresAt: Date, key: P256.Signing.PrivateKey) {
        (self.organizationId, self.expiresAt, self.key) = (organizationId, expiresAt, key)
        publicKeyHex = hex(key.publicKey.compressedRepresentation)
    }

    public var isExpired: Bool { lock.withLock { key == nil } || Date() >= expiresAt.addingTimeInterval(-10) }

    /// Drops the private key (CryptoKit zeroes its storage when freed).
    public func clear() { lock.withLock { key = nil } }

    func signingKey() throws -> P256.Signing.PrivateKey {
        guard !isExpired, let k = lock.withLock({ key }) else { throw TurnkeyLiteError.sessionExpired }
        return k
    }
}

public struct TurnkeyLite: Sendable {
    public let authProxyConfigId: String
    public var apiBaseURL = URL(string: "https://api.turnkey.com")!
    public var authProxyURL = URL(string: "https://authproxy.turnkey.com")!
    public var urlSession: URLSession = .shared
    var exportSigner = EnclaveBundle.productionSigner
    var otpSigner = EnclaveBundle.productionTlsFetcherSigner

    public init(authProxyConfigId: String) { self.authProxyConfigId = authProxyConfigId }

    // MARK: email OTP (core.ts initOtp / completeOtp)

    /// Sends the email code (proxyInitOtpV2). The email is passed through as given: normalize it first.
    public func sendCode(email: String) async throws -> OtpChallenge {
        let r = try await proxy("/v1/otp_init_v2", ["contact": email, "otpType": "OTP_TYPE_EMAIL"])
        guard let id = r["otpId"] as? String, let target = r["otpEncryptionTargetBundle"] as? String
        else { throw TurnkeyLiteError.badResponse }
        return OtpChallenge(otpId: id, targetBundle: target)
    }

    /// completeOtp: verifies the code with a new session key, signs the email's sub-organization up if it
    /// has none, then logs in. The returned session is bound to that key.
    public func verify(_ challenge: OtpChallenge, code: String, email: String) async throws -> TurnkeySession {
        let key = P256.Signing.PrivateKey()
        let pub = hex(key.publicKey.compressedRepresentation)

        let sealed = try EnclaveBundle.encryptOtp(code: code, targetBundle: challenge.targetBundle, publicKey: pub, signer: otpSigner)
        let v = try await proxy("/v1/otp_verify_v2", ["otpId": challenge.otpId, "encryptedOtpBundle": sealed])
        guard let token = v["verificationToken"] as? String, let claims = Self.jwtClaims(token),
              let tokenId = claims["id"] as? String else { throw TurnkeyLiteError.badResponse }
        // The enclave must have bound the token to our key; otherwise someone else's key would sign us in.
        guard claims["public_key"] as? String == pub else { throw TurnkeyLiteError.keyMismatch }

        let account = try await proxy("/v1/account", ["filterType": "EMAIL", "filterValue": email, "verificationToken": token])
        if (account["organizationId"] as? String ?? "").isEmpty {
            try await signUp(email: email, token: token, tokenId: tokenId, key: key)
        }
        return try await login(token: token, tokenId: tokenId, key: key)
    }

    // MARK: wallet (stamped API)

    /// The sub-organization's ed25519 account at `path`, created in a new wallet (TON v5R1 address) if missing.
    public func ed25519Account(_ s: TurnkeySession, path: String, walletName: String) async throws -> WalletAccount {
        if let a = try await findAccount(s, path: path) { return a }
        _ = try await activity(s, "/public/v1/submit/create_wallet", "ACTIVITY_TYPE_CREATE_WALLET", [
            "walletName": walletName,
            "accounts": [["curve": "CURVE_ED25519", "pathFormat": "PATH_FORMAT_BIP32", "path": path,
                          "addressFormat": "ADDRESS_FORMAT_TON_V5R1"]],
        ], resultKey: "createWalletResult")
        guard let a = try await findAccount(s, path: path) else { throw TurnkeyLiteError.badResponse }
        return a
    }

    /// exportWalletAccount to a one-time P-256 key, then decryptExportBundle (production signer, this
    /// sub-organization). Returns the 32-byte ed25519 seed only if it derives `expectedPublicKey`.
    /// The caller owns the seed: wipe it with resetBytes when done.
    public func exportAccountKey(_ s: TurnkeySession, address: String, expectedPublicKey: String) async throws -> Data {
        let target = P256.KeyAgreement.PrivateKey()
        let r = try await activity(s, "/public/v1/submit/export_wallet_account", "ACTIVITY_TYPE_EXPORT_WALLET_ACCOUNT",
                                   ["address": address, "targetPublicKey": hex(target.publicKey.x963Representation)],
                                   resultKey: "exportWalletAccountResult")
        guard let bundle = r["exportBundle"] as? String else { throw TurnkeyLiteError.badResponse }
        var seed = try EnclaveBundle.decryptExport(bundle, organizationId: s.organizationId, target: target, signer: exportSigner)
        guard Self.seed(seed, matches: expectedPublicKey) else {
            seed.resetBytes(in: 0..<seed.count)
            throw TurnkeyLiteError.keyMismatch
        }
        return seed
    }

    /// Deletes the whole sub-organization (wallet included), e.g. when the user deletes the account.
    public func deleteSubOrganization(_ s: TurnkeySession) async throws {
        _ = try await activity(s, "/public/v1/submit/delete_sub_organization", "ACTIVITY_TYPE_DELETE_SUB_ORGANIZATION",
                               ["deleteWithoutExport": true], resultKey: "deleteSubOrganizationResult")
    }

    public func clearSession(_ s: TurnkeySession) { s.clear() }

    /// NOTICE (tkhq/sdk attribution, files ported) and the Apache-2.0 text, for the app's licences screen.
    public static var legalNotice: String {
        Bundle.module.url(forResource: "NOTICE-and-LICENSE", withExtension: "txt")
            .flatMap { try? String(contentsOf: $0, encoding: .utf8) } ?? ""
    }

    /// The key/public key check: a 32-byte ed25519 seed whose public key is `publicKeyHex`.
    public static func seed(_ seed: Data, matches publicKeyHex: String) -> Bool {
        guard seed.count == 32, let k = try? Curve25519.Signing.PrivateKey(rawRepresentation: seed) else { return false }
        return hex(k.publicKey.rawRepresentation) == publicKeyHex.lowercased()
    }

    // MARK: Auth Proxy login / signup (core.ts loginWithOtp / signUpWithOtp, utils.ts client signature messages)

    private func login(token: String, tokenId: String, key: P256.Signing.PrivateKey) async throws -> TurnkeySession {
        let pub = hex(key.publicKey.compressedRepresentation)
        let message = Self.loginMessage(tokenId: tokenId, sessionPublicKey: pub)
        let r = try await proxy("/v1/otp_login_v2", [
            "verificationToken": token, "publicKey": pub, "invalidateExisting": false,
            "clientSignature": try clientSignature(message, key: key),
        ])
        guard let jwt = r["session"] as? String, let c = Self.jwtClaims(jwt),
              let org = c["organization_id"] as? String, !org.isEmpty else { throw TurnkeyLiteError.badResponse }
        guard c["public_key"] as? String == pub else { throw TurnkeyLiteError.keyMismatch }
        let exp = (c["exp"] as? NSNumber).map { Date(timeIntervalSince1970: $0.doubleValue) } ?? Date().addingTimeInterval(900)
        return TurnkeySession(organizationId: org, expiresAt: exp, key: key)
    }

    private func signUp(email: String, token: String, tokenId: String, key: P256.Signing.PrivateKey) async throws {
        let message = Self.signupMessage(tokenId: tokenId, email: email)
        _ = try await proxy("/v1/signup_v2", [
            "userName": email, "userEmail": email, "authenticators": [], "apiKeys": [], "oauthProviders": [],
            "organizationName": "sub-org-\(Int(Date().timeIntervalSince1970 * 1000))",
            "verificationToken": token, "clientSignature": try clientSignature(message, key: key),
        ])
    }

    private func clientSignature(_ message: String, key: P256.Signing.PrivateKey) throws -> [String: String] {
        ["message": message, "publicKey": hex(key.publicKey.compressedRepresentation),
         "scheme": "CLIENT_SIGNATURE_SCHEME_API_P256", "signature": try Stamper.signRaw(message, key: key)]
    }

    /// getClientSignatureMessageForLogin: JSON.stringify({login:{publicKey}, tokenId, type}).
    static func loginMessage(tokenId: String, sessionPublicKey: String) -> String {
        #"{"login":{"publicKey":\#(jsonString(sessionPublicKey))},"tokenId":\#(jsonString(tokenId)),"type":"USAGE_TYPE_LOGIN"}"#
    }

    /// getClientSignatureMessageForSignup with buildSignUpBody's empty apiKeys/authenticators/oauthProviders.
    static func signupMessage(tokenId: String, email: String) -> String {
        #"{"signupV2":{"apiKeys":[],"authenticators":[],"oauthProviders":[],"email":\#(jsonString(email))},"tokenId":\#(jsonString(tokenId)),"type":"USAGE_TYPE_SIGNUP"}"#
    }

    /// decodeVerificationToken / parseSession: the JWT payload. Not a trust decision (the server checks it);
    /// we only read ids and compare our own public key.
    static func jwtClaims(_ jwt: String) -> [String: Any]? {
        let p = jwt.split(separator: ".", omittingEmptySubsequences: false)
        guard p.count == 3, let d = unbase64url(p[1]) else { return nil }
        return try? JSONSerialization.jsonObject(with: d) as? [String: Any]
    }

    // MARK: transport (sdk-client-base.ts)

    private func findAccount(_ s: TurnkeySession, path: String) async throws -> WalletAccount? {
        let r = try await api(s, "/public/v1/query/list_wallet_accounts", ["organizationId": s.organizationId])
        let accounts = r["accounts"] as? [[String: Any]] ?? []
        return accounts.lazy.compactMap { a -> WalletAccount? in
            guard a["curve"] as? String == "CURVE_ED25519", a["path"] as? String == path,
                  let addr = a["address"] as? String, let pub = a["publicKey"] as? String, !pub.isEmpty else { return nil }
            return WalletAccount(address: addr, publicKey: pub)
        }.first
    }

    /// activity(): submit, poll get_activity until terminal, return result[resultKey].
    private func activity(_ s: TurnkeySession, _ path: String, _ type: String, _ params: [String: Any],
                          resultKey: String) async throws -> [String: Any] {
        var r = try await api(s, path, ["type": type, "organizationId": s.organizationId, "parameters": params,
                                        "timestampMs": String(Int(Date().timeIntervalSince1970 * 1000))])
        func status() -> String { (r["activity"] as? [String: Any])?["status"] as? String ?? "" }
        var tries = 0
        while ["ACTIVITY_STATUS_CREATED", "ACTIVITY_STATUS_PENDING"].contains(status()), tries < 20 {
            tries += 1
            try await Task.sleep(nanoseconds: 1_000_000_000)
            guard let id = (r["activity"] as? [String: Any])?["id"] as? String else { throw TurnkeyLiteError.badResponse }
            r = try await api(s, "/public/v1/query/get_activity", ["organizationId": s.organizationId, "activityId": id])
        }
        guard status() == "ACTIVITY_STATUS_COMPLETED" else { throw TurnkeyLiteError.activity(status: status()) }
        let result = ((r["activity"] as? [String: Any])?["result"] as? [String: Any])?[resultKey] as? [String: Any]
        guard let result else { throw TurnkeyLiteError.badResponse }
        return result
    }

    private func api(_ s: TurnkeySession, _ path: String, _ body: [String: Any]) async throws -> [String: Any] {
        let data = try JSONSerialization.data(withJSONObject: body)
        return try await post(apiBaseURL.appendingPathComponent(path), data,
                              [Stamper.headerName: try Stamper.stamp(data, key: s.signingKey())])
    }

    private func proxy(_ path: String, _ body: [String: Any]) async throws -> [String: Any] {
        try await post(authProxyURL.appendingPathComponent(path), JSONSerialization.data(withJSONObject: body),
                       ["X-Auth-Proxy-Config-ID": authProxyConfigId])
    }

    private func post(_ url: URL, _ body: Data, _ headers: [String: String]) async throws -> [String: Any] {
        var req = URLRequest(url: url)
        req.httpMethod = "POST"
        req.httpBody = body
        req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        headers.forEach { req.setValue($0.value, forHTTPHeaderField: $0.key) }
        let (data, resp) = try await urlSession.data(for: req)
        let json = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
        let status = (resp as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            throw TurnkeyLiteError.server(status: status, message: json?["message"] as? String ?? "")
        }
        guard let json else { throw TurnkeyLiteError.badResponse }
        return json
    }
}
