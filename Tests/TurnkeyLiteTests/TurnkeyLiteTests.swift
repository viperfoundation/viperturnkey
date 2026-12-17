// Vectors from tkhq/sdk@b460d84571ea6fd135d9f5061f608824e14655cb (Apache-2.0):
//   packages/crypto/src/__tests__/crypto-test.ts "decryptExportBundle Tests" (a bundle signed by Turnkey's
//     production signer, its embedded key and organization), and
//   packages/api-key-stamper/src/__fixtures__/api-key.{private,public,public.pem} (stamp-test.ts).

import CryptoKit
import XCTest
@testable import TurnkeyLite

final class TurnkeyLiteTests: XCTestCase {
    let tsBundle = """
    {"version":"v1.0.0","data":"7b22656e6361707065645075626c6963223a2230343434313065633837653566653266666461313561313866613337376132316133633431633334373666383631333362343238306164373631303266343064356462326463353362343730303763636139336166666330613535316464353134333937643039373931636664393233306663613330343862313731663364363738222c2263697068657274657874223a22656662303538626633666634626534653232323330326266326636303738363062343237346232623031616339343536643362613638646135613235363236303030613839383262313465306261663061306465323966353434353461333739613362653664633364386339343938376131353638633764393566396663346239316265663232316165356562383432333361323833323131346431373962646664636631643066376164656231353766343131613439383430222c226f7267616e697a6174696f6e4964223a2266396133316336342d643630342d343265342d396265662d613737333039366166616437227d","dataSignature":"304502203a7dc258590a637e76f6be6ed1a2080eed5614175060b9073f5e36592bdaf610022100ab9955b603df6cf45408067f652da48551652451b91967bf37dd094d13a7bdd4","enclaveQuorumPublic":"04cf288fe433cc4e1aa0ce1632feac4ea26bf2f5a09dcfe5a42c398e06898710330f0572882f4dbdf0f5304b8fc8703acd69adca9a4bbf7f5d00d20a5e364b2569"}
    """
    let tsEmbedded = "ffc6090f14bcf260e5dfe63f45412e60a477bb905956d7cc90195b71c2a544b3"
    let tsOrg = "f9a31c64-d604-42e4-9bef-a773096afad7"
    var tsTarget: P256.KeyAgreement.PrivateKey { try! .init(rawRepresentation: unhex(tsEmbedded)!) }

    // RFC 8032 7.1 test 1 and 2.
    let seed1 = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    let pub1 = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
    let pub2 = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"

    // MARK: export bundle (crypto-test.ts vector, production signer, no override)

    func testDecryptTsBundleWithProductionSigner() throws {
        let out = try EnclaveBundle.decryptExport(tsBundle, organizationId: tsOrg, target: tsTarget)
        XCTAssertEqual(hex(out), "6c656166206c61647920756e74696c20696e646963617465207072616973652066696e616c20726f75746520746f6173742063616b65206d696e696d756d20696e7365637420756e6b6e6f776e")
        XCTAssertEqual(String(decoding: out, as: UTF8.self), "leaf lady until indicate praise final route toast cake minimum insect unknown")
    }

    func testRejectsWrongOrganization() {
        XCTAssertThrowsError(try EnclaveBundle.decryptExport(tsBundle, organizationId: "6aa382cb-af20-42b5-a2c6-e58815c470b3", target: tsTarget)) {
            XCTAssertEqual($0 as? TurnkeyLiteError, .wrongOrganization)
        }
    }

    func testRejectsBadSignature() {
        let tampered = tsBundle.replacingOccurrences(of: "304502203a7d", with: "304502203a7e")
        XCTAssertThrowsError(try EnclaveBundle.decryptExport(tampered, organizationId: tsOrg, target: tsTarget)) {
            XCTAssertEqual($0 as? TurnkeyLiteError, .badSignature)
        }
        // data changed under the same signature
        let flipped = tsBundle.replacingOccurrences(of: "7b22656e63", with: "7b22656e64")
        XCTAssertThrowsError(try EnclaveBundle.decryptExport(flipped, organizationId: tsOrg, target: tsTarget)) {
            XCTAssertEqual($0 as? TurnkeyLiteError, .badSignature)
        }
    }

    func testRejectsOtherSignerAndOtherTarget() throws {
        let signer = P256.Signing.PrivateKey()
        let target = P256.KeyAgreement.PrivateKey()
        let bundle = try makeBundle(Data(unhex(seed1)!), org: tsOrg, receiver: target.publicKey, signer: signer)
        // A bundle signed by anyone but the pinned production signer is refused.
        XCTAssertThrowsError(try EnclaveBundle.decryptExport(bundle, organizationId: tsOrg, target: target)) {
            XCTAssertEqual($0 as? TurnkeyLiteError, .wrongSigner)
        }
        let signerHex = hex(signer.publicKey.x963Representation)
        XCTAssertEqual(hex(try EnclaveBundle.decryptExport(bundle, organizationId: tsOrg, target: target, signer: signerHex)), seed1)
        // Another device's target key cannot open it.
        XCTAssertThrowsError(try EnclaveBundle.decryptExport(bundle, organizationId: tsOrg, target: .init(), signer: signerHex))
    }

    func testSeedMustMatchPublicKey() {
        XCTAssertTrue(TurnkeyLite.seed(unhex(seed1)!, matches: pub1.uppercased()))
        XCTAssertFalse(TurnkeyLite.seed(unhex(seed1)!, matches: pub2))
        XCTAssertFalse(TurnkeyLite.seed(unhex(seed1 + pub1)!, matches: pub1)) // 64-byte form refused
    }

    // MARK: OTP bundle (encryptOtpCodeToBundle)

    func testOtpSealOpensForTheEnclaveTarget() throws {
        let tlsSigner = P256.Signing.PrivateKey()
        let enclave = P256.KeyAgreement.PrivateKey()
        let inner = Data(#"{"targetPublic":"\#(hex(enclave.publicKey.x963Representation))"}"#.utf8)
        let target = try signed(inner, by: tlsSigner)
        let sealed = try EnclaveBundle.encryptOtp(code: "123456", targetBundle: target, publicKey: "02ab",
                                                  signer: hex(tlsSigner.publicKey.x963Representation))
        let j = try JSONSerialization.jsonObject(with: Data(sealed.utf8)) as! [String: String]
        let enc = unhex(j["encappedPublic"]!)!
        XCTAssertEqual(enc.count, 65) // uncompressed, as formatHpkeBuf writes it
        var r = try HPKE.Recipient(privateKey: enclave, ciphersuite: EnclaveBundle.suite, info: EnclaveBundle.info, encapsulatedKey: enc)
        let plain = try r.open(unhex(j["ciphertext"]!)!, authenticating: enc + enclave.publicKey.x963Representation)
        XCTAssertEqual(String(decoding: plain, as: UTF8.self), #"{"otp_code":"123456","public_key":"02ab"}"#)
        // Not the pinned TLS fetcher key: refused.
        XCTAssertThrowsError(try EnclaveBundle.encryptOtp(code: "1", targetBundle: target, publicKey: "02ab"))
    }

    // MARK: stamp (stamp-test.ts with the api-key-stamper fixture)

    func testStampFormat() throws {
        let key = try P256.Signing.PrivateKey(rawRepresentation: unhex("487f361ddfd73440e707f4daa6775b376859e8a3c9f29b3bb694a12927c0213c")!)
        XCTAssertEqual(hex(key.publicKey.compressedRepresentation), "02f739f8c77b32f4d5f13265861febd76e7a9c61a1140d296b8c16302508870316")
        let pem = try P256.Signing.PublicKey(pemRepresentation: """
        -----BEGIN PUBLIC KEY-----
        MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE9zn4x3sy9NXxMmWGH+vXbnqcYaEU
        DSlrjBYwJQiHAxbCSXCteBHM2dp/G4jyAr66x3BmPvWLpoNGGG3XeCAN1A==
        -----END PUBLIC KEY-----
        """)
        let body = Data("hello from TKHQ!".utf8)
        let stamp = try Stamper.stamp(body, key: key)
        XCTAssertFalse(stamp.contains("=") || stamp.contains("+") || stamp.contains("/"))
        let json = String(decoding: unbase64url(stamp)!, as: UTF8.self)
        XCTAssertTrue(json.hasPrefix(#"{"publicKey":"02f739f8c77b32f4d5f13265861febd76e7a9c61a1140d296b8c16302508870316","scheme":"SIGNATURE_SCHEME_TK_API_P256","signature":""#))
        let d = try JSONSerialization.jsonObject(with: Data(json.utf8)) as! [String: String]
        let sig = try P256.Signing.ECDSASignature(derRepresentation: unhex(d["signature"]!)!)
        XCTAssertTrue(pem.isValidSignature(sig, for: body))
        XCTAssertFalse(pem.isValidSignature(sig, for: Data("something else that wasn't stamped".utf8)))
    }

    func testClientSignatureMessagesAndRawSignature() throws {
        XCTAssertEqual(TurnkeyLite.loginMessage(tokenId: "t1", sessionPublicKey: "02ab"),
                       #"{"login":{"publicKey":"02ab"},"tokenId":"t1","type":"USAGE_TYPE_LOGIN"}"#)
        XCTAssertEqual(TurnkeyLite.signupMessage(tokenId: "t1", email: "a/b@c.co"),
                       #"{"signupV2":{"apiKeys":[],"authenticators":[],"oauthProviders":[],"email":"a/b@c.co"},"tokenId":"t1","type":"USAGE_TYPE_SIGNUP"}"#)
        let key = P256.Signing.PrivateKey()
        let raw = try Stamper.signRaw("m", key: key)
        XCTAssertEqual(raw.count, 128)
        XCTAssertTrue(key.publicKey.isValidSignature(try .init(rawRepresentation: unhex(raw)!), for: Data("m".utf8)))
    }

    func testJwtClaimsAndSession() {
        let payload = base64url(Data(#"{"exp":4102444800,"public_key":"02ab","organization_id":"sub-1"}"#.utf8))
        let c = TurnkeyLite.jwtClaims("h.\(payload).s")
        XCTAssertEqual(c?["organization_id"] as? String, "sub-1")
        XCTAssertNil(TurnkeyLite.jwtClaims("nope"))

        let s = TurnkeySession(organizationId: "o", expiresAt: Date().addingTimeInterval(600), key: .init())
        XCTAssertFalse(s.isExpired)
        s.clear()
        XCTAssertTrue(s.isExpired)
        XCTAssertThrowsError(try s.signingKey())
        XCTAssertTrue(TurnkeySession(organizationId: "o", expiresAt: Date(), key: .init()).isExpired)
    }

    func testLegalNotice() {
        XCTAssertTrue(TurnkeyLite.legalNotice.contains("Copyright 2023 Turnkey"))
        XCTAssertTrue(TurnkeyLite.legalNotice.contains("Apache License"))
    }

    func testUrls() {
        let t = TurnkeyLite(authProxyConfigId: "x")
        XCTAssertEqual(t.authProxyURL.appendingPathComponent("/v1/otp_init_v2").absoluteString, "https://authproxy.turnkey.com/v1/otp_init_v2")
        XCTAssertEqual(t.apiBaseURL.appendingPathComponent("/public/v1/query/get_activity").absoluteString, "https://api.turnkey.com/public/v1/query/get_activity")
    }

    // MARK: live (needs the founder: only sends a code)

    /// VIPER_TURNKEY_LIVE=1 VIPER_TURNKEY_EMAIL=you@example.com swift test --filter testLiveSendCode
    func testLiveSendCode() async throws {
        let env = ProcessInfo.processInfo.environment
        guard env["VIPER_TURNKEY_LIVE"] == "1", let email = env["VIPER_TURNKEY_EMAIL"] else {
            throw XCTSkip("set VIPER_TURNKEY_LIVE=1 and VIPER_TURNKEY_EMAIL")
        }
        // Vipergram ViperTurnkeyConfig.authProxyConfigId (public id).
        let c = try await TurnkeyLite(authProxyConfigId: "d8040c15-b377-4ece-8ec3-e787c2ab2226").sendCode(email: email)
        XCTAssertFalse(c.otpId.isEmpty)
        XCTAssertNoThrow(try EnclaveBundle.signedData(c.targetBundle, signer: EnclaveBundle.productionTlsFetcherSigner))
    }

    // MARK: helpers

    func signed(_ inner: Data, by signer: P256.Signing.PrivateKey) throws -> String {
        let sig = try signer.signature(for: inner).derRepresentation
        return #"{"version":"v1.0.0","data":"\#(hex(inner))","dataSignature":"\#(hex(sig))","enclaveQuorumPublic":"\#(hex(signer.publicKey.x963Representation))"}"#
    }

    func makeBundle(_ plain: Data, org: String, receiver: P256.KeyAgreement.PublicKey, signer: P256.Signing.PrivateKey) throws -> String {
        var sender = try HPKE.Sender(recipientKey: receiver, ciphersuite: EnclaveBundle.suite, info: EnclaveBundle.info)
        let enc = sender.encapsulatedKey
        let ct = try sender.seal(plain, authenticating: enc + receiver.x963Representation)
        return try signed(Data(#"{"encappedPublic":"\#(hex(enc))","ciphertext":"\#(hex(ct))","organizationId":"\#(org)"}"#.utf8), by: signer)
    }
}
