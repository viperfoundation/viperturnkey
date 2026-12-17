//
//  EnclaveBundle.swift
//  Ported from tkhq/sdk@b460d84571ea6fd135d9f5061f608824e14655cb, Apache-2.0, modified:
//    packages/crypto/src/constants.ts (PRODUCTION_SIGNER_SIGN_PUBLIC_KEY, PRODUCTION_TLS_FETCHER_SIGN_PUBLIC_KEY)
//    packages/crypto/src/turnkey.ts (verifyEnclaveSignature, decryptExportBundle, encryptOtpCodeToBundle)
//    packages/crypto/src/crypto.ts (hpkeDecrypt, hpkeEncrypt, formatHpkeBuf)
//  The hand-written RFC 9180 steps of crypto.ts are CryptoKit's HPKE here (DHKEM P-256, HKDF-SHA256,
//  AES-256-GCM, info "turnkey_hpke": the info hash inside crypto.ts AES_KEY_INFO / IV_INFO), with the
//  same AAD: encapsulated key || receiver public key, both uncompressed. Only the hex output is kept.
//

import CryptoKit
import Foundation

public enum TurnkeyLiteError: Error, Equatable {
    case badBundle, wrongSigner, badSignature, wrongOrganization, keyMismatch
    case badResponse, sessionExpired
    /// Non-2xx from Turnkey; message is Turnkey's own text (never contains our key material).
    case server(status: Int, message: String)
    case activity(status: String)
}

enum EnclaveBundle {
    /// Turnkey's production signer enclave key: export bundles (constants.ts).
    static let productionSigner = "04cf288fe433cc4e1aa0ce1632feac4ea26bf2f5a09dcfe5a42c398e06898710330f0572882f4dbdf0f5304b8fc8703acd69adca9a4bbf7f5d00d20a5e364b2569"
    /// Turnkey's production TLS fetcher signing key: OTP encryption target bundles (constants.ts).
    static let productionTlsFetcherSigner = "046b4f88421f76b6ba418afc2ea1d8ced671337d7db6b80478a60d8531bf8f17fa9a512f0fef96fc0c9b4cd9dff70b34992e520ce04c79d931f6ff6296b547d201"

    static let suite = HPKE.Ciphersuite(kem: .P256_HKDF_SHA256, kdf: .HKDF_SHA256, aead: .AES_GCM_256)
    static let info = Data("turnkey_hpke".utf8)

    /// verifyEnclaveSignature: the bundle names the pinned signer and its DER signature over SHA-256(data)
    /// verifies; returns the signed data as JSON.
    static func signedData(_ bundle: String, signer: String) throws -> [String: Any] {
        guard let outer = try? JSONSerialization.jsonObject(with: Data(bundle.utf8)) as? [String: Any],
              let quorum = outer["enclaveQuorumPublic"] as? String,
              let dataHex = outer["data"] as? String, let sigHex = outer["dataSignature"] as? String
        else { throw TurnkeyLiteError.badBundle }
        guard quorum == signer else { throw TurnkeyLiteError.wrongSigner }
        guard let keyBytes = unhex(quorum), let key = try? P256.Signing.PublicKey(x963Representation: keyBytes),
              let data = unhex(dataHex), let sigBytes = unhex(sigHex),
              let sig = try? P256.Signing.ECDSASignature(derRepresentation: sigBytes)
        else { throw TurnkeyLiteError.badBundle }
        guard key.isValidSignature(sig, for: data) else { throw TurnkeyLiteError.badSignature }
        guard let inner = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw TurnkeyLiteError.badBundle }
        return inner
    }

    /// decryptExportBundle (raw bytes, no hex/mnemonic formatting): signer, organization, then HPKE open.
    /// The caller owns the returned bytes and should wipe them.
    static func decryptExport(_ bundle: String, organizationId: String, target: P256.KeyAgreement.PrivateKey,
                              signer: String = productionSigner) throws -> Data {
        let inner = try signedData(bundle, signer: signer)
        guard let org = inner["organizationId"] as? String, org == organizationId else { throw TurnkeyLiteError.wrongOrganization }
        guard let encHex = inner["encappedPublic"] as? String, let enc = unhex(encHex),
              let ctHex = inner["ciphertext"] as? String, let ct = unhex(ctHex)
        else { throw TurnkeyLiteError.badBundle }
        do {
            var r = try HPKE.Recipient(privateKey: target, ciphersuite: suite, info: info, encapsulatedKey: enc)
            return try r.open(ct, authenticating: enc + target.publicKey.x963Representation)
        } catch { throw TurnkeyLiteError.badBundle }
    }

    /// encryptOtpCodeToBundle: {"otp_code","public_key"} sealed to the target the TLS fetcher signed.
    static func encryptOtp(code: String, targetBundle: String, publicKey: String,
                           signer: String = productionTlsFetcherSigner) throws -> String {
        let inner = try signedData(targetBundle, signer: signer)
        guard let tpHex = inner["targetPublic"] as? String, let tp = unhex(tpHex),
              let target = (try? P256.KeyAgreement.PublicKey(x963Representation: tp))
                ?? (try? P256.KeyAgreement.PublicKey(compressedRepresentation: tp))
        else { throw TurnkeyLiteError.badBundle }
        let plain = Data(#"{"otp_code":\#(jsonString(code)),"public_key":\#(jsonString(publicKey))}"#.utf8)
        var sender = try HPKE.Sender(recipientKey: target, ciphersuite: suite, info: info)
        let enc = sender.encapsulatedKey
        let ct = try sender.seal(plain, authenticating: enc + tp) // the target bytes as signed, like hpkeEncrypt
        return #"{"encappedPublic":"\#(hex(enc))","ciphertext":"\#(hex(ct))"}"#
    }
}
