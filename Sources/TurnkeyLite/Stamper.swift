//
//  Stamper.swift
//  Ported from tkhq/sdk packages/api-key-stamper/src/index.ts@b460d84571ea6fd135d9f5061f608824e14655cb,
//  Apache-2.0, modified (CryptoKit P-256 instead of the JS runtimes; only stamp and raw sign).
//

import CryptoKit
import Foundation

enum Stamper {
    static let headerName = "X-Stamp"

    /// X-Stamp value: base64url (no padding) of {"publicKey","scheme","signature"} in that order, the signature
    /// being DER-hex ECDSA P-256 over SHA-256 of the exact body bytes sent.
    static func stamp(_ body: Data, key: P256.Signing.PrivateKey) throws -> String {
        let sig = try key.signature(for: body).derRepresentation
        let json = #"{"publicKey":"\#(hex(key.publicKey.compressedRepresentation))","scheme":"SIGNATURE_SCHEME_TK_API_P256","signature":"\#(hex(sig))"}"#
        return base64url(Data(json.utf8))
    }

    /// SignatureFormat.Raw: r||s hex (the client signature on Auth Proxy login and signup).
    static func signRaw(_ message: String, key: P256.Signing.PrivateKey) throws -> String {
        hex(try key.signature(for: Data(message.utf8)).rawRepresentation)
    }
}

func hex(_ d: some Sequence<UInt8>) -> String { d.map { String(format: "%02x", $0) }.joined() }

func unhex(_ s: String) -> Data? {
    guard s.count % 2 == 0 else { return nil }
    var out = Data(capacity: s.count / 2)
    var i = s.startIndex
    while i < s.endIndex {
        let j = s.index(i, offsetBy: 2)
        guard let b = UInt8(s[i..<j], radix: 16) else { return nil }
        out.append(b); i = j
    }
    return out
}

func base64url(_ d: Data) -> String {
    d.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func unbase64url(_ s: some StringProtocol) -> Data? {
    var b = s.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
    b += String(repeating: "=", count: (4 - b.count % 4) % 4)
    return Data(base64Encoded: b)
}

/// A JSON string literal, as JSON.stringify writes it (no "\/" escaping).
func jsonString(_ s: String) -> String {
    let enc = JSONEncoder(); enc.outputFormatting = .withoutEscapingSlashes
    return String(decoding: (try? enc.encode(s)) ?? Data("\"\"".utf8), as: UTF8.self)
}
