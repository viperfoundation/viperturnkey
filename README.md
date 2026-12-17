# viperturnkey (TurnkeyLite)

Email sign-in with [Turnkey](https://www.turnkey.com) for Swift apps on iOS 17+ and macOS 14+, with no dependencies beyond Apple's own frameworks (CryptoKit, Foundation).

## Why this exists

Viper Messenger and Vipergram let people sign in with just an email instead of writing down 24 words. Turnkey's official Swift SDK ([tkhq/swift-sdk](https://github.com/tkhq/swift-sdk)) has no license file. Code with no license is all rights reserved, so we can't ship it in an App Store app. We asked Turnkey to add one: [tkhq/swift-sdk#61](https://github.com/tkhq/swift-sdk/issues/61).

Turnkey's TypeScript/JavaScript SDK, [tkhq/sdk](https://github.com/tkhq/sdk), is licensed under Apache-2.0. So we ported to Swift only the part of it that email sign-in needs and publish that port here under the same license.

## What's inside

A Swift port of tkhq/sdk at tag `@turnkey/core@2.15.0` (commit `b460d84`). The [NOTICE](NOTICE) file maps each TypeScript source to its Swift file, and every Swift file names its sources in its header.

- Email OTP through Turnkey's Auth Proxy: send the code, verify it, sign up or log in (`initOtp`, `verifyOtp`, `loginWithOtp`, `signUpWithOtp`).
- API requests signed with a P-256 session key (`api-key-stamper`).
- Ed25519 wallet accounts, and key export with enclave signature verification and HPKE decryption (`@turnkey/crypto`, using CryptoKit HPKE).

The tests use the test vectors from tkhq/sdk itself.

## Install

```swift
.package(url: "https://github.com/viperfoundation/viperturnkey.git", from: "0.1.2")
```

Then add the product `TurnkeyLite` to your target.

## Use

```swift
import TurnkeyLite

let tk = TurnkeyLite(authProxyConfigId: "<your Auth Proxy config id>")
let challenge = try await tk.sendCode(email: email)          // the user receives a 6-character code
let session = try await tk.verify(challenge, code: code, email: email)
let account = try await tk.ed25519Account(session, path: "m/44'/607'/0'/0/0", walletName: "Main")
```

The session's P-256 key lives only in memory. `clearSession` drops it, and so does letting the session go out of scope.

## License

Apache-2.0, see [LICENSE](LICENSE) and [NOTICE](NOTICE). This includes code ported from tkhq/sdk, Copyright 2023 Turnkey, also Apache-2.0. The license text and notice are bundled as a resource (`TurnkeyLite.legalNotice`) so apps can show them on their licenses screen.

This project is not made or endorsed by Turnkey.
