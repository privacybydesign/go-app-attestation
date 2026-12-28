# go-app-attestation

Checks on a Go server that a request comes from the real Yivi app on a real
device: Android hardware key attestation (no Google Play services needed) or iOS
App Attest. Attestations are verified against embedded roots; only Android's
revocation list is fetched.

## Use

```go
verifier, err := attestation.New(cfg, seenStore)

challenge := verifier.NewChallenge()                    // hand this to the app
platform, err := verifier.Verify(&attestation, subject) // nil: valid and unused
```

- `cfg` (`attestation.Config`) reads from JSON:

  ```json
  {
      "secret": "<long random string, different for each service>",
      "android_package_names": ["org.irmacard.cardemu"],
      "android_signing_cert_sha256": ["<hex SHA-256 of each signing certificate>"],
      "android_verified_boot_keys": ["<hex verified boot key of each other OS to accept>"],
      "ios_app_ids": ["<team id>.<bundle id>"]
  }
  ```

- `seenStore` makes challenges single-use. Instances of one service must share
  it, for example in Redis.
- `subject` is what the request is about, such as the phone number or e-mail
  address. It ties the attestation to that value.

`New` starts fetching Google's revocation list from `android.googleapis.com` in
the background. Android attestations fail until the first fetch.

What happens to a request without a valid attestation is up to the service. Old
app versions send none, and some devices cannot attest. `Verify` parses untrusted
input, so limit the request size; an ML-DSA chain is about 40 KB, so allow 128 KiB.

A service with its own protocol, such as the wallet provider, can use the parts:
`VerifyAndroidChain`, `VerifyAppleChain` and `ParseKeyDescription`. The first two
do not check revocation or what the certificates say.

## What the app does

1. Get a challenge from the service. It is valid for five minutes, once.
2. Compute `SHA-256(challenge + subject)` over the UTF-8 strings, with `subject`
   exactly as sent in the request.
3. Android: generate a fresh Keystore key with that hash as
   `setAttestationChallenge` and send `KeyStore.getCertificateChain()`. iOS:
   generate a fresh App Attest key and call `attestKey` with that hash as
   `clientDataHash`.
4. Add to the request (byte values are standard base64), with only one of the
   two platform fields:

   ```json
   "attestation": {
       "challenge": "<challenge>",
       "android_cert_chain": ["<DER certificate, leaf first>", "..."],
       "ios_attestation": "<attestation object>"
   }
   ```

## What is accepted

On Android the key must be in secure hardware, the bootloader locked and the OS
verified, and no certificate in the chain may be on Google's revocation list. On
iOS only the production App Attest environment is accepted.

A verified OS is the device maker's own, or another OS whose verified boot key
is listed in `android_verified_boot_keys`: the device then reports a locked
bootloader with boot state "self-signed" and that key. Without an entry such
devices fail. Each OS has one key per supported device, so add
the new key when it starts supporting a device:

- GrapheneOS: <https://grapheneos.org/attestation.json> (see its
  [attestation compatibility guide](https://grapheneos.org/articles/attestation-compatibility-guide)).
- CalyxOS: the "AVB Boot Fingerprint" column on
  <https://calyxos.org/install/verify/>. Only the full 64-character values can
  be listed; the short ones (Motorola, older Pixels) are not the whole key hash.

## Debug builds

Add the certificate of a debug build to staging only, never to production:
whoever holds that key can pass off their own build as the real app. An emulator
never passes.

On iOS a debug build gets a development App Attest key, which the check
refuses. Set the entitlement
`com.apple.developer.devicecheck.appattest-environment` to `production` in your
local `Runner.entitlements`, and list the alpha app id in `ios_app_ids`.
