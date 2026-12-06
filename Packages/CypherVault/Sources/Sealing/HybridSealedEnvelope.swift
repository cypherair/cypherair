import CryptoKit
import Foundation

/// Authenticated envelope that seals one secret under two enclave keys and a
/// factor the enclave never sees.
///
/// Sealing is pure software: an ML-KEM-1024 encapsulation to the enclave
/// ML-KEM key, and a fresh ephemeral P-256 key agreeing with the enclave P-256
/// key. Opening needs the enclave twice: the caller decapsulates the stored
/// ciphertext and runs the agreement with the stored ephemeral public key, then
/// hands both shared secrets and the factor to `open`. The key is HKDF-SHA256
/// over all three, so it stays out of reach while any one of them does. Both
/// enclave keys' blobs and public keys are folded in, so one row reconstructs
/// both keys, and every public field is bound into HKDF and into the AES-GCM
/// authenticated data.
public struct HybridSealedEnvelope: Codable, Equatable, Sendable {
    public static let magic = "CAVENV2"
    public static let kemPublicKeyLength = 1568
    public static let kemCiphertextLength = 1568
    public static let p256PublicKeyLength = 65
    /// The length of each of the three key-derivation inputs.
    public static let secretLength = 32
    public static let saltLength = 32
    public static let nonceLength = 12
    public static let tagLength = 16

    public let magic: String
    public let payloadKind: SealedPayloadKind
    /// Caller-owned public metadata, authenticated but not encrypted.
    public let associatedData: Data
    /// The enclave ML-KEM key's `dataRepresentation`; useless off this device.
    public let kemKeyBlob: Data
    public let kemPublicKey: Data
    public let kemCiphertext: Data
    /// The enclave P-256 key's `dataRepresentation`; useless off this device.
    public let sealingKeyBlob: Data
    public let sealingPublicKeyX963: Data
    public let ephemeralPublicKeyX963: Data
    public let hkdfSalt: Data
    public let nonce: Data
    public let ciphertext: Data
    public let tag: Data

    static let allowedKeys: Set<String> = [
        "magic", "payloadKind", "associatedData", "kemKeyBlob", "kemPublicKey", "kemCiphertext",
        "sealingKeyBlob", "sealingPublicKeyX963", "ephemeralPublicKeyX963", "hkdfSalt", "nonce", "ciphertext", "tag",
    ]

    func validate(expectedKind: SealedPayloadKind) throws(SealingError) {
        guard magic == Self.magic else { throw .malformed("envelope magic") }
        guard payloadKind == expectedKind else { throw .payloadKindMismatch }
        guard !kemKeyBlob.isEmpty else { throw .malformed("KEM key blob") }
        guard kemPublicKey.count == Self.kemPublicKeyLength,
              (try? MLKEM1024.PublicKey(rawRepresentation: kemPublicKey)) != nil else {
            throw .malformed("KEM public key")
        }
        guard kemCiphertext.count == Self.kemCiphertextLength else { throw .malformed("KEM ciphertext length") }
        guard !sealingKeyBlob.isEmpty else { throw .malformed("sealing key blob") }
        guard sealingPublicKeyX963.count == Self.p256PublicKeyLength,
              (try? P256.KeyAgreement.PublicKey(x963Representation: sealingPublicKeyX963)) != nil else {
            throw .malformed("sealing public key")
        }
        guard ephemeralPublicKeyX963.count == Self.p256PublicKeyLength,
              (try? P256.KeyAgreement.PublicKey(x963Representation: ephemeralPublicKeyX963)) != nil else {
            throw .malformed("ephemeral public key")
        }
        guard hkdfSalt.count == Self.saltLength else { throw .malformed("salt length") }
        guard nonce.count == Self.nonceLength else { throw .malformed("nonce length") }
        guard tag.count == Self.tagLength else { throw .malformed("tag length") }
        guard !ciphertext.isEmpty else { throw .malformed("empty ciphertext") }
    }
}

public enum HybridSealedEnvelopeCodec {
    /// Seals `plaintext` for the two enclave keys described by their blobs and
    /// public keys, with `factor` as the third input. Pure software; no enclave
    /// operation.
    public static func seal(
        plaintext: borrowing SensitiveBuffer,
        kind: SealedPayloadKind,
        associatedData: Data,
        kemKeyBlob: Data,
        kemPublicKey: Data,
        sealingKeyBlob: Data,
        sealingPublicKeyX963: Data,
        factor: borrowing SensitiveBuffer
    ) throws(SealingError) -> HybridSealedEnvelope {
        guard !plaintext.isEmpty else { throw .malformed("empty plaintext") }
        guard !kemKeyBlob.isEmpty else { throw .malformed("KEM key blob") }
        guard !sealingKeyBlob.isEmpty else { throw .malformed("sealing key blob") }
        guard let kemKey = try? MLKEM1024.PublicKey(rawRepresentation: kemPublicKey) else {
            throw .malformed("KEM public key")
        }
        guard let sealingKey = try? P256.KeyAgreement.PublicKey(x963Representation: sealingPublicKeyX963) else {
            throw .malformed("sealing public key")
        }
        guard let encapsulation = try? kemKey.encapsulate() else {
            throw .internalFailure("encapsulation failed")
        }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        guard let agreement = try? ephemeral.sharedSecretFromKeyAgreement(with: sealingKey) else {
            throw .internalFailure("key agreement failed")
        }
        let salt = try Randomness.bytes(count: HybridSealedEnvelope.saltLength)
        let nonce = try Randomness.bytes(count: HybridSealedEnvelope.nonceLength)
        let ephemeralPublicKeyX963 = ephemeral.publicKey.x963Representation
        let binding = Binding(
            kind: kind,
            associatedData: associatedData,
            kemKeyBlob: kemKeyBlob,
            kemPublicKey: kemPublicKey,
            kemCiphertext: encapsulation.encapsulated,
            sealingKeyBlob: sealingKeyBlob,
            sealingPublicKeyX963: sealingPublicKeyX963,
            ephemeralPublicKeyX963: ephemeralPublicKeyX963,
            plaintextLength: plaintext.count
        )
        let key = try derivedKey(
            kemSecret: secretBytes(encapsulation.sharedSecret),
            agreementSecret: secretBytes(agreement),
            factor: factor,
            salt: salt,
            info: binding.info
        )
        let sealed: AES.GCM.SealedBox
        do {
            sealed = try plaintext.withUnsafeBytes { bytes in
                try AES.GCM.seal(bytes, using: key, nonce: AES.GCM.Nonce(data: nonce), authenticating: binding.aad)
            }
        } catch {
            throw SealingError.internalFailure("AES-GCM seal failed")
        }
        return HybridSealedEnvelope(
            magic: HybridSealedEnvelope.magic,
            payloadKind: kind,
            associatedData: associatedData,
            kemKeyBlob: kemKeyBlob,
            kemPublicKey: kemPublicKey,
            kemCiphertext: encapsulation.encapsulated,
            sealingKeyBlob: sealingKeyBlob,
            sealingPublicKeyX963: sealingPublicKeyX963,
            ephemeralPublicKeyX963: ephemeralPublicKeyX963,
            hkdfSalt: salt,
            nonce: nonce,
            ciphertext: sealed.ciphertext,
            tag: sealed.tag
        )
    }

    /// Opens an envelope with the shared secret the enclave decapsulated from
    /// `kemCiphertext`, the one it agreed with `ephemeralPublicKeyX963`, and
    /// the factor.
    public static func open(
        _ envelope: HybridSealedEnvelope,
        kemSecret: borrowing SensitiveBuffer,
        agreementSecret: borrowing SensitiveBuffer,
        factor: borrowing SensitiveBuffer,
        expectedKind: SealedPayloadKind
    ) throws(SealingError) -> SensitiveBuffer {
        try envelope.validate(expectedKind: expectedKind)
        let binding = Binding(
            kind: envelope.payloadKind,
            associatedData: envelope.associatedData,
            kemKeyBlob: envelope.kemKeyBlob,
            kemPublicKey: envelope.kemPublicKey,
            kemCiphertext: envelope.kemCiphertext,
            sealingKeyBlob: envelope.sealingKeyBlob,
            sealingPublicKeyX963: envelope.sealingPublicKeyX963,
            ephemeralPublicKeyX963: envelope.ephemeralPublicKeyX963,
            plaintextLength: envelope.ciphertext.count
        )
        let key = try derivedKey(
            kemSecret: kemSecret,
            agreementSecret: agreementSecret,
            factor: factor,
            salt: envelope.hkdfSalt,
            info: binding.info
        )
        var plaintext: Data
        do {
            let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: envelope.nonce), ciphertext: envelope.ciphertext, tag: envelope.tag)
            plaintext = try AES.GCM.open(box, using: key, authenticating: binding.aad)
        } catch {
            throw SealingError.authenticationFailed
        }
        return SensitiveBuffer(consuming: &plaintext)
    }

    public static func encode(_ envelope: HybridSealedEnvelope) throws(SealingError) -> Data {
        try envelope.validate(expectedKind: envelope.payloadKind)
        return try StrictPropertyList.encode(envelope)
    }

    /// Decodes and validates the public structure. No cryptography.
    public static func decode(_ data: Data, expectedKind: SealedPayloadKind) throws(SealingError) -> HybridSealedEnvelope {
        let envelope = try StrictPropertyList.decode(
            HybridSealedEnvelope.self,
            from: data,
            allowedKeys: HybridSealedEnvelope.allowedKeys
        )
        try envelope.validate(expectedKind: expectedKind)
        return envelope
    }

    /// HKDF-SHA256 over the ML-KEM shared secret, the P-256 shared secret and
    /// the factor, concatenated in that order.
    static func derivedKey(
        kemSecret: borrowing SensitiveBuffer,
        agreementSecret: borrowing SensitiveBuffer,
        factor: borrowing SensitiveBuffer,
        salt: Data,
        info: Data
    ) throws(SealingError) -> SymmetricKey {
        let length = HybridSealedEnvelope.secretLength
        guard kemSecret.count == length, agreementSecret.count == length, factor.count == length else {
            throw .malformed("secret length")
        }
        let material = SensitiveBuffer(count: 3 * length) { destination in
            kemSecret.withUnsafeBytes { UnsafeMutableRawBufferPointer(rebasing: destination[0..<length]).copyMemory(from: $0) }
            agreementSecret.withUnsafeBytes { UnsafeMutableRawBufferPointer(rebasing: destination[length..<(2 * length)]).copyMemory(from: $0) }
            factor.withUnsafeBytes { UnsafeMutableRawBufferPointer(rebasing: destination[(2 * length)...]).copyMemory(from: $0) }
        }
        return material.withUnsafeBytes { bytes in
            HKDF<SHA256>.deriveKey(inputKeyMaterial: SymmetricKey(data: bytes), salt: salt, info: info, outputByteCount: 32)
        }
    }

    private static func secretBytes(_ secret: some ContiguousBytes) -> SensitiveBuffer {
        let count = secret.withUnsafeBytes { $0.count }
        return SensitiveBuffer(count: count) { destination in
            secret.withUnsafeBytes { destination.copyMemory(from: $0) }
        }
    }

    /// The bytes bound into the key derivation (`info`) and the authenticated
    /// data (`aad`). Both cover every public field of the envelope.
    struct Binding {
        let info: Data
        let aad: Data

        init(
            kind: SealedPayloadKind,
            associatedData: Data,
            kemKeyBlob: Data,
            kemPublicKey: Data,
            kemCiphertext: Data,
            sealingKeyBlob: Data,
            sealingPublicKeyX963: Data,
            ephemeralPublicKeyX963: Data,
            plaintextLength: Int
        ) {
            func bytes(label: String) -> Data {
                var data = Data(label.utf8)
                data.appendLengthPrefixed(Data(HybridSealedEnvelope.magic.utf8))
                data.appendLengthPrefixed(Data(kind.rawValue.utf8))
                for field in [associatedData, kemKeyBlob, kemPublicKey, kemCiphertext, sealingKeyBlob, sealingPublicKeyX963, ephemeralPublicKeyX963] {
                    data.append(Data(SHA256.hash(data: field)))
                }
                data.append(UInt64(plaintextLength).bigEndianData)
                return data
            }
            info = bytes(label: "CypherAir enclave envelope v2 key")
            aad = bytes(label: "CypherAir enclave envelope v2 aad")
        }
    }
}

/// A row's envelope in either version. Rows are read in both and written only
/// in the hybrid one; the unlock reseals what it finds in the first.
public enum SealedEnvelope: Equatable, Sendable {
    case legacy(EnclaveSealedEnvelope)
    case hybrid(HybridSealedEnvelope)

    public var associatedData: Data {
        switch self {
        case .legacy(let envelope): envelope.associatedData
        case .hybrid(let envelope): envelope.associatedData
        }
    }

    /// Decodes either version, chosen by its magic, and validates its public
    /// structure. No cryptography.
    public static func decode(_ data: Data, expectedKind: SealedPayloadKind) throws(SealingError) -> SealedEnvelope {
        let object = try? PropertyListSerialization.propertyList(from: data, format: nil)
        if (object as? [String: Any])?["magic"] as? String == HybridSealedEnvelope.magic {
            return .hybrid(try HybridSealedEnvelopeCodec.decode(data, expectedKind: expectedKind))
        }
        return .legacy(try EnclaveSealedEnvelopeCodec.decode(data, expectedKind: expectedKind))
    }
}
