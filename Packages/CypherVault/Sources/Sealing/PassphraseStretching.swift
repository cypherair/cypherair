import CryptoKit
import Foundation

/// Fixed Argon2id parameters for the unlock passphrase. Stored, authenticated,
/// in the sealed root's metadata; the implementation lives in the engine.
public struct UnlockStretchParameters: Codable, Equatable, Sendable {
    public static let saltLength = 16
    public static let outputLength = 32
    /// 64 MiB, three passes, one lane: far below the backup profile, and well
    /// under a second on the slowest supported device.
    public static let current = UnlockStretchParameters(memoryKiB: 65_536, iterations: 3, parallelism: 1)

    public let memoryKiB: UInt32
    public let iterations: UInt32
    public let parallelism: UInt32

    public init(memoryKiB: UInt32, iterations: UInt32, parallelism: UInt32) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
    }
}

/// Turns the unlock passphrase into the stretched value `StretchedPassphrase`
/// derives from. The vault never sees Argon2id itself; the app supplies the
/// engine-backed implementation.
public protocol PassphraseStretcher: Sendable {
    func stretch(
        passphrase: borrowing SensitiveBuffer,
        salt: Data,
        parameters: UnlockStretchParameters
    ) throws -> SensitiveBuffer
}

/// The two values the stretched passphrase yields for the sealed root, by
/// HKDF-SHA256 under two labels so that they differ: the wrapping key's
/// application password, which goes to the enclave, and the root envelope's
/// factor, which only the key derivation sees.
public enum StretchedPassphrase {
    public static func applicationPassword(_ stretched: borrowing SensitiveBuffer) -> SensitiveBuffer {
        derive(from: stretched, label: "CypherAir vault v2: wrapping key application password")
    }

    public static func envelopeFactor(_ stretched: borrowing SensitiveBuffer) -> SensitiveBuffer {
        derive(from: stretched, label: "CypherAir vault v2: root envelope factor")
    }

    private static func derive(from stretched: borrowing SensitiveBuffer, label: String) -> SensitiveBuffer {
        let key = HKDF<SHA256>.deriveKey(
            inputKeyMaterial: stretched.withUnsafeBytes { SymmetricKey(data: $0) },
            salt: Data(),
            info: Data(label.utf8),
            outputByteCount: 32
        )
        return SensitiveBuffer(count: 32) { destination in
            key.withUnsafeBytes { destination.copyMemory(from: $0) }
        }
    }
}
