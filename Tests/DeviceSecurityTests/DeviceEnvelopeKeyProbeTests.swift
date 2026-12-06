import CryptoKit
import LocalAuthentication
import XCTest
@testable import CypherAir

/// Records how an enclave ML-KEM-1024 key created with user presence and no
/// application password behaves beside the P-256 key that carries the
/// password, on every context shape the vault hands its envelope keys. Its
/// printed report is the evidence behind the platform fact in
/// docs/SECURITY.md that the hybrid envelope rests on.
///
/// Run with a person present. The first test needs four approvals: the
/// onboarding and unlock sheets, one Touch ID or Face ID for a private
/// operation, and the sheet the enclave shows by itself for a portable key.
/// The second needs one, answered with the device password, not biometrics.
final class DeviceEnvelopeKeyProbeTests: SecureEnclaveCustodyDeviceTestCase {
    private let credential = ApplicationPasswordProbe.randomCredential()

    func test_presenceOnlyMLKEM_sharesEveryContextWithThePasswordKey_andRefusesWithoutPresence() async throws {
        try requireSecureEnclaveCustodyHardware()
        var report = ApplicationPasswordProbeReport(title: "ML-KEM-1024 with user presence beside P-256 with the application password")
        let wrong = ApplicationPasswordProbe.randomCredential()

        // Onboarding: both keys created on one evaluated context, then used on
        // it with ML-KEM first.
        let onboarding = try await evaluatedContext(.deviceOwnerAuthentication, reason: "Probe 1 of 4: approve once, as at onboarding.")
        defer { onboarding.invalidate() }
        guard case let (p256, mlkem)? = try createKeys(on: onboarding, label: "onboarding context", report: &report) else {
            return report.publish(in: self)
        }
        timed(&report, .mlkem1024, "onboarding context: decapsulate first") { try mlkem.operate(context: onboarding) }
        timed(&report, .p256KeyAgreement, "onboarding context: agree second") { try p256.operate(context: onboarding) }

        // Unlock: a fresh context evaluated once, interaction left allowed as
        // the unlock leaves it, P-256 first; then again with interaction
        // disallowed, which turns any prompt the enclave would need into a failure.
        let unlock = try await evaluatedContext(.deviceOwnerAuthentication, reason: "Probe 2 of 4: approve once, as at unlock.")
        defer { unlock.invalidate() }
        XCTAssertTrue(unlock.setCredential(credential, type: .applicationPassword))
        timed(&report, .p256KeyAgreement, "unlock context: agree first") { try p256.operate(context: unlock) }
        timed(&report, .mlkem1024, "unlock context: decapsulate second") { try mlkem.operate(context: unlock) }
        unlock.interactionNotAllowed = true
        timed(&report, .mlkem1024, "unlock context, interaction disallowed: decapsulate") { try mlkem.operate(context: unlock) }
        timed(&report, .p256KeyAgreement, "unlock context, interaction disallowed: agree") { try p256.operate(context: unlock) }
        XCTAssertTrue(unlock.setCredential(wrong, type: .applicationPassword))
        report.step(.p256KeyAgreement, "unlock context, wrong credential: agree", expectSuccess: false) { try p256.operate(context: unlock) }
        timed(&report, .mlkem1024, "unlock context, wrong credential: decapsulate") { try mlkem.operate(context: unlock) }
        report.step(.mlkem1024, "fresh context, not evaluated, interaction disallowed: decapsulate", expectSuccess: false) {
            try mlkem.operate(context: ApplicationPasswordProbe.context(credential: nil))
        }
        report.step(.mlkem1024, "fresh context with the credential, not evaluated, interaction disallowed: decapsulate", expectSuccess: false) {
            try mlkem.operate(context: ApplicationPasswordProbe.context(credential: credential))
        }

        // A private operation: biometrics alone, then interaction disallowed.
        let operation = try await evaluatedContext(.deviceOwnerAuthenticationWithBiometrics, reason: "Probe 3 of 4: approve once, as for a private operation.")
        defer { operation.invalidate() }
        operation.interactionNotAllowed = true
        XCTAssertTrue(operation.setCredential(credential, type: .applicationPassword))
        timed(&report, .p256KeyAgreement, "operation context: agree first") { try p256.operate(context: operation) }
        timed(&report, .mlkem1024, "operation context: decapsulate second") { try mlkem.operate(context: operation) }

        // A portable key: nothing evaluated beforehand, so the enclave shows
        // its own sheet for P-256; ML-KEM must then need no second one.
        try await waitForAuthenticationSessionToSettle()
        let portable = LAContext()
        defer { portable.invalidate() }
        portable.touchIDAuthenticationAllowableReuseDuration = 0
        portable.localizedFallbackTitle = ""
        portable.localizedReason = "Probe 4 of 4: the enclave asks by itself; approve once."
        XCTAssertTrue(portable.setCredential(credential, type: .applicationPassword))
        report.step(.p256KeyAgreement, "unevaluated context, interaction allowed: agree, the enclave prompts", expectSuccess: true) {
            try p256.operate(context: portable)
        }
        timed(&report, .mlkem1024, "same context: decapsulate, no second prompt") { try mlkem.operate(context: portable) }
        portable.interactionNotAllowed = true
        timed(&report, .mlkem1024, "same context, interaction disallowed: decapsulate") { try mlkem.operate(context: portable) }

        report.publish(in: self)
    }

    /// An unlock answered with the device password, as on a Mac without Touch ID.
    func test_presenceOnlyMLKEM_onAContextTheDevicePasswordEvaluated() async throws {
        try requireSecureEnclaveCustodyHardware()
        var report = ApplicationPasswordProbeReport(title: "ML-KEM-1024 with user presence, context evaluated by the device password")
        let unlock = try await evaluatedContext(.deviceOwnerAuthentication, reason: "Password probe: choose Use Password and enter the device password, not Touch ID.")
        defer { unlock.invalidate() }
        guard case let (p256, mlkem)? = try createKeys(on: unlock, label: "password-evaluated context", report: &report) else {
            return report.publish(in: self)
        }
        timed(&report, .p256KeyAgreement, "password-evaluated context: agree first") { try p256.operate(context: unlock) }
        timed(&report, .mlkem1024, "password-evaluated context: decapsulate second") { try mlkem.operate(context: unlock) }
        unlock.interactionNotAllowed = true
        timed(&report, .mlkem1024, "password-evaluated context, interaction disallowed: decapsulate") { try mlkem.operate(context: unlock) }
        timed(&report, .p256KeyAgreement, "password-evaluated context, interaction disallowed: agree") { try p256.operate(context: unlock) }
        report.publish(in: self)
    }

    /// The vault's two envelope keys, created on `context` with the credential set.
    private func createKeys(
        on context: LAContext,
        label: String,
        report: inout ApplicationPasswordProbeReport
    ) throws -> (p256: ApplicationPasswordProbeKey, mlkem: ApplicationPasswordProbeKey)? {
        let passwordControl = try ApplicationPasswordProbe.accessControl([.privateKeyUsage, .userPresence, .applicationPassword])
        let presenceControl = try ApplicationPasswordProbe.accessControl([.privateKeyUsage, .userPresence])
        XCTAssertTrue(context.setCredential(credential, type: .applicationPassword))
        var p256: ApplicationPasswordProbeKey?
        var mlkem: ApplicationPasswordProbeKey?
        report.step(.p256KeyAgreement, "\(label): create with presence and the password", expectSuccess: true) {
            p256 = try ApplicationPasswordProbeKeyKind.p256KeyAgreement.create(control: passwordControl, context: context)
        }
        report.step(.mlkem1024, "\(label): create with presence only", expectSuccess: true) {
            mlkem = try ApplicationPasswordProbeKeyKind.mlkem1024.create(control: presenceControl, context: context)
        }
        guard let p256, let mlkem else { return nil }
        return (p256, mlkem)
    }

    private func evaluatedContext(_ policy: LAPolicy, reason: String) async throws -> LAContext {
        try await waitForAuthenticationSessionToSettle()
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0
        if policy == .deviceOwnerAuthenticationWithBiometrics {
            context.localizedFallbackTitle = ""
        }
        let evaluated = try await context.evaluatePolicy(policy, localizedReason: reason)
        XCTAssertTrue(evaluated)
        return context
    }

    /// A step that must succeed without a prompt: a prompt would block it for
    /// as long as the person takes to answer.
    private func timed(
        _ report: inout ApplicationPasswordProbeReport,
        _ kind: ApplicationPasswordProbeKeyKind,
        _ name: String,
        file: StaticString = #filePath,
        line: UInt = #line,
        _ body: () throws -> Void
    ) {
        let start = Date()
        report.step(kind, name, expectSuccess: true, file: file, line: line, body)
        let elapsed = Date().timeIntervalSince(start)
        report.line("    took \(String(format: "%.2f", elapsed)) s")
        XCTAssertLessThan(elapsed, 2.0, "'\(name)' blocked long enough for a prompt", file: file, line: line)
    }
}
