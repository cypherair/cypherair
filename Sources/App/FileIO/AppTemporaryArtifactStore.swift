import Foundation

/// `@unchecked Sendable`, which the sweep needs because it runs off the main
/// actor alongside the session. The mutable state is the live-artifact set,
/// guarded by `liveArtifactLock`; everything else is a `let`. `FileManager` is
/// not `Sendable` and Apple documents concurrent use only for `FileManager
/// .default` — which is what the app passes everywhere. The parameter is a test
/// seam, and a test that supplies its own instance owns its confinement.
final class AppTemporaryArtifactStore: @unchecked Sendable {
    struct CleanupResult: Equatable {
        var removedItemCount = 0
        var failures: [String] = []
    }

    private static let decryptedRootName = "decrypted"
    private static let streamingRootName = "streaming"
    private static let operationRootNames = [decryptedRootName, streamingRootName]

    /// Every operation artifact is written under this name inside its own
    /// `op-<UUID>` directory. No temporary path carries anything derived from
    /// what the user chose or produced — the name a save is offered under lives
    /// in the artifact value, in memory, and never on disk.
    private static let operationOutputName = "output"

    private let fileManager: FileManager
    private let temporaryDirectory: URL

    /// Where the system puts its copy of a file another app shares to this one.
    /// The app opens no shared file, so it keeps no copy. The path is the app's
    /// own and never a URL it was handed: the app opens documents in place, so a
    /// handed URL can be the user's original.
    ///
    /// None on the Mac, where the system makes no such copy, and where
    /// `Documents` outside the sandbox is the user's own folder.
    private let sharedFileInbox: URL?

    /// Paths this process handed out. The sweep no longer finishes before the
    /// session starts, so "present in `tmp/`" stopped meaning "abandoned" and
    /// something has to carry the difference.
    ///
    /// Insert-only by design: artifact names are per-operation UUIDs and are
    /// never reused, so an entry left behind after its artifact is erased can
    /// only ever match a path that no longer exists.
    private let liveArtifactLock = NSLock()
    private var liveArtifactPaths: Set<String> = []

    init(
        fileManager: FileManager = .default,
        temporaryDirectory: URL? = nil
    ) {
        self.fileManager = fileManager
        self.temporaryDirectory = (temporaryDirectory ?? fileManager.temporaryDirectory).standardizedFileURL
        #if os(macOS)
        sharedFileInbox = nil
        #else
        sharedFileInbox = fileManager.urls(for: .documentDirectory, in: .userDomainMask).first?
            .appendingPathComponent("Inbox", isDirectory: true)
        #endif
    }

    func makeStreamingArtifact(for inputURL: URL) throws -> AppTemporaryArtifact {
        try makeOperationArtifact(
            rootName: Self.streamingRootName,
            exportFilename: ExportFilename(base: inputURL.lastPathComponent, pathExtension: "gpg")
        )
    }

    func makeDecryptedArtifact(for inputFilename: String) throws -> AppTemporaryArtifact {
        try makeOperationArtifact(
            rootName: Self.decryptedRootName,
            exportFilename: Self.decryptedExportFilename(for: inputFilename)
        )
    }

    func makeTutorialSandboxDirectory() throws -> URL {
        let directory = temporaryDirectory.appendingPathComponent(
            "CypherAirGuidedTutorial-\(UUID().uuidString)",
            isDirectory: true
        )
        try createProtectedDirectory(at: directory)
        markLive(directory)
        return directory
    }

    /// Stage data for a save under a name that describes nothing about it. The
    /// prefix is what the launch sweep matches on; the UUID is the whole rest of
    /// the name.
    func writeProtectedExportData(_ data: Data) throws -> URL {
        let temporaryURL = temporaryDirectory
            .appendingPathComponent("export-\(UUID().uuidString)")
        var shouldCleanup = true
        defer {
            if shouldCleanup {
                eraseTemporaryArtifact(at: temporaryURL)
            }
        }

        try data.write(to: temporaryURL, options: [.atomic, .completeFileProtection])
        try applyAndVerifyCompleteProtection(to: temporaryURL)
        markLive(temporaryURL)
        shouldCleanup = false
        return temporaryURL
    }

    /// Erase an artifact this store handed out, for owners that hold the URL
    /// rather than an `AppTemporaryArtifact`.
    func eraseTemporaryArtifact(at url: URL) {
        try? TemporaryArtifactEraser.erase(at: url, fileManager: fileManager)
    }

    func applyAndVerifyCompleteProtection(to url: URL) throws {
        let resolvedURL = url.standardizedFileURL
        guard try supportsFileProtection(for: resolvedURL) else {
            throw AppTemporaryArtifactError.fileProtectionUnsupported(resolvedURL)
        }

        try fileManager.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: resolvedURL.path
        )
        let readback = try fileManager.attributesOfItem(atPath: resolvedURL.path)[.protectionKey] as? FileProtectionType
        #if targetEnvironment(simulator)
        let verified = readback == .complete || readback == nil
        #else
        let verified = readback == .complete
        #endif
        guard verified else {
            throw AppTemporaryArtifactError.fileProtectionVerificationFailed(resolvedURL)
        }
    }

    /// Erase what a previous session left behind, sparing everything this one is
    /// still using.
    ///
    /// This is the launch sweep, and it no longer completes before the app
    /// starts working — so it has to be able to tell an abandoned artifact from
    /// a live one. `liveArtifactPaths` is that answer: without it the sweep
    /// would zero an export while the share sheet was offering it, or take the
    /// tutorial's store out from under the running tutorial.
    func sweepAbandonedArtifacts() -> CleanupResult {
        sweep(sparingLiveArtifacts: true)
    }

    /// Erase every temporary artifact, live ones included — the session they
    /// belong to is being destroyed along with them.
    func removeAllTemporaryArtifacts() -> CleanupResult {
        sweep(sparingLiveArtifacts: false)
    }

    /// Erase every copy the system made of a file shared to the app.
    func eraseSharedFileCopies() -> CleanupResult {
        var result = CleanupResult()
        guard let sharedFileInbox,
              let copies = try? fileManager.contentsOfDirectory(
                  at: sharedFileInbox,
                  includingPropertiesForKeys: nil
              ) else {
            return result
        }
        for copy in copies {
            eraseItem(copy, result: &result)
        }
        return result
    }

    private func sweep(sparingLiveArtifacts: Bool) -> CleanupResult {
        var result = eraseSharedFileCopies()
        for directoryName in Self.operationRootNames {
            eraseOperationRootContents(
                named: directoryName,
                sparingLiveArtifacts: sparingLiveArtifacts,
                result: &result
            )
        }

        guard let contents = try? fileManager.contentsOfDirectory(
            at: temporaryDirectory,
            includingPropertiesForKeys: nil
        ) else {
            return result
        }

        for url in contents where shouldRemoveTemporaryItem(url) {
            guard !(sparingLiveArtifacts && isLive(url)) else { continue }
            eraseItem(url, result: &result)
        }
        return result
    }

    func remainingTemporaryArtifacts() -> [String] {
        var remaining: [String] = []
        for directoryName in Self.operationRootNames {
            let directory = temporaryDirectory.appendingPathComponent(directoryName, isDirectory: true)
            if fileManager.fileExists(atPath: directory.path) {
                remaining.append(directoryName)
            }
        }

        guard let contents = try? fileManager.contentsOfDirectory(
            at: temporaryDirectory,
            includingPropertiesForKeys: nil
        ) else {
            return remaining
        }

        remaining.append(contentsOf: contents.filter(shouldRemoveTemporaryItem).map(\.lastPathComponent))
        return remaining
    }

    /// Decryption undoes the extension encryption added — `report.pdf.gpg`
    /// becomes `report.pdf` again. A ciphertext that carries no OpenPGP
    /// extension has no original name to recover, so the plaintext takes a
    /// suffix rather than the ciphertext's own name, which would propose
    /// overwriting the file being decrypted.
    private static func decryptedExportFilename(for inputFilename: String) -> ExportFilename {
        // Trimmed before the extension is read, not after: Foundation refuses an
        // extension containing a space, so `report.pdf.gpg ` would otherwise
        // read as carrying no OpenPGP extension at all.
        let component = (inputFilename as NSString).lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let pathExtension = (component as NSString).pathExtension.lowercased()
        guard ["gpg", "pgp", "asc"].contains(pathExtension) else {
            return ExportFilename(base: component, pathExtension: "decrypted")
        }
        return ExportFilename((component as NSString).deletingPathExtension)
    }

    private func makeOperationArtifact(
        rootName: String,
        exportFilename: ExportFilename
    ) throws -> AppTemporaryArtifact {
        let rootDirectory = temporaryDirectory.appendingPathComponent(rootName, isDirectory: true)
        let ownerDirectory = rootDirectory.appendingPathComponent("op-\(UUID().uuidString)", isDirectory: true)
        try createProtectedDirectory(at: rootDirectory)
        try createProtectedDirectory(at: ownerDirectory)
        markLive(ownerDirectory)
        return AppTemporaryArtifact(
            fileURL: ownerDirectory.appendingPathComponent(Self.operationOutputName),
            exportFilename: exportFilename,
            ownerDirectoryURL: ownerDirectory
        )
    }

    private func createProtectedDirectory(at url: URL) throws {
        try fileManager.createDirectory(at: url, withIntermediateDirectories: true)
        try applyAndVerifyCompleteProtection(to: url)
    }

    /// Erase the per-operation directories under one root, then the root itself
    /// if that emptied it.
    ///
    /// Per-operation rather than wholesale: a live operation's directory has to
    /// survive, and so does the root above it. Leaving a root behind costs
    /// nothing — creating one is idempotent — and once a root is genuinely
    /// empty it goes, which is what keeps `remainingTemporaryArtifacts()` and
    /// the local-data-reset post-condition meaning what they did.
    private func eraseOperationRootContents(
        named name: String,
        sparingLiveArtifacts: Bool,
        result: inout CleanupResult
    ) {
        let root = temporaryDirectory.appendingPathComponent(name, isDirectory: true)
        guard let contents = try? fileManager.contentsOfDirectory(
            at: root,
            includingPropertiesForKeys: nil
        ) else {
            return
        }

        for url in contents {
            guard !(sparingLiveArtifacts && isLive(url)) else { continue }
            eraseItem(url, result: &result)
        }

        if (try? fileManager.contentsOfDirectory(atPath: root.path))?.isEmpty == true {
            eraseItem(root, result: &result)
        }
    }

    private func markLive(_ url: URL) {
        let path = url.standardizedFileURL.path
        liveArtifactLock.lock()
        liveArtifactPaths.insert(path)
        liveArtifactLock.unlock()
    }

    private func isLive(_ url: URL) -> Bool {
        let path = url.standardizedFileURL.path
        liveArtifactLock.lock()
        defer { liveArtifactLock.unlock() }
        return liveArtifactPaths.contains(path)
    }

    private func eraseItem(_ url: URL, result: inout CleanupResult) {
        do {
            try TemporaryArtifactEraser.erase(at: url, fileManager: fileManager)
            result.removedItemCount += 1
        } catch {
            result.failures.append("\(url.lastPathComponent).\(String(describing: type(of: error)))")
        }
    }

    /// A folder named by a bare UUID is where the save dialog stages its own
    /// copy of the file being saved. A save moves the copy out; a cancelled
    /// save leaves it behind.
    private func shouldRemoveTemporaryItem(_ url: URL) -> Bool {
        let name = url.lastPathComponent
        return name.hasPrefix("export-")
            || name.hasPrefix("CypherAirGuidedTutorial-")
            || UUID(uuidString: name) != nil
    }

    private func supportsFileProtection(for url: URL) throws -> Bool {
        let probeURL: URL
        if fileManager.fileExists(atPath: url.path) {
            probeURL = url
        } else {
            probeURL = url.deletingLastPathComponent()
        }
        let values = try probeURL.resourceValues(forKeys: [.volumeSupportsFileProtectionKey])
        return values.allValues[.volumeSupportsFileProtectionKey] as? Bool ?? false
    }
}
