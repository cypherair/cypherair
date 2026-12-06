import SwiftUI
#if canImport(AppKit)
import AppKit
#endif
#if canImport(UIKit)
import UIKit
#endif

/// Detailed view of a single key identity.
struct KeyDetailView: View {
    struct Configuration {
        var allowsPublicKeySave = true
        var allowsPublicKeyCopy = true
        var allowsRevocationExport = true
        var showsSelectiveRevocationEntry = true
        var allowsSelectiveRevocationLaunch = true
        var selectiveRevocationRestrictionMessage: String?
        var outputInterceptionPolicy: OutputInterceptionPolicy = .passthrough

        static let `default` = Configuration()
    }

    let fingerprint: String
    let configuration: Configuration

    @Environment(KeyManagementService.self) private var keyManagement
    @Environment(\.dismiss) private var dismiss
    @Environment(\.macPresentationController) private var macPresentationController

    init(
        fingerprint: String,
        configuration: Configuration = .default
    ) {
        self.fingerprint = fingerprint
        self.configuration = configuration
    }

    var body: some View {
        KeyDetailScreenHostView(
            fingerprint: fingerprint,
            keyManagement: keyManagement,
            macPresentationController: macPresentationController,
            configuration: configuration,
            dismissAction: { dismiss() }
        )
    }
}

private struct KeyDetailScreenHostView: View {
    @State private var model: KeyDetailScreenModel

    init(
        fingerprint: String,
        keyManagement: KeyManagementService,
        macPresentationController: MacPresentationController?,
        configuration: KeyDetailView.Configuration,
        dismissAction: @escaping @MainActor () -> Void
    ) {
        _model = State(
            initialValue: KeyDetailScreenModel(
                fingerprint: fingerprint,
                keyManagement: keyManagement,
                macPresentationController: macPresentationController,
                configuration: configuration,
                dismissAction: dismissAction
            )
        )
    }

    var body: some View {
        @Bindable var model = model
        let exportController = model.exportController

        Group {
            if let key = model.key {
                List {
                    if model.restsOnP256OrCurve25519 {
                        Section {
                            Label {
                                Text(String(
                                    localized: "keydetail.curveWarning",
                                    defaultValue: "This key relies on P-256 or Curve25519 alone, which may no longer be secure. Create a post-quantum key for new messages, and keep this one to read older ones."
                                ))
                            } icon: {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .foregroundStyle(.orange)
                            }
                            .font(.callout)
                            .accessibilityIdentifier("keydetail.curveWarning")

                            NavigationLink(value: AppRoute.keyGeneration) {
                                Label(
                                    String(localized: "keydetail.curveWarning.createKey", defaultValue: "Create a Post-Quantum Key"),
                                    systemImage: "plus"
                                )
                            }
                            .accessibilityIdentifier("keydetail.curveWarning.createKey")
                        }
                    }

                    Section {
                        LabeledContent(
                            String(localized: "keydetail.name", defaultValue: "Name"),
                            value: key.userId ?? "—"
                        )
                        if model.isDeviceBound {
                            NavigationLink(value: AppRoute.deviceBoundKeyExplainer(fingerprint: model.fingerprint)) {
                                LabeledContent(
                                    String(localized: "keydetail.keyType", defaultValue: "Key Type"),
                                    value: key.keyFamily.familyDisplayName
                                )
                            }
                            .accessibilityIdentifier("keydetail.keyType.explainer")
                        } else {
                            LabeledContent(
                                String(localized: "keydetail.keyType", defaultValue: "Key Type"),
                                value: key.keyFamily.familyDisplayName
                            )
                        }

                        if model.deviceBoundAvailabilityIsDegraded {
                            Label {
                                Text(String(
                                    localized: "keydetail.deviceBound.status.degraded",
                                    defaultValue: "Some private-key operations are currently unavailable on this device."
                                ))
                            } icon: {
                                Image(systemName: "exclamationmark.triangle.fill")
                                    .symbolRenderingMode(.hierarchical)
                                    .foregroundStyle(.orange)
                            }
                            .font(.callout)
                            .accessibilityIdentifier("keydetail.deviceBound.degraded")
                        }
                        LabeledContent(
                            String(localized: "keydetail.version", defaultValue: "Key Version"),
                            value: "v\(key.keyVersion)"
                        )
                        LabeledContent(
                            String(localized: "keydetail.algo", defaultValue: "Algorithm"),
                            value: [key.primaryAlgo, key.subkeyAlgo].compactMap { $0 }.joined(separator: " + ")
                        )
                        LabeledContent(
                            String(localized: "keydetail.security", defaultValue: "Security Level"),
                            value: key.keyFamily.familySecurityLevel
                        )
                        LabeledContent(
                            String(localized: "keydetail.shortKeyId", defaultValue: "Short Key ID"),
                            value: key.shortKeyId
                        )
                        .foregroundStyle(.secondary)
                    } header: {
                        Text(String(localized: "keydetail.info", defaultValue: "Key Information"))
                    }

                    Section {
                        HStack {
                            Text(String(localized: "keydetail.expiry", defaultValue: "Expiry"))
                            Spacer()
                            if key.isExpired {
                                HStack(spacing: 4) {
                                    Image(systemName: "exclamationmark.triangle.fill")
                                        .symbolRenderingMode(.hierarchical)
                                        .foregroundStyle(.red)
                                    Text(String(localized: "keydetail.expiry.expired", defaultValue: "Expired"))
                                        .foregroundStyle(.red)
                                    Text(key.expiryDate?.formatted(date: .abbreviated, time: .omitted) ?? "—")
                                        .foregroundStyle(.red)
                                }
                            } else if let expiryDate = key.expiryDate {
                                Text(expiryDate.formatted(date: .abbreviated, time: .omitted))
                            } else {
                                Text(String(localized: "keydetail.expiry.never", defaultValue: "Never"))
                                    .foregroundStyle(.secondary)
                            }
                        }

                        Button {
                            model.presentModifyExpiry()
                        } label: {
                            Label(
                                String(localized: "keydetail.modifyExpiry", defaultValue: "Modify Expiry"),
                                systemImage: "calendar.badge.clock"
                            )
                        }
                        .accessibilityIdentifier("keydetail.modifyExpiry")
                    } header: {
                        Text(String(localized: "keydetail.validity", defaultValue: "Validity"))
                    }

                    Section {
                        FingerprintView(fingerprint: key.fingerprint)
                    } header: {
                        Text(String(localized: "keydetail.fingerprint", defaultValue: "Fingerprint"))
                    }

                    Section {
                        if model.armoredPublicKey != nil {
                            Button {
                                model.exportPublicKey()
                            } label: {
                                Label(
                                    String(localized: "keydetail.sharePublicKey", defaultValue: "Save Public Key"),
                                    systemImage: "square.and.arrow.down"
                                )
                            }
                            .disabled(model.armoredPublicKey == nil || !model.configuration.allowsPublicKeySave)
                        }

                        NavigationLink(value: AppRoute.qrDisplay(publicKeyData: key.publicKeyData, displayName: key.userId ?? key.shortKeyId)) {
                            Label(
                                String(localized: "keydetail.showQR", defaultValue: "Show QR Code"),
                                systemImage: "qrcode"
                            )
                        }
                        .accessibilityIdentifier("keydetail.qr")

                        CypherCopyButton(
                            title: String(localized: "keydetail.copyPublicKey", defaultValue: "Copy Public Key")
                        ) {
                            model.copyPublicKey()
                        }
                        .disabled(model.armoredPublicKey == nil || !model.configuration.allowsPublicKeyCopy)
                    } header: {
                        Text(String(localized: "keydetail.publicKey", defaultValue: "Public Key"))
                    }

                    Section {
                        if model.isDeviceBound {
                            Label {
                                Text(String(
                                    localized: "keydetail.deviceBound.noBackup",
                                    defaultValue: "This key cannot be exported or backed up."
                                ))
                            } icon: {
                                Image(systemName: "cpu")
                                    .symbolRenderingMode(.hierarchical)
                                    .foregroundStyle(.blue)
                            }
                            .font(.callout)
                            .accessibilityIdentifier("keydetail.deviceBound.noBackup")
                        } else {
                            HStack {
                                Text(String(localized: "keydetail.backup", defaultValue: "Backup Status"))
                                Spacer()
                                KeyBackupStatusBadge(isBackedUp: key.isBackedUp, style: .inline)
                            }

                            NavigationLink(value: AppRoute.backupKey(fingerprint: model.fingerprint)) {
                                Label(
                                    String(localized: "keydetail.exportBackup", defaultValue: "Export Backup"),
                                    systemImage: "square.and.arrow.up"
                                )
                            }
                            .tutorialAnchor(.keyDetailBackupButton)
                            .accessibilityIdentifier("keydetail.backup")
                        }

                        Button {
                            model.exportRevocationCertificate()
                        } label: {
                            Label(
                                String(localized: "keydetail.exportRevocation", defaultValue: "Export Revocation Certificate"),
                                systemImage: "xmark.seal"
                            )
                        }
                        .disabled(!model.configuration.allowsRevocationExport || model.isPreparingRevocationExport)

                        if model.configuration.showsSelectiveRevocationEntry {
                            NavigationLink(value: AppRoute.selectiveRevocation(fingerprint: model.fingerprint)) {
                                Label(
                                    String(localized: "keydetail.selectiveRevocation", defaultValue: "Selective Revocation"),
                                    systemImage: "xmark.seal"
                                )
                            }
                            .disabled(!model.configuration.allowsSelectiveRevocationLaunch)
                            .accessibilityIdentifier("keydetail.selectiveRevocation")
                        }
                    } header: {
                        Text(String(localized: "keydetail.actions", defaultValue: "Actions"))
                    } footer: {
                        if let restrictionMessage = model.configuration.selectiveRevocationRestrictionMessage {
                            Text(restrictionMessage)
                        }
                    }

                    if !key.isDefault {
                        Section {
                            Button {
                                model.setDefaultKey()
                            } label: {
                                Label(
                                    String(localized: "keydetail.setDefault", defaultValue: "Set as Default"),
                                    systemImage: "star"
                                )
                            }
                        }
                    }

                    Section {
                        Button(role: .destructive) {
                            model.showDeleteConfirmation = true
                        } label: {
                            Label(
                                String(localized: "keydetail.delete", defaultValue: "Delete Key"),
                                systemImage: "trash"
                            )
                        }
                    }
                }
            } else {
                ContentUnavailableView {
                    Label(
                        String(localized: "keydetail.notFound", defaultValue: "Key Not Found"),
                        systemImage: "key.slash"
                    )
                }
            }
        }
        #if os(macOS)
        .listStyle(.inset)
        .toolbar {
            ToolbarItemGroup(placement: .primaryAction) {
                if let key = model.key {
                    NavigationLink(
                        value: AppRoute.qrDisplay(
                            publicKeyData: key.publicKeyData,
                            displayName: key.userId ?? key.shortKeyId
                        )
                    ) {
                        Label(
                            String(localized: "keydetail.showQR", defaultValue: "Show QR Code"),
                            systemImage: "qrcode"
                        )
                    }
                    .accessibilityIdentifier("keydetail.toolbar.qr")

                    if !model.isDeviceBound {
                        NavigationLink(value: AppRoute.backupKey(fingerprint: model.fingerprint)) {
                            Label(
                                String(localized: "keydetail.exportBackup", defaultValue: "Export Backup"),
                                systemImage: "square.and.arrow.up"
                            )
                        }
                        .accessibilityIdentifier("keydetail.toolbar.backup")
                    }
                }
            }
        }
        #endif
        .cypherMacReadableContent()
        .accessibilityIdentifier("keydetail.root")
        .screenReady("keydetail.ready")
        .navigationTitle(String(localized: "keydetail.title", defaultValue: "Key Detail"))
        .confirmationDialog(
            String(localized: "keydetail.delete.title", defaultValue: "Delete Key"),
            isPresented: $model.showDeleteConfirmation,
            titleVisibility: .visible
        ) {
            Button(String(localized: "keydetail.delete.confirm", defaultValue: "Delete Permanently"), role: .destructive) {
                model.deleteKey()
            }
        } message: {
            Text(model.deleteConfirmationMessage)
        }
        .alert(
            String(localized: "error.title", defaultValue: "Error"),
            isPresented: Binding(
                get: { model.showError },
                set: { if !$0 { model.dismissError() } }
            ),
            presenting: model.error
        ) { _ in
            Button(String(localized: "error.ok", defaultValue: "OK")) {
                model.dismissError()
            }
        } message: { err in
            Text(err.localizedDescription)
        }
        .sheet(item: Binding(
            get: { model.localModifyExpiryRequest },
            set: { if $0 == nil { model.dismissModifyExpiryPresentation() } }
        )) { request in
            NavigationStack {
                ModifyExpirySheetView(request: request)
            }
            #if os(macOS)
            .frame(minWidth: 500, idealWidth: 540, minHeight: 320, idealHeight: 380)
            #endif
            #if canImport(UIKit)
            .presentationDetents([.medium])
            #endif
        }
        .fileExport(exportController) { result in
            if case .failure(let exportError) = result {
                model.handleExportError(exportError)
            }
        }
        .onAppear {
            model.prepareIfNeeded()
        }
        .onDisappear {
            model.handleDisappear()
        }
    }
}
