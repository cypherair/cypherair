import Foundation

@MainActor
struct AppSceneIncomingURLRouter {
    let incomingURLImportCoordinator: IncomingURLImportCoordinator
    let tutorialStore: TutorialSessionStore
    let localDataResetRestartCoordinator: LocalDataResetRestartCoordinator
    let temporaryArtifactStore: AppTemporaryArtifactStore

    func handle(_ url: URL) {
        // A file shared to the app arrives as a file URL. The app opens none, so
        // the copy the system made for it goes; the URL itself is not touched.
        guard !url.isFileURL else {
            _ = temporaryArtifactStore.eraseSharedFileCopies()
            return
        }
        guard !localDataResetRestartCoordinator.restartRequiredAfterLocalDataReset else { return }
        incomingURLImportCoordinator.handleIncomingURL(
            url,
            isTutorialPresentationActive: tutorialStore.isTutorialPresentationActive
        )
    }
}
