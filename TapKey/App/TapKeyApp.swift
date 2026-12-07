import SwiftUI

@main
struct TapKeyApp: App {
    @StateObject private var appState = TapKeyAppState()

    var body: some Scene {
        WindowGroup("TapKey", id: "main") {
            MainWindowView()
                .environmentObject(appState)
        }
        .windowToolbarStyle(.unified)
        .defaultSize(width: 1020, height: 680)

        MenuBarExtra(isInserted: .constant(true)) {
            MenuBarPopoverView()
                .environmentObject(appState)
        } label: {
            Image(systemName: appState.oathManager.connectedKey != nil ? "key.fill" : "key")
                .accessibilityLabel("TapKey")
        }
        .menuBarExtraStyle(.window)
    }
}
