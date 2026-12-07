import SwiftUI
import AppKit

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
        .commands {
            CommandGroup(replacing: .appInfo) {
                Button("About TapKey") {
                    Self.showAboutPanel()
                }
            }
        }

        MenuBarExtra(isInserted: .constant(true)) {
            MenuBarPopoverView()
                .environmentObject(appState)
        } label: {
            Image(systemName: appState.oathManager.connectedKey != nil ? "key.fill" : "key")
                .accessibilityLabel("TapKey")
        }
        .menuBarExtraStyle(.window)
    }

    private static func showAboutPanel() {
        let paragraph = NSMutableParagraphStyle()
        paragraph.alignment = .center
        paragraph.lineSpacing = 4

        let credits = NSMutableAttributedString(
            string: "Native macOS YubiKey Authenticator & Passkeys Auditor\n",
            attributes: [
                .font: NSFont.systemFont(ofSize: 11),
                .foregroundColor: NSColor.secondaryLabelColor,
                .paragraphStyle: paragraph
            ]
        )

        if let url = URL(string: "https://sukharenko.com") {
            let link = NSAttributedString(
                string: "https://sukharenko.com",
                attributes: [
                    .link: url,
                    .font: NSFont.systemFont(ofSize: 12, weight: .medium),
                    .paragraphStyle: paragraph
                ]
            )
            credits.append(link)
        }

        NSApp.activate(ignoringOtherApps: true)
        NSApp.orderFrontStandardAboutPanel(options: [
            .credits: credits,
            NSApplication.AboutPanelOptionKey(rawValue: "Copyright"): "Copyright © 2026 Yevgen Sukharenko"
        ])
    }
}
