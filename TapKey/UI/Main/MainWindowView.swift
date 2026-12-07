import SwiftUI

/// Main macOS application window (`NavigationSplitView`) with native Liquid Glass chrome,
/// sidebar status badges, and connected hardware key capsule.
struct MainWindowView: View {
    @EnvironmentObject private var appState: TapKeyAppState
    @State private var columnVisibility: NavigationSplitViewVisibility = .all

    var body: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            sidebarContent
                .navigationSplitViewColumnWidth(min: 215, ideal: 236, max: 280)
        } detail: {
            ZStack(alignment: .top) {
                detailContent
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                ToastOverlayView(message: appState.toastMessage, isError: appState.toastIsError)
            }
        }
        .frame(minWidth: 880, minHeight: 580)
        .onAppear {
            appState.isMainWindowOpen = true
            appState.applyDockPolicy()
        }
        .onDisappear {
            appState.isMainWindowOpen = false
            appState.applyDockPolicy()
        }
    }

    // MARK: - Sidebar

    private var sidebarContent: some View {
        List(selection: Binding<SidebarSection?>(
            get: { appState.selectedSection },
            set: { if let v = $0 { appState.selectedSection = v } }
        )) {
            Section {
                ForEach(SidebarSection.allCases) { section in
                    NavigationLink(value: section) {
                        HStack {
                            Label(section.title, systemImage: section.systemImage)
                            Spacer()
                            badgeView(for: section)
                        }
                    }
                }
            } header: {
                HStack(spacing: 9) {
                    if let icon = NSImage(named: "AppIcon") {
                        Image(nsImage: icon)
                            .resizable()
                            .aspectRatio(contentMode: .fit)
                            .frame(width: 24, height: 24)
                            .clipShape(RoundedRectangle(cornerRadius: 6, style: .continuous))
                    }
                    VStack(alignment: .leading, spacing: 0) {
                        Text("TapKey")
                            .font(.headline.weight(.bold))
                            .foregroundStyle(.primary)
                        Text(appState.oathManager.demoModeEnabled ? "Demo Preview" : "Hardware Security")
                            .font(.caption2)
                            .foregroundStyle(.secondary)
                    }
                }
                .padding(.bottom, 6)
                .textCase(nil)
            }
        }
        .listStyle(.sidebar)
        .tapKeyBottomBar {
            connectedKeySidebarFooter
        }
    }

    @ViewBuilder
    private func badgeView(for section: SidebarSection) -> some View {
        switch section {
        case .authenticator:
            let count = appState.oathManager.entries.count
            if count > 0 {
                Text("\(count)")
                    .font(.caption2.weight(.semibold))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
            }
        case .keySync:
            let unsynced = appState.unsyncedCount
            if unsynced > 0 {
                Text("\(unsynced)")
                    .font(.caption2.weight(.bold))
                    .monospacedDigit()
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(TapKeyTheme.amber, in: Capsule())
            }
        case .passkeysAudit:
            let diffs = appState.passkeyDiscrepancyCount
            if diffs > 0 {
                Text("\(diffs)")
                    .font(.caption2.weight(.bold))
                    .monospacedDigit()
                    .foregroundStyle(.white)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(TapKeyTheme.coral, in: Capsule())
            }
        case .settings:
            EmptyView()
        }
    }

    private var connectedKeySidebarFooter: some View {
        HStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill(appState.oathManager.connectedKey != nil ? TapKeyTheme.emerald.opacity(0.18) : Color.secondary.opacity(0.14))
                    .frame(width: 28, height: 28)
                Image(systemName: appState.oathManager.connectedKey != nil ? "key.fill" : "key.slash")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(appState.oathManager.connectedKey != nil ? TapKeyTheme.emerald : .secondary)
            }

            VStack(alignment: .leading, spacing: 1) {
                Text(appState.connectedKeyDisplayTitle)
                    .font(.caption.weight(.semibold))
                    .lineLimit(1)
                if let key = appState.oathManager.connectedKey {
                    Text("FW \(key.firmwareVersion) • \(key.formFactor)")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                } else {
                    Text("Insert YubiKey 5")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .tapKeyGlassSurface(cornerRadius: 12)
    }

    // MARK: - Detail Routing

    @ViewBuilder
    private var detailContent: some View {
        switch appState.selectedSection {
        case .authenticator:
            AuthenticatorView()
        case .keySync:
            KeySyncView()
        case .passkeysAudit:
            PasskeysAuditView()
        case .settings:
            SettingsView()
        }
    }
}
