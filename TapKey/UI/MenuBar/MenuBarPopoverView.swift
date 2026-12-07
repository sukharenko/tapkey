import SwiftUI

/// Menu Bar popover (`MenuBarExtra`) optimized for sub-second search, keyboard navigation,
/// 1-click / Enter copy with visual feedback, touch prompt, and Liquid Glass bottom status bar.
struct MenuBarPopoverView: View {
    @EnvironmentObject private var appState: TapKeyAppState
    @Environment(\.openWindow) private var openWindow
    @Environment(\.dismiss) private var dismiss

    @State private var searchText = ""
    @State private var selectedIndex = 0
    @State private var copiedEntryID: String?
    @FocusState private var isSearchFocused: Bool

    private var filteredEntries: [OATHCodeEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return appState.oathManager.entries }
        return appState.oathManager.entries.filter { entry in
            entry.credentialID.displayIssuer.localizedCaseInsensitiveContains(q)
                || entry.credentialID.displayAccount.localizedCaseInsensitiveContains(q)
        }
    }

    var body: some View {
        VStack(spacing: 0) {
            // Top Search Bar (fixed chrome)
            HStack(spacing: 8) {
                Image(systemName: "magnifyingglass")
                    .foregroundStyle(.secondary)
                TextField("Search codes…", text: $searchText)
                    .textFieldStyle(.plain)
                    .font(.body)
                    .focused($isSearchFocused)
                    .onSubmit {
                        activateSelectedEntry()
                    }
                if !searchText.isEmpty {
                    Button {
                        searchText = ""
                    } label: {
                        Image(systemName: "xmark.circle.fill")
                            .foregroundStyle(.secondary)
                    }
                    .buttonStyle(.plain)
                }
            }
            .padding(.horizontal, 12)
            .padding(.vertical, 9)
            .tapKeyGlassSurface(cornerRadius: 12)
            .padding(.horizontal, 12)
            .padding(.top, 12)
            .padding(.bottom, 8)

            // Main List Area (no glass inside scroll views!)
            Group {
                if appState.oathManager.connectedKey == nil {
                    disconnectedState
                } else if appState.oathManager.needsOATHPassword {
                    passwordRequiredState
                } else if filteredEntries.isEmpty {
                    emptySearchState
                } else {
                    entriesList
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .tapKeyBottomBar {
            bottomStatusBar
        }
        .frame(width: 356, height: 472)
        .onAppear {
            selectedIndex = 0
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.08) {
                isSearchFocused = true
            }
            if appState.oathManager.connectedKey != nil {
                Task { await appState.oathManager.refreshCodes() }
            }
        }
        .onChange(of: searchText) { _, _ in
            selectedIndex = 0
        }
        .onKeyPress(.downArrow) {
            if !filteredEntries.isEmpty {
                selectedIndex = min(filteredEntries.count - 1, selectedIndex + 1)
            }
            return .handled
        }
        .onKeyPress(.upArrow) {
            selectedIndex = max(0, selectedIndex - 1)
            return .handled
        }
        .onKeyPress(.return) {
            activateSelectedEntry()
            return .handled
        }
    }

    private var entriesList: some View {
        TimelineView(.periodic(from: .now, by: 0.25)) { context in
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(spacing: 4) {
                        ForEach(Array(filteredEntries.enumerated()), id: \.element.id) { idx, entry in
                            MenuBarCodeRow(
                                entry: entry,
                                now: context.date,
                                isSelected: idx == selectedIndex,
                                isCopied: copiedEntryID == entry.id,
                                isAwaitingTouch: appState.oathManager.isAwaitingTouchForID == entry.id
                            )
                            .id(entry.id)
                            .onTapGesture {
                                selectedIndex = idx
                                triggerCopy(entry)
                            }
                        }
                    }
                    .padding(.horizontal, 10)
                    .padding(.vertical, 4)
                }
                .onChange(of: selectedIndex) { _, newIdx in
                    if newIdx >= 0 && newIdx < filteredEntries.count {
                        withAnimation(.easeOut(duration: 0.12)) {
                            proxy.scrollTo(filteredEntries[newIdx].id, anchor: .center)
                        }
                    }
                }
            }
        }
    }

    private var disconnectedState: some View {
        VStack(spacing: 12) {
            Image(systemName: "key.horizontal.fill")
                .font(.system(size: 32, weight: .light))
                .foregroundStyle(.secondary)
            Text("Insert Your YubiKey")
                .font(.headline)
            Text("Plug in a YubiKey 5 via USB-C or USB-A to view live OATH codes.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 28)

            Button("Preview with Demo Key") {
                appState.enableDemoMode(true)
            }
            .tapKeyGlassButton()
            .controlSize(.small)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var passwordRequiredState: some View {
        VStack(spacing: 12) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 30))
                .foregroundStyle(TapKeyTheme.amber)
            Text("OATH Password Required")
                .font(.headline)
            Text("Open TapKey to unlock this YubiKey's OATH applet.")
                .font(.caption)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .padding(.horizontal, 24)
            Button("Open TapKey") {
                appState.openMainWindow(using: openWindow)
                dismiss()
            }
            .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
            .controlSize(.small)
        }
    }

    private var emptySearchState: some View {
        VStack(spacing: 8) {
            Image(systemName: "magnifyingglass")
                .font(.title2)
                .foregroundStyle(.secondary)
            Text(searchText.isEmpty ? "No OATH Accounts" : "No Matching Accounts")
                .font(.callout.weight(.medium))
                .foregroundStyle(.secondary)
        }
    }

    private var bottomStatusBar: some View {
        TapKeyGlassGroup(spacing: 10) {
            HStack(spacing: 8) {
                HStack(spacing: 6) {
                    Circle()
                        .fill(appState.oathManager.connectedKey != nil ? TapKeyTheme.emerald : Color.secondary.opacity(0.45))
                        .frame(width: 7, height: 7)
                    Text(appState.connectedKeyDisplayTitle)
                        .font(.caption.weight(.medium))
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
                .padding(.horizontal, 10)
                .padding(.vertical, 6)
                .tapKeyGlassCapsule()

                Spacer(minLength: 4)

                Button {
                    appState.openMainWindow(using: openWindow)
                    dismiss()
                } label: {
                    Label("Open", systemImage: "macwindow")
                        .font(.caption.weight(.semibold))
                }
                .tapKeyGlassButton()
                .controlSize(.small)
            }
        }
    }

    private func activateSelectedEntry() {
        guard !filteredEntries.isEmpty else { return }
        let safeIndex = min(max(0, selectedIndex), filteredEntries.count - 1)
        triggerCopy(filteredEntries[safeIndex])
    }

    private func triggerCopy(_ entry: OATHCodeEntry) {
        withAnimation(.easeInOut(duration: 0.15)) {
            copiedEntryID = entry.id
        }
        appState.copyOrCalculateEntry(entry) {
            dismiss()
        }
    }
}

private struct MenuBarCodeRow: View {
    let entry: OATHCodeEntry
    let now: Date
    let isSelected: Bool
    let isCopied: Bool
    let isAwaitingTouch: Bool

    var body: some View {
        HStack(spacing: 10) {
            ServiceAvatarBadge(title: entry.credentialID.displayIssuer, size: 32)

            VStack(alignment: .leading, spacing: 2) {
                Text(entry.credentialID.displayIssuer)
                    .font(.callout.weight(.semibold))
                    .lineLimit(1)
                if !entry.credentialID.displayAccount.isEmpty {
                    Text(entry.credentialID.displayAccount)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }

            Spacer(minLength: 6)

            if isAwaitingTouch {
                HStack(spacing: 5) {
                    Image(systemName: "touchid")
                        .symbolEffect(.pulse)
                        .foregroundStyle(TapKeyTheme.amber)
                    Text("Touch key…")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(TapKeyTheme.amber)
                }
            } else if isCopied && (!entry.requireTouch || entry.code != nil) {
                Label("Copied", systemImage: "checkmark")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(TapKeyTheme.emerald)
            } else {
                HStack(spacing: 8) {
                    if entry.requireTouch && entry.code == nil {
                        Image(systemName: "hand.tap.fill")
                            .font(.caption)
                            .foregroundStyle(TapKeyTheme.amber)
                    }
                    Text(entry.formattedCode)
                        .font(.system(.callout, design: .monospaced).weight(.semibold))
                        .monospacedDigit()
                        .foregroundStyle(entry.code == nil ? .secondary : .primary)

                    if entry.type == .totp && (!entry.requireTouch || entry.code != nil) {
                        CircularCountdownRing(
                            progress: entry.progress(at: now),
                            remainingSeconds: Int(ceil(entry.remainingSeconds(at: now))),
                            size: 22,
                            showSecondsText: true
                        )
                    }
                }
            }
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 8)
        .background(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .fill(isSelected ? Color.accentColor.opacity(0.14) : Color.primary.opacity(0.035))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 10, style: .continuous)
                .strokeBorder(isSelected ? Color.accentColor.opacity(0.35) : Color.clear, lineWidth: 1)
        )
        .contentShape(Rectangle())
    }
}
