import SwiftUI

struct KeySyncView: View {
    @EnvironmentObject private var appState: TapKeyAppState

    @State private var pruneExtrasOnKey = false
    @State private var renamingProfile: KeyProfile?
    @State private var profilePendingDelete: KeyProfile?
    @State private var renameDraft = ""

    private var diffItems: [SyncDiffItem] {
        appState.syncDiffItems
    }

    private var syncedCount: Int { diffItems.filter { $0.status == .synced }.count }
    private var missingCount: Int { diffItems.filter { $0.status == .missingOnKey }.count }
    private var keyOnlyCount: Int { diffItems.filter { $0.status == .onlyOnKey }.count }

    var body: some View {
        Group {
            if !appState.vaultManager.localVaultEnabled && !appState.oathManager.demoModeEnabled {
                disabledVaultView
            } else if !appState.vaultManager.isUnlocked {
                lockedVaultView
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 20) {
                        registeredKeysSection
                        diffMatrixSection
                    }
                    .padding(20)
                    .padding(.bottom, 16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                .frame(minWidth: 0, maxWidth: .infinity)
                .tapKeyBottomBar {
                    syncBottomActionBar
                }
            }
        }
        .navigationTitle("Key Sync")
        .sheet(item: $renamingProfile) { profile in
            VStack(alignment: .leading, spacing: 14) {
                Text("Rename Security Key")
                    .font(.headline)
                Text("Serial #\(profile.serial)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                TextField("Key Name (e.g. Main Key, Backup Key)", text: $renameDraft)
                    .textFieldStyle(.roundedBorder)
                HStack {
                    Spacer()
                    Button("Cancel") { renamingProfile = nil }
                        .tapKeyGlassButton()
                    Button("Save") {
                        appState.vaultManager.renameKeyProfile(serial: profile.serial, newName: renameDraft)
                        renamingProfile = nil
                    }
                    .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                    .disabled(renameDraft.trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .padding(20)
            .frame(width: 340)
        }
        .alert("Remove Key Profile?", isPresented: Binding(
            get: { profilePendingDelete != nil },
            set: { if !$0 { profilePendingDelete = nil } }
        )) {
            Button("Remove Profile", role: .destructive) {
                if let target = profilePendingDelete {
                    appState.vaultManager.deleteKeyProfile(serial: target.serial)
                    appState.showToast("Removed \(target.customName)")
                    profilePendingDelete = nil
                }
            }
            Button("Cancel", role: .cancel) {
                profilePendingDelete = nil
            }
        } message: {
            if let target = profilePendingDelete {
                Text("Remove \"\(target.customName)\" (#\(target.serial)) and its cached Passkeys snapshot from TapKey? Nothing on the physical YubiKey will be erased.")
            }
        }
    }

    // MARK: - Registered Key Profiles

    private var registeredKeysSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack {
                Text("Registered YubiKeys")
                    .font(.headline)
                Spacer()
                Text("\(appState.vaultManager.keyProfiles.count) registered")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }

            if appState.vaultManager.keyProfiles.isEmpty {
                HStack(spacing: 12) {
                    Image(systemName: "key.horizontal")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("No YubiKeys Registered Yet")
                            .font(.callout.weight(.medium))
                        Text("Connect your Primary and Backup YubiKeys to bind profiles by hardware serial number.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(16)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            } else {
                LazyVGrid(columns: [GridItem(.adaptive(minimum: 240), spacing: 12)], spacing: 12) {
                    ForEach(appState.vaultManager.keyProfiles) { profile in
                        let isConnected = appState.oathManager.connectedKey?.deviceIdentifier == profile.serial
                        KeyProfileCard(
                            profile: profile,
                            isConnected: isConnected,
                            onRename: {
                                renameDraft = profile.customName
                                renamingProfile = profile
                            },
                            onDelete: {
                                profilePendingDelete = profile
                            }
                        )
                    }
                }
            }
        }
    }

    // MARK: - Comparison Matrix

    private var diffMatrixSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                Text("Vault → Connected Key")
                    .font(.headline)
                Spacer()
                summaryPill(title: "Synced", count: syncedCount, color: TapKeyTheme.emerald)
                summaryPill(title: "Missing on Key", count: missingCount, color: TapKeyTheme.amber)
                summaryPill(title: "Key Only", count: keyOnlyCount, color: TapKeyTheme.cyan)
            }

            if keyOnlyCount > 0 {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(TapKeyTheme.cyan)
                    Text("\(keyOnlyCount) account\(keyOnlyCount == 1 ? "" : "s") exist only on this YubiKey. YubiKey hardware never allows exporting stored OATH secrets back to a computer, so sync works one-way (Vault → Key). Any new or re-added account saved to your Local Vault will sync to both keys and allow viewing its secret.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                    Spacer(minLength: 0)
                }
                .padding(12)
                .frame(maxWidth: .infinity, alignment: .leading)
                .background(TapKeyTheme.cyan.opacity(0.10), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }

            if diffItems.isEmpty {
                VStack(spacing: 8) {
                    Image(systemName: "arrow.trianglehead.2.clockwise.rotate.90")
                        .font(.title2)
                        .foregroundStyle(.secondary)
                    Text("No accounts to compare")
                        .font(.callout.weight(.medium))
                    Text("Add OATH accounts to the Encrypted Vault so TapKey can replicate them onto your Backup YubiKey.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                }
                .frame(maxWidth: .infinity)
                .padding(32)
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            } else {
                VStack(spacing: 0) {
                    HStack {
                        Text("Account").frame(minWidth: 140, maxWidth: .infinity, alignment: .leading)
                        Text("Encrypted Vault").frame(width: 110, alignment: .center)
                        Text("Connected Key").frame(width: 110, alignment: .center)
                        Text("Status").frame(width: 125, alignment: .trailing)
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(Color.primary.opacity(0.04))

                    Divider()

                    ForEach(diffItems) { item in
                        HStack {
                            HStack(spacing: 10) {
                                ServiceAvatarBadge(title: item.issuer, size: 28)
                                VStack(alignment: .leading, spacing: 1) {
                                    Text(item.issuer)
                                        .font(.callout.weight(.medium))
                                        .lineLimit(1)
                                    if !item.accountName.isEmpty {
                                        Text(item.accountName)
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                    }
                                }
                            }
                            .frame(minWidth: 140, maxWidth: .infinity, alignment: .leading)

                            Image(systemName: item.vaultAccount != nil ? "checkmark.circle.fill" : "minus.circle")
                                .foregroundStyle(item.vaultAccount != nil ? TapKeyTheme.emerald : .secondary)
                                .frame(width: 110)

                            Image(systemName: item.hardwareEntry != nil ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(item.hardwareEntry != nil ? TapKeyTheme.emerald : TapKeyTheme.amber)
                                .frame(width: 110)

                            statusBadge(item.status)
                                .frame(width: 125, alignment: .trailing)
                        }
                        .padding(.horizontal, 14)
                        .padding(.vertical, 9)
                        .contextMenu {
                            if let vaultAcc = item.vaultAccount {
                                Button(role: .destructive) {
                                    try? appState.vaultManager.removeAccount(normalizedKey: vaultAcc.normalizedKey)
                                    appState.showToast("Removed \(item.issuer) from Vault")
                                } label: {
                                    Label("Remove from Encrypted Vault", systemImage: "trash")
                                }
                            }
                        }

                        if item.id != diffItems.last?.id {
                            Divider().padding(.leading, 52)
                        }
                    }
                }
                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                )
            }
        }
    }

    // MARK: - Bottom Liquid Glass Sync Bar

    private var syncBottomActionBar: some View {
        TapKeyGlassGroup(spacing: 12) {
            HStack(spacing: 12) {
                if appState.isSyncing {
                    HStack(spacing: 10) {
                        ProgressView(value: appState.syncProgress)
                            .frame(width: 130)
                        Text(appState.syncStatusText)
                            .font(.caption.weight(.medium))
                            .lineLimit(1)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 8)
                    .tapKeyGlassCapsule()
                } else {
                    Toggle("Also remove accounts not in Vault", isOn: $pruneExtrasOnKey)
                        .font(.callout)
                        .toggleStyle(.checkbox)
                        .padding(.horizontal, 14)
                        .padding(.vertical, 8)
                        .tapKeyGlassCapsule()
                }

                Spacer(minLength: 8)

                Button {
                    Task {
                        await appState.syncVaultToConnectedKey(pruneExtras: pruneExtrasOnKey)
                    }
                } label: {
                    Label(
                        missingCount > 0 ? "Sync Vault → Key (\(missingCount))" : "Sync Vault → Key",
                        systemImage: "arrow.trianglehead.2.clockwise.rotate.90"
                    )
                }
                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                .disabled(appState.isSyncing || appState.oathManager.connectedKey == nil || !appState.vaultManager.isUnlocked)
            }
        }
    }

    private var disabledVaultView: some View {
        VStack(spacing: 16) {
            ZStack {
                Circle()
                    .fill(TapKeyTheme.emerald.opacity(0.12))
                    .frame(width: 82, height: 82)
                Image(systemName: "externaldrive.badge.checkmark")
                    .font(.system(size: 34, weight: .light))
                    .foregroundStyle(TapKeyTheme.emerald)
            }
            Text("Local Encrypted Vault Is Off")
                .font(.title2.weight(.semibold))
            Text("By default, TapKey does not store any secrets on your Mac. Enable the optional local AES-256-GCM Vault (stored strictly on this Mac, zero cloud sync) to replicate OATH accounts onto a backup YubiKey.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 440)
            Button {
                Task {
                    do {
                        try await appState.vaultManager.enableLocalVaultAndUnlock()
                        if let connected = appState.oathManager.connectedKey {
                            appState.vaultManager.registerOrUpdateKey(connected)
                        }
                        appState.showToast("Local Encrypted Vault enabled")
                    } catch {
                        appState.vaultManager.localVaultEnabled = false
                        appState.showToast(error.localizedDescription, isError: true)
                    }
                }
            } label: {
                Label("Enable Local Encrypted Vault", systemImage: "lock.shield")
            }
            .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }

    private var lockedVaultView: some View {
        VStack(spacing: 16) {
            Image(systemName: "touchid")
                .font(.system(size: 42))
                .foregroundStyle(TapKeyTheme.emerald)
            Text("Encrypted Vault Locked")
                .font(.title2.weight(.semibold))
            Text("Unlock TapKey's AES-256-GCM Vault with Touch ID to compare and sync secrets across your YubiKeys.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 400)
            Button("Unlock with Touch ID") {
                Task {
                    do {
                        try await appState.vaultManager.unlockWithTouchID()
                    } catch {
                        appState.showToast(error.localizedDescription, isError: true)
                    }
                }
            }
            .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private func summaryPill(title: String, count: Int, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 7, height: 7)
            Text("\(count) \(title)")
                .font(.caption.weight(.medium))
                .monospacedDigit()
                .lineLimit(1)
        }
        .padding(.horizontal, 10)
        .padding(.vertical, 4)
        .background(color.opacity(0.12), in: Capsule())
    }

    @ViewBuilder
    private func statusBadge(_ status: SyncItemStatus) -> some View {
        switch status {
        case .synced:
            Text("Synced")
                .font(.caption.weight(.semibold))
                .foregroundStyle(TapKeyTheme.emerald)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(TapKeyTheme.emerald.opacity(0.14), in: Capsule())
        case .missingOnKey:
            Text("Missing on Key")
                .font(.caption.weight(.semibold))
                .foregroundStyle(TapKeyTheme.amber)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(TapKeyTheme.amber.opacity(0.16), in: Capsule())
        case .onlyOnKey:
            Text("Key Only")
                .font(.caption.weight(.semibold))
                .foregroundStyle(TapKeyTheme.cyan)
                .padding(.horizontal, 8)
                .padding(.vertical, 3)
                .background(TapKeyTheme.cyan.opacity(0.14), in: Capsule())
        }
    }
}

private struct KeyProfileCard: View {
    let profile: KeyProfile
    let isConnected: Bool
    let onRename: () -> Void
    let onDelete: () -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 6) {
                Circle()
                    .fill(isConnected ? TapKeyTheme.emerald : Color.secondary.opacity(0.35))
                    .frame(width: 9, height: 9)
                Text(profile.customName)
                    .font(.headline)
                    .lineLimit(1)
                Spacer(minLength: 4)
                Button {
                    onRename()
                } label: {
                    Image(systemName: "pencil")
                        .font(.caption)
                }
                .buttonStyle(.borderless)
                .help("Rename key")

                Button(role: .destructive) {
                    onDelete()
                } label: {
                    Image(systemName: "trash")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .buttonStyle(.borderless)
                .help("Remove key profile")
            }

            HStack(spacing: 12) {
                Label("#\(profile.serial)", systemImage: "number")
                Label("FW \(profile.firmwareVersion)", systemImage: "cpu")
            }
            .font(.caption)
            .foregroundStyle(.secondary)

            HStack {
                Text(isConnected ? "Connected now" : "Last seen \(profile.lastSeenAt.formatted(.relative(presentation: .named)))")
                    .font(.caption2)
                    .foregroundStyle(isConnected ? TapKeyTheme.emerald : .secondary)
                    .lineLimit(1)
                Spacer()
                if let synced = profile.lastOATHSyncAt {
                    Text("Synced \(synced.formatted(.relative(presentation: .named)))")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(isConnected ? TapKeyTheme.emerald.opacity(0.55) : Color.primary.opacity(0.08), lineWidth: isConnected ? 1.5 : 1)
        )
    }
}
