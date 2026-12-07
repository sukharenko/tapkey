import SwiftUI

struct PasskeysAuditView: View {
    @EnvironmentObject private var appState: TapKeyAppState

    @State private var searchText = ""
    @State private var showDiscrepanciesOnly = false
    @State private var isPINPromptPresented = false
    @State private var pinInput = ""
    @State private var savePINInKeychain = true
    @State private var isScanningFIDO = false
    @State private var scanError: String?
    @State private var needsInputMonitoringFallback = false
    @State private var profilePendingDelete: KeyProfile?

    private var registeredKeys: [KeyProfile] {
        appState.vaultManager.keyProfiles
    }

    private var filteredRows: [PasskeyAuditRow] {
        var rows = appState.passkeyAuditRows
        if showDiscrepanciesOnly {
            rows = rows.filter(\.hasDiscrepancy)
        }
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        if !q.isEmpty {
            rows = rows.filter {
                $0.rpID.localizedCaseInsensitiveContains(q)
                    || $0.rpName.localizedCaseInsensitiveContains(q)
                    || $0.displayUser.localizedCaseInsensitiveContains(q)
            }
        }
        return rows
    }

    var body: some View {
        Group {
            if needsInputMonitoringFallback && !appState.oathManager.demoModeEnabled && appState.passkeyAuditRows.isEmpty {
                inputMonitoringOnboarding
            } else {
                auditContent
            }
        }
        .frame(minWidth: 0, maxWidth: .infinity, maxHeight: .infinity)
        .navigationTitle("Passkeys Audit")
        .searchable(text: $searchText, placement: .toolbar, prompt: "Search RP ID or account")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Toggle(isOn: $showDiscrepanciesOnly) {
                    Label("Discrepancies Only", systemImage: "exclamationmark.triangle")
                }
                .toggleStyle(.button)
            }

            ToolbarItem(placement: .automatic) {
                Button {
                    triggerPasskeyScan()
                } label: {
                    if isScanningFIDO {
                        ProgressView().controlSize(.small)
                    } else {
                        Label("Scan Passkeys", systemImage: "person.badge.key.fill")
                    }
                }
                .disabled(isScanningFIDO)
            }
        }
        .sheet(isPresented: $isPINPromptPresented) {
            fido2PINSheet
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
                Text("Remove \"\(target.customName)\" (#\(target.serial)) and its cached Passkeys snapshot from TapKey?")
            }
        }
    }

    // MARK: - Input Monitoring Onboarding

    private var inputMonitoringOnboarding: some View {
        VStack(spacing: 18) {
            ZStack {
                Circle()
                    .fill(TapKeyTheme.cyan.opacity(0.14))
                    .frame(width: 84, height: 84)
                Image(systemName: "lock.shield.fill")
                    .font(.system(size: 36))
                    .foregroundStyle(TapKeyTheme.cyan)
            }

            VStack(spacing: 8) {
                Text("USB HID Access Blocked")
                    .font(.title2.weight(.semibold))
                Text("macOS denied USB HID access to your YubiKey's FIDO2 interface. Enable TapKey in Privacy & Security → Input Monitoring, then relaunch TapKey (if rebuilt locally, remove and re-add TapKey in the list).")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 460)
            }

            TapKeyGlassGroup(spacing: 12) {
                HStack(spacing: 12) {
                    Button {
                        appState.fido2Inspector.requestInputMonitoringPermission()
                        appState.fido2Inspector.openInputMonitoringSettings()
                    } label: {
                        Label("Open Input Monitoring Settings", systemImage: "gearshape")
                    }
                    .tapKeyProminentGlassButton(tint: TapKeyTheme.cyan)

                    Button("Try Scanning Again") {
                        needsInputMonitoringFallback = false
                        triggerPasskeyScan()
                    }
                    .tapKeyGlassButton()
                }
            }

            Button("Preview Audit Table with Demo Data") {
                appState.enableDemoMode(true)
            }
            .buttonStyle(.link)
            .font(.caption)
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }

    // MARK: - Main Passkeys Audit Table

    private var auditContent: some View {
        GeometryReader { geo in
            let innerWidth = max(320, geo.size.width - 40)
            ScrollView {
                VStack(alignment: .leading, spacing: 18) {
                    if needsInputMonitoringFallback && !appState.oathManager.demoModeEnabled {
                        HStack(spacing: 12) {
                            Image(systemName: "exclamationmark.shield.fill")
                                .foregroundStyle(TapKeyTheme.amber)
                            Text("macOS blocked USB HID access. Enable TapKey in Input Monitoring (remove & re-add if rebuilt), then relaunch.")
                                .font(.caption)
                                .fixedSize(horizontal: false, vertical: true)
                            Spacer(minLength: 8)
                            Button("Open Settings") {
                                appState.fido2Inspector.openInputMonitoringSettings()
                            }
                            .controlSize(.small)
                            .fixedSize()
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(TapKeyTheme.amber.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }

                    // Snapshot Cards per Registered Key
                    if !registeredKeys.isEmpty {
                        LazyVGrid(columns: [GridItem(.adaptive(minimum: 220), spacing: 12)], spacing: 12) {
                            ForEach(registeredKeys) { profile in
                                let snap = appState.vaultManager.passkeySnapshots[profile.serial]
                                VStack(alignment: .leading, spacing: 6) {
                                    HStack(spacing: 6) {
                                        Text(profile.customName)
                                            .font(.headline)
                                            .lineLimit(1)
                                        Spacer(minLength: 4)
                                        Text("#\(profile.serial)")
                                            .font(.caption.monospaced())
                                            .foregroundStyle(.secondary)
                                            .lineLimit(1)
                                        Button(role: .destructive) {
                                            profilePendingDelete = profile
                                        } label: {
                                            Image(systemName: "trash")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        .buttonStyle(.borderless)
                                        .help("Remove key profile")
                                    }
                                    if let snap {
                                        HStack(spacing: 8) {
                                            Text("\(snap.existingCount) Passkeys")
                                                .font(.callout.weight(.semibold))
                                                .foregroundStyle(TapKeyTheme.emerald)
                                            Text("• \(snap.remainingSlots) free")
                                                .font(.caption)
                                                .foregroundStyle(.secondary)
                                        }
                                        Text("Scanned \(snap.scannedAt.formatted(.relative(presentation: .named)))")
                                            .font(.caption2)
                                            .foregroundStyle(.secondary)
                                    } else {
                                        Text("Not scanned yet")
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                }
                                .padding(14)
                                .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                                .overlay(
                                    RoundedRectangle(cornerRadius: 14, style: .continuous)
                                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
                                )
                            }
                        }
                    }

                    // Discrepancy Banner
                    let diffs = appState.passkeyDiscrepancyCount
                    if diffs > 0 {
                        HStack(spacing: 12) {
                            Image(systemName: "exclamationmark.triangle.fill")
                                .font(.title3)
                                .foregroundStyle(TapKeyTheme.coral)
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(diffs) Passkey Discrepanc\(diffs == 1 ? "y" : "ies") Detected")
                                    .font(.callout.weight(.semibold))
                                Text("Some Discoverable Credentials exist on one YubiKey but are missing on your backup key. Register them on both keys to prevent lockout.")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                            Spacer(minLength: 0)
                        }
                        .padding(14)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(TapKeyTheme.coral.opacity(0.11), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .overlay(
                            RoundedRectangle(cornerRadius: 14, style: .continuous)
                                .strokeBorder(TapKeyTheme.coral.opacity(0.32), lineWidth: 1)
                        )
                    }

                    // Comparison Matrix
                    if filteredRows.isEmpty {
                        VStack(spacing: 14) {
                            Image(systemName: "person.badge.key")
                                .font(.system(size: 36, weight: .light))
                                .foregroundStyle(TapKeyTheme.emerald)
                            Text(showDiscrepanciesOnly ? "All Passkeys Match Across Keys" : "Ready to Scan Passkeys")
                                .font(.headline)
                            Text(showDiscrepanciesOnly
                                 ? "Every scanned Passkey is present on all registered YubiKeys."
                                 : "Connect a YubiKey and scan its FIDO2 Resident Keys via libfido2 to audit Passkeys across your Primary and Backup keys.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .multilineTextAlignment(.center)
                                .frame(maxWidth: 420)
                            if !showDiscrepanciesOnly {
                                Button {
                                    triggerPasskeyScan()
                                } label: {
                                    Label("Scan Passkeys Now", systemImage: "person.badge.key.fill")
                                }
                                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                                .disabled(isScanningFIDO)
                            }
                        }
                        .frame(maxWidth: .infinity)
                        .padding(36)
                        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                    } else {
                        passkeyMatrixTable(availableWidth: innerWidth)
                    }
                }
                .frame(width: innerWidth, alignment: .leading)
                .padding(20)
            }
        }
    }

    private func passkeyMatrixTable(availableWidth: CGFloat) -> some View {
        let keySerials = filteredRows.first?.registeredKeySerials ?? []
        let keyColWidth: CGFloat = 92
        let auditColWidth: CGFloat = 148
        let minTableWidth = 145 + 135 + CGFloat(keySerials.count) * keyColWidth + auditColWidth + 28
        let effectiveTableWidth = max(availableWidth, minTableWidth)

        return ScrollView(.horizontal, showsIndicators: minTableWidth > availableWidth) {
            VStack(spacing: 0) {
                HStack(spacing: 8) {
                    Text("Service (RP ID)")
                        .frame(minWidth: 135, maxWidth: .infinity, alignment: .leading)
                    Text("Account (User)")
                        .frame(minWidth: 120, maxWidth: .infinity, alignment: .leading)
                    ForEach(keySerials, id: \.self) { serial in
                        let name = appState.vaultManager.profile(for: serial)?.customName ?? "#\(serial)"
                        Text(name)
                            .lineLimit(1)
                            .truncationMode(.tail)
                            .frame(width: keyColWidth, alignment: .center)
                    }
                    Text("Audit")
                        .frame(width: auditColWidth, alignment: .trailing)
                }
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
                .padding(.horizontal, 14)
                .padding(.vertical, 10)
                .background(Color.primary.opacity(0.04))

                Divider()

                ForEach(filteredRows) { row in
                    HStack(spacing: 8) {
                        HStack(spacing: 9) {
                            ServiceAvatarBadge(title: row.rpName, size: 28)
                            VStack(alignment: .leading, spacing: 1) {
                                Text(row.rpName)
                                    .font(.callout.weight(.medium))
                                    .lineLimit(1)
                                Text(row.rpID)
                                    .font(.caption2.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        .frame(minWidth: 135, maxWidth: .infinity, alignment: .leading)

                        Text(row.displayUser)
                            .font(.callout)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                            .frame(minWidth: 120, maxWidth: .infinity, alignment: .leading)

                        ForEach(keySerials, id: \.self) { serial in
                            let present = row.presenceByKeySerial[serial] != nil
                            Image(systemName: present ? "checkmark.circle.fill" : "xmark.circle.fill")
                                .foregroundStyle(present ? TapKeyTheme.emerald : TapKeyTheme.coral)
                                .frame(width: keyColWidth, alignment: .center)
                        }

                        auditBadge(for: row)
                            .frame(width: auditColWidth, alignment: .trailing)
                    }
                    .padding(.horizontal, 14)
                    .padding(.vertical, 10)
                    .background(row.hasDiscrepancy ? TapKeyTheme.coral.opacity(0.04) : Color.clear)

                    if row.id != filteredRows.last?.id {
                        Divider().padding(.leading, 50)
                    }
                }
            }
            .frame(width: effectiveTableWidth)
        }
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .clipShape(RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 14, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    @ViewBuilder
    private func auditBadge(for row: PasskeyAuditRow) -> some View {
        if row.hasDiscrepancy, let missingSerial = row.missingKeySerials.first {
            let keyName = appState.vaultManager.profile(for: missingSerial)?.customName ?? "Backup Key"
            Text("Missing on \(keyName)")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(.white)
                .lineLimit(1)
                .truncationMode(.tail)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(TapKeyTheme.coral, in: Capsule())
        } else {
            Text("Redundant")
                .font(.caption2.weight(.semibold))
                .foregroundStyle(TapKeyTheme.emerald)
                .padding(.horizontal, 8)
                .padding(.vertical, 4)
                .background(TapKeyTheme.emerald.opacity(0.14), in: Capsule())
        }
    }

    // MARK: - FIDO2 PIN Prompt Sheet

    private var fido2PINSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Enter FIDO2 PIN")
                .font(.title3.weight(.semibold))
            Text("Your FIDO2 PIN is used locally with libfido2 to list Discoverable Credentials on \(appState.connectedKeyDisplayTitle). Private keys never leave your YubiKey.")
                .font(.callout)
                .foregroundStyle(.secondary)

            SecureField("FIDO2 PIN", text: $pinInput)
                .textFieldStyle(.roundedBorder)

            Toggle("Save PIN in Keychain (protected by Touch ID)", isOn: $savePINInKeychain)
                .font(.callout)

            if let scanError {
                Text(scanError)
                    .font(.caption)
                    .foregroundStyle(TapKeyTheme.coral)
            }

            HStack {
                Spacer()
                Button("Cancel") { isPINPromptPresented = false }
                    .tapKeyGlassButton()
                Button {
                    performLiveFIDO2Scan(pin: pinInput)
                } label: {
                    if isScanningFIDO {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Scan Passkeys")
                    }
                }
                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                .disabled(pinInput.isEmpty || isScanningFIDO)
            }
        }
        .padding(24)
        .frame(width: 410)
    }

    // MARK: - Scan Flow

    private func triggerPasskeyScan() {
        if appState.oathManager.demoModeEnabled {
            let demo = FIDO2Inspector.makeDemoSnapshots()
            appState.vaultManager.savePasskeySnapshot(demo.primary)
            appState.vaultManager.savePasskeySnapshot(demo.backup)
            appState.showToast("Refreshed Passkey audit snapshots")
            return
        }

        let keySerial = appState.oathManager.connectedKey?.deviceIdentifier ?? "unknown"
        if let cachedPIN = KeychainService.shared.loadKeySecret(kind: .fido2PIN, keyIdentifier: keySerial) {
            Task {
                do {
                    try await KeychainService.shared.authenticateUser(reason: "Use cached FIDO2 PIN to scan Passkeys")
                    performLiveFIDO2Scan(pin: cachedPIN)
                } catch {
                    scanError = nil
                    pinInput = ""
                    isPINPromptPresented = true
                }
            }
        } else {
            scanError = nil
            pinInput = ""
            isPINPromptPresented = true
        }
    }

    private func performLiveFIDO2Scan(pin: String) {
        let serial = appState.oathManager.connectedKey?.deviceIdentifier ?? "fido-key"
        isScanningFIDO = true
        scanError = nil

        Task {
            defer { isScanningFIDO = false }
            do {
                let snapshot = try await appState.fido2Inspector.scanPasskeys(pin: pin, keySerial: serial)
                needsInputMonitoringFallback = false
                if savePINInKeychain {
                    try? KeychainService.shared.saveKeySecret(pin, kind: .fido2PIN, keyIdentifier: serial)
                }
                appState.vaultManager.savePasskeySnapshot(snapshot)
                isPINPromptPresented = false
                appState.showToast("Scanned \(snapshot.existingCount) Passkeys from #\(serial)")
            } catch FIDO2Error.inputMonitoringDenied {
                isPINPromptPresented = false
                needsInputMonitoringFallback = true
                appState.showToast("USB HID access denied — check Input Monitoring", isError: true)
            } catch {
                scanError = error.localizedDescription
            }
        }
    }
}
