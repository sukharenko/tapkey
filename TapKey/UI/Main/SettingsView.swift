import SwiftUI
import UniformTypeIdentifiers

struct SettingsView: View {
    @EnvironmentObject private var appState: TapKeyAppState

    @State private var isExportSheetPresented = false
    @State private var isImportSheetPresented = false
    @State private var backupPassphrase = ""
    @State private var backupPassphraseConfirm = ""
    @State private var importMerge = true
    @State private var importFileURL: URL?
    @State private var backupError: String?
    @State private var isWorkingBackup = false
    @State private var isRecordingHotkey = false
    @State private var isWipeVaultAlertPresented = false

    var body: some View {
        Form {
            // MARK: General & Hybrid Mode
            Section("General & Quick Access") {
                Picker("Dock Icon Visibility", selection: $appState.dockVisibilityMode) {
                    ForEach(DockVisibilityMode.allCases) { mode in
                        Text(mode.title).tag(mode)
                    }
                }

                Toggle("Launch TapKey at Login", isOn: Binding(
                    get: { appState.loginItem.isEnabled },
                    set: { appState.loginItem.setEnabled($0) }
                ))

                HStack {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Global Quick-Access Shortcut")
                        Text("Opens the Menu Bar authenticator from any app.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    HotkeyRecorderButton(
                        configuration: Binding(
                            get: { appState.hotkeyService.configuration },
                            set: { appState.hotkeyService.configuration = $0 }
                        ),
                        isRecording: $isRecordingHotkey
                    )
                }

                Picker("Auto-clear Clipboard", selection: Binding(
                    get: { appState.clipboard.autoClearSeconds },
                    set: { appState.clipboard.autoClearSeconds = $0 }
                )) {
                    Text("After 15 seconds").tag(15)
                    Text("After 30 seconds").tag(30)
                    Text("After 60 seconds").tag(60)
                    Text("Never").tag(0)
                }
            }

            // MARK: Local Encrypted Vault (Opt-In, No Cloud)
            Section("Local Encrypted Vault (Optional)") {
                Toggle(isOn: Binding(
                    get: { appState.vaultManager.localVaultEnabled },
                    set: { enabled in
                        if enabled {
                            Task {
                                do {
                                    try await appState.vaultManager.enableLocalVaultAndUnlock()
                                    appState.showToast("Local Encrypted Vault enabled")
                                } catch {
                                    appState.vaultManager.localVaultEnabled = false
                                    appState.showToast(error.localizedDescription, isError: true)
                                }
                            }
                        } else {
                            appState.vaultManager.localVaultEnabled = false
                            appState.showToast("Local Vault disabled")
                        }
                    }
                )) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text("Store encrypted OATH Vault locally")
                        Text("Optional. Required only for dual-YubiKey sync and .tapkey backups. Stored strictly on this Mac (AES-256-GCM + local Login Keychain), never in the cloud.")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }

                if appState.vaultManager.localVaultEnabled {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Vault Status")
                            Text(appState.vaultManager.vaultFileURL.path)
                                .font(.caption2.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        Spacer()
                        if appState.vaultManager.isUnlocked {
                            HStack(spacing: 8) {
                                Label("Unlocked (\(appState.vaultManager.accounts.count) accounts)", systemImage: "lock.open.fill")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(TapKeyTheme.emerald)
                                Button("Lock") {
                                    appState.vaultManager.lock()
                                }
                                .controlSize(.small)
                            }
                        } else {
                            Button("Unlock with Touch ID") {
                                Task {
                                    do {
                                        try await appState.vaultManager.unlockWithTouchID()
                                        appState.showToast("Vault unlocked")
                                    } catch {
                                        appState.showToast(error.localizedDescription, isError: true)
                                    }
                                }
                            }
                            .controlSize(.small)
                        }
                    }

                    Toggle("Require Touch ID / Password on launch", isOn: Binding(
                        get: { appState.vaultManager.requireTouchIDOnLaunch },
                        set: { appState.vaultManager.requireTouchIDOnLaunch = $0 }
                    ))
                }

                if appState.vaultManager.hasVaultFileOnDisk || appState.vaultManager.localVaultEnabled {
                    HStack {
                        VStack(alignment: .leading, spacing: 2) {
                            Text("Erase Local Vault")
                            Text("Permanently deletes vault.enc from this Mac and removes the master key from Keychain. Your YubiKeys are unaffected.")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        Button("Delete Local Data…", role: .destructive) {
                            isWipeVaultAlertPresented = true
                        }
                        .controlSize(.small)
                    }
                }
            }

            // MARK: Encrypted Backup (.tapkey)
            Section("Encrypted Backup (.tapkey)") {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Export or restore your full OATH Vault, registered key profiles, and Passkeys audit snapshots using Argon2id + AES-256-GCM.")
                        .font(.caption)
                        .foregroundStyle(.secondary)

                    TapKeyGlassGroup(spacing: 12) {
                        HStack(spacing: 12) {
                            Button {
                                backupPassphrase = ""
                                backupPassphraseConfirm = ""
                                backupError = nil
                                isExportSheetPresented = true
                            } label: {
                                Label("Export .tapkey Backup…", systemImage: "square.and.arrow.up")
                            }
                            .tapKeyGlassButton()
                            .disabled(!appState.vaultManager.isUnlocked)

                            Button {
                                chooseImportFile()
                            } label: {
                                Label("Import .tapkey Backup…", systemImage: "square.and.arrow.down")
                            }
                            .tapKeyGlassButton()
                            .disabled(!appState.vaultManager.isUnlocked)
                        }
                    }
                    .padding(.top, 4)
                }
            }

            // MARK: Hardware Preview / Demo Mode
            Section("Hardware & Diagnostics") {
                Toggle("Demo Mode (Simulate 2 YubiKey 5C NFC keys)", isOn: Binding(
                    get: { appState.oathManager.demoModeEnabled },
                    set: { appState.enableDemoMode($0) }
                ))

                HStack {
                    Text("Input Monitoring (FIDO2 HID)")
                    Spacer()
                    if appState.fido2Inspector.hasInputMonitoringPermission {
                        Label("Granted", systemImage: "checkmark.circle.fill")
                            .font(.caption.weight(.semibold))
                            .foregroundStyle(TapKeyTheme.emerald)
                    } else {
                        Button("Open Privacy Settings") {
                            appState.fido2Inspector.openInputMonitoringSettings()
                        }
                        .controlSize(.small)
                    }
                }
            }
        }
        .formStyle(.grouped)
        .navigationTitle("Settings")
        .sheet(isPresented: $isExportSheetPresented) {
            exportBackupSheet
        }
        .sheet(isPresented: $isImportSheetPresented) {
            importBackupSheet
        }
        .alert("Delete Local Encrypted Vault?", isPresented: $isWipeVaultAlertPresented) {
            Button("Delete Local Vault", role: .destructive) {
                appState.vaultManager.wipeLocalVault()
                appState.showToast("Local Vault deleted")
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            Text("This permanently deletes vault.enc on this Mac and its master key from Keychain. Secrets stored on your physical YubiKeys will not be touched.")
        }
    }

    // MARK: - Export Backup Sheet

    private var exportBackupSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Export Encrypted .tapkey Backup")
                .font(.title3.weight(.semibold))
            Text("Choose a strong passphrase. TapKey derives a 256-bit key via Argon2id (32 MiB, 3 iterations) and encrypts your Vault with AES-256-GCM.")
                .font(.callout)
                .foregroundStyle(.secondary)

            SecureField("Backup Passphrase (min 8 chars)", text: $backupPassphrase)
                .textFieldStyle(.roundedBorder)
            SecureField("Confirm Passphrase", text: $backupPassphraseConfirm)
                .textFieldStyle(.roundedBorder)

            if let backupError {
                Text(backupError)
                    .font(.caption)
                    .foregroundStyle(TapKeyTheme.coral)
            }

            HStack {
                Spacer()
                Button("Cancel") { isExportSheetPresented = false }
                    .tapKeyGlassButton()
                Button {
                    performExport()
                } label: {
                    if isWorkingBackup {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Export File…")
                    }
                }
                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                .disabled(isWorkingBackup || backupPassphrase.count < 8 || backupPassphrase != backupPassphraseConfirm)
            }
        }
        .padding(24)
        .frame(width: 420)
    }

    private func performExport() {
        let panel = NSSavePanel()
        panel.nameFieldStringValue = "TapKey-Backup-\(Date().formatted(.iso8601.year().month().day())).tapkey"
        panel.allowedContentTypes = [UTType(filenameExtension: "tapkey") ?? .data]

        guard panel.runModal() == .OK, let destination = panel.url else { return }

        isWorkingBackup = true
        backupError = nil
        let pass = backupPassphrase

        Task {
            defer { isWorkingBackup = false }
            do {
                let archiveData = try appState.vaultManager.exportBackupData(passphrase: pass)
                try archiveData.write(to: destination, options: [.atomic])
                isExportSheetPresented = false
                appState.showToast("Exported encrypted backup")
            } catch {
                backupError = error.localizedDescription
            }
        }
    }

    // MARK: - Import Backup Sheet

    private func chooseImportFile() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [UTType(filenameExtension: "tapkey") ?? .data, .json]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            importFileURL = url
            backupPassphrase = ""
            backupError = nil
            isImportSheetPresented = true
        }
    }

    private var importBackupSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Restore .tapkey Backup")
                .font(.title3.weight(.semibold))
            if let url = importFileURL {
                Text(url.lastPathComponent)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
            }

            SecureField("Backup Passphrase", text: $backupPassphrase)
                .textFieldStyle(.roundedBorder)

            Toggle("Merge with existing Vault accounts (keep current accounts)", isOn: $importMerge)
                .font(.callout)

            if let backupError {
                Text(backupError)
                    .font(.caption)
                    .foregroundStyle(TapKeyTheme.coral)
            }

            HStack {
                Spacer()
                Button("Cancel") { isImportSheetPresented = false }
                    .tapKeyGlassButton()
                Button {
                    performImport()
                } label: {
                    if isWorkingBackup {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Decrypt & Restore")
                    }
                }
                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                .disabled(isWorkingBackup || backupPassphrase.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 420)
    }

    private func performImport() {
        guard let url = importFileURL else { return }
        isWorkingBackup = true
        backupError = nil

        Task {
            defer { isWorkingBackup = false }
            do {
                let data = try Data(contentsOf: url)
                let count = try appState.vaultManager.importBackupData(data, passphrase: backupPassphrase, merge: importMerge)
                isImportSheetPresented = false
                appState.showToast("Restored \(count) Vault account\(count == 1 ? "" : "s")")
            } catch {
                backupError = error.localizedDescription
            }
        }
    }
}

// MARK: - Interactive Hotkey Recorder

private struct HotkeyRecorderButton: View {
    @Binding var configuration: HotkeyConfiguration
    @Binding var isRecording: Bool
    @State private var monitor: Any?

    var body: some View {
        Button {
            if isRecording {
                stopRecording()
            } else {
                startRecording()
            }
        } label: {
            Text(isRecording ? "Press shortcut…" : configuration.displayString)
                .font(.system(.callout, design: .monospaced).weight(.semibold))
                .frame(minWidth: 110)
        }
        .tapKeyGlassButton(shape: .roundedRectangle(radius: 8))
        .onDisappear {
            stopRecording()
        }
    }

    private func startRecording() {
        isRecording = true
        monitor = NSEvent.addLocalMonitorForEvents(matching: .keyDown) { event in
            if event.keyCode == 53 { // Esc cancels
                stopRecording()
                return nil
            }
            let flags = event.modifierFlags.intersection(.deviceIndependentFlagsMask)
            var carbonMods: UInt32 = 0
            if flags.contains(.command) { carbonMods |= 0x0100 }
            if flags.contains(.shift)   { carbonMods |= 0x0200 }
            if flags.contains(.option)  { carbonMods |= 0x0800 }
            if flags.contains(.control) { carbonMods |= 0x1000 }

            guard carbonMods != 0 else { return nil }
            configuration = HotkeyConfiguration(keyCode: UInt32(event.keyCode), modifiers: carbonMods)
            stopRecording()
            return nil
        }
    }

    private func stopRecording() {
        isRecording = false
        if let m = monitor {
            NSEvent.removeMonitor(m)
            monitor = nil
        }
    }
}
