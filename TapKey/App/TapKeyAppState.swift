import Foundation
import SwiftUI
import AppKit
import Combine

/// Central application coordinator connecting hardware managers, encrypted Vault, FIDO2 inspector,
/// clipboard auto-clear, global hotkey, Dock visibility policy, and UI toast feedback.
@MainActor
final class TapKeyAppState: ObservableObject {
    let oathManager = YubiKeyOATHManager()
    let vaultManager = VaultManager()
    let fido2Inspector = FIDO2Inspector()
    let clipboard = ClipboardService.shared
    let hotkeyService = GlobalHotkeyService.shared
    let loginItem = LoginItemService.shared

    @Published var selectedSection: SidebarSection = .authenticator
    @Published var dockVisibilityMode: DockVisibilityMode {
        didSet {
            UserDefaults.standard.set(dockVisibilityMode.rawValue, forKey: "tapkey.dockVisibilityMode")
            applyDockPolicy()
        }
    }
    @Published var toastMessage: String?
    @Published var toastIsError: Bool = false
    @Published var isMenuBarPopoverPresented: Bool = false
    @Published var isMainWindowOpen: Bool = true
    @Published var isSyncing: Bool = false
    @Published var syncProgress: Double = 0
    @Published var syncStatusText: String = ""

    private var cancellables = Set<AnyCancellable>()
    private var toastDismissTask: Task<Void, Never>?

    init() {
        let savedDock = UserDefaults.standard.string(forKey: "tapkey.dockVisibilityMode")
        self.dockVisibilityMode = savedDock.flatMap(DockVisibilityMode.init(rawValue:)) ?? .alwaysShow

        oathManager.onKeyDetected = { [weak self] detected in
            self?.vaultManager.registerOrUpdateKey(detected)
        }
        oathManager.passwordProvider = { deviceID in
            KeychainService.shared.loadKeySecret(kind: .oathPassword, keyIdentifier: deviceID)
        }

        // Forward nested ObservableObject changes so views stay reactive
        oathManager.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &cancellables)
        vaultManager.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &cancellables)
        clipboard.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &cancellables)
        hotkeyService.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &cancellables)
        loginItem.objectWillChange.sink { [weak self] _ in self?.objectWillChange.send() }.store(in: &cancellables)

        hotkeyService.onTrigger = { [weak self] in
            self?.toggleQuickAccess()
        }

        // Optional `--demo` CLI flag for clean privacy-safe screenshots / evaluation
        let args = CommandLine.arguments
        if args.contains("--demo") {
            vaultManager.isDemoSession = true
            vaultManager.populateDemoVaultIfEmpty()
            oathManager.demoModeEnabled = true
            if let idx = args.firstIndex(of: "--section"), idx + 1 < args.count,
               let sec = SidebarSection(rawValue: args[idx + 1]) {
                selectedSection = sec
            }
        } else if !oathManager.demoModeEnabled {
            // Clean up any leftover demo entries from previous sessions when starting in real hardware mode
            vaultManager.purgeDemoData()
        }

        applyDockPolicy()
    }

    // MARK: - Computed Summaries & Badges

    var connectedKeyDisplayTitle: String {
        guard let key = oathManager.connectedKey else {
            return "No Key Connected"
        }
        if let profile = vaultManager.profile(for: key.deviceIdentifier) {
            return "\(profile.customName) \(key.serialString)"
        }
        return "\(key.formFactor) \(key.serialString)"
    }

    var syncDiffItems: [SyncDiffItem] {
        guard vaultManager.isUnlocked else { return [] }
        return vaultManager.computeSyncDiff(hardwareEntries: oathManager.entries)
    }

    var unsyncedCount: Int {
        guard oathManager.connectedKey != nil, vaultManager.isUnlocked else { return 0 }
        return syncDiffItems.filter { $0.status == .missingOnKey }.count
    }

    var passkeyAuditRows: [PasskeyAuditRow] {
        vaultManager.computePasskeyAuditRows()
    }

    var passkeyDiscrepancyCount: Int {
        passkeyAuditRows.filter(\.hasDiscrepancy).count
    }

    // MARK: - Actions

    func showToast(_ message: String, isError: Bool = false) {
        toastDismissTask?.cancel()
        withAnimation(.spring(duration: 0.25)) {
            toastIsError = isError
            toastMessage = message
        }
        toastDismissTask = Task {
            try? await Task.sleep(nanoseconds: 2_600_000_000)
            guard !Task.isCancelled else { return }
            withAnimation(.easeOut(duration: 0.2)) {
                toastMessage = nil
            }
        }
    }

    func copyOrCalculateEntry(_ entry: OATHCodeEntry, closePopover: (() -> Void)? = nil) {
        if let code = entry.code, !entry.requireTouch, entry.type == .totp {
            clipboard.copyCode(code, label: entry.credentialID.displayIssuer)
            showToast("Copied \(entry.credentialID.displayIssuer)")
            if let closePopover {
                DispatchQueue.main.asyncAfter(deadline: .now() + 0.35) {
                    closePopover()
                }
            }
            return
        }

        Task {
            do {
                let code = try await oathManager.calculateSingle(entry: entry)
                clipboard.copyCode(code, label: entry.credentialID.displayIssuer)
                showToast("Copied \(entry.credentialID.displayIssuer)")
                if let closePopover {
                    try? await Task.sleep(nanoseconds: 350_000_000)
                    closePopover()
                }
            } catch {
                showToast(error.localizedDescription)
            }
        }
    }

    func addAccount(_ account: VaultAccount, writeToKey: Bool, saveToVault: Bool) async throws {
        if writeToKey && oathManager.connectedKey != nil {
            try await oathManager.putAccount(account)
        }
        if saveToVault {
            if !vaultManager.localVaultEnabled {
                try await vaultManager.enableLocalVaultAndUnlock()
            } else if !vaultManager.isUnlocked {
                try await vaultManager.unlockWithTouchID()
            }
            try vaultManager.upsertAccount(account)
        }
        showToast("Added \(account.issuer.isEmpty ? account.accountName : account.issuer)")
    }

    func deleteAccount(entry: OATHCodeEntry, removeFromVault: Bool) async throws {
        if oathManager.connectedKey != nil {
            try await oathManager.deleteAccount(credentialID: entry.credentialID)
        }
        if removeFromVault && vaultManager.isUnlocked {
            try vaultManager.removeAccount(normalizedKey: entry.credentialID.normalizedKey)
        }
        showToast("Deleted \(entry.credentialID.displayIssuer)")
    }

    /// Updates an existing OATH account's label and/or secret key safely:
    /// - Label-only changes use hardware `RENAME` (`INS = 0x06`, FW 5.3.1+), falling back to `PUT` + `DELETE` if secret is known.
    /// - Secret/parameter replacements write the new credential first (`PUT`) and only delete the old name if renamed.
    func updateAccount(
        originalEntry: OATHCodeEntry,
        originalVaultAccount: VaultAccount?,
        newIssuer: String,
        newAccountName: String,
        replacingSecret: Bool,
        newSecretBase32: String?,
        newType: OATHType,
        newAlgorithm: OATHAlgorithm,
        newDigits: Int,
        newPeriod: Int,
        newRequireTouch: Bool,
        saveToVault: Bool
    ) async throws {
        let oldID = originalEntry.credentialID
        let newID = OATHCredentialID(issuer: newIssuer, accountName: newAccountName, period: newPeriod)
        let nameChanged = (oldID.rawName != newID.rawName)

        if replacingSecret {
            guard let secretStr = newSecretBase32, Base32.decode(secretStr) != nil else {
                throw OTPAuthURIError.invalidSecret
            }
            let updated = VaultAccount(
                issuer: newIssuer,
                accountName: newAccountName,
                secretBase32: secretStr,
                type: newType,
                algorithm: newAlgorithm,
                digits: newDigits,
                period: newPeriod,
                requireTouch: newRequireTouch
            )

            if oathManager.connectedKey != nil {
                try await oathManager.putAccount(updated)
                if nameChanged {
                    try await oathManager.deleteAccount(credentialID: oldID)
                }
            }

            if saveToVault {
                if !vaultManager.localVaultEnabled {
                    try await vaultManager.enableLocalVaultAndUnlock()
                } else if !vaultManager.isUnlocked {
                    try await vaultManager.unlockWithTouchID()
                }
                if nameChanged {
                    try? vaultManager.removeAccount(normalizedKey: oldID.normalizedKey)
                }
                try vaultManager.upsertAccount(updated)
            } else if originalVaultAccount != nil && vaultManager.isUnlocked {
                // Keep Vault consistent if this account was previously in Vault
                if nameChanged {
                    try? vaultManager.removeAccount(normalizedKey: oldID.normalizedKey)
                }
                try vaultManager.upsertAccount(updated)
            }

            showToast("Updated \(newID.displayIssuer)")
            return
        }

        // Label-only rename (no secret replacement)
        if nameChanged && oathManager.connectedKey != nil {
            do {
                try await oathManager.renameAccount(oldID: oldID, newID: newID)
            } catch YKOATHError.statusWord(0x6D00) {
                // Firmware < 5.3.1 does not support INS 0x06 RENAME; fall back to PUT + DELETE if Vault has secret
                if let origVault = originalVaultAccount {
                    var renamed = origVault
                    renamed.issuer = newIssuer
                    renamed.accountName = newAccountName
                    renamed.period = newPeriod
                    try await oathManager.putAccount(renamed)
                    try await oathManager.deleteAccount(credentialID: oldID)
                } else {
                    throw YKOATHError.invalidResponse("This YubiKey firmware does not support in-place rename without re-entering the secret key.")
                }
            }
        }

        if let origVault = originalVaultAccount, vaultManager.isUnlocked {
            var renamed = origVault
            renamed.issuer = newIssuer
            renamed.accountName = newAccountName
            renamed.period = newPeriod
            if nameChanged {
                try? vaultManager.removeAccount(normalizedKey: oldID.normalizedKey)
            }
            try vaultManager.upsertAccount(renamed)
        }

        showToast("Renamed to \(newID.displayIssuer)")
    }

    func syncVaultToConnectedKey(pruneExtras: Bool) async {
        guard let key = oathManager.connectedKey else {
            showToast("Connect a YubiKey first")
            return
        }
        guard vaultManager.isUnlocked else {
            showToast("Unlock Vault first")
            return
        }

        let diff = syncDiffItems
        let toAdd = diff.compactMap { $0.status == .missingOnKey ? $0.vaultAccount : nil }
        let toDelete = pruneExtras ? diff.compactMap { $0.status == .onlyOnKey ? $0.hardwareEntry?.credentialID : nil } : []
        let total = toAdd.count + toDelete.count

        guard total > 0 else {
            vaultManager.markOATHSynced(serial: key.deviceIdentifier)
            showToast("Key is already up to date")
            return
        }

        isSyncing = true
        syncProgress = 0
        defer {
            isSyncing = false
            syncStatusText = ""
        }

        var completed = 0
        var failures = 0

        for acc in toAdd {
            syncStatusText = "Writing \(acc.issuer.isEmpty ? acc.accountName : acc.issuer)..."
            do {
                try await oathManager.putAccount(acc)
            } catch {
                failures += 1
            }
            completed += 1
            syncProgress = Double(completed) / Double(total)
        }

        for credID in toDelete {
            syncStatusText = "Removing \(credID.displayIssuer)..."
            do {
                try await oathManager.deleteAccount(credentialID: credID)
            } catch {
                failures += 1
            }
            completed += 1
            syncProgress = Double(completed) / Double(total)
        }

        vaultManager.markOATHSynced(serial: key.deviceIdentifier)
        if failures == 0 {
            showToast("Synced \(completed) account\(completed == 1 ? "" : "s") to \(key.serialString)")
        } else {
            showToast("Synced with \(failures) error\(failures == 1 ? "" : "s")")
        }
    }

    func enableDemoMode(_ enabled: Bool) {
        vaultManager.isDemoSession = enabled
        oathManager.demoModeEnabled = enabled
        if enabled {
            if !vaultManager.isUnlocked {
                try? vaultManager.unlockWithoutPrompt()
            }
            vaultManager.populateDemoVaultIfEmpty()
            showToast("Demo Mode enabled (2 simulated YubiKeys)")
        } else {
            vaultManager.purgeDemoData()
            oathManager.refreshConnectedKey()
            showToast("Demo Mode disabled & demo keys cleared")
        }
    }

    // MARK: - Window & Dock Policy

    func applyDockPolicy() {
        let shouldShowDock = (dockVisibilityMode == .alwaysShow) || isMainWindowOpen
        let policy: NSApplication.ActivationPolicy = shouldShowDock ? .regular : .accessory
        if NSApp.activationPolicy() != policy {
            NSApp.setActivationPolicy(policy)
        }
    }

    func toggleQuickAccess() {
        NSApp.activate(ignoringOtherApps: true)
        if let statusButton = findMenuBarStatusButton() {
            statusButton.performClick(nil)
        } else {
            isMenuBarPopoverPresented.toggle()
        }
    }

    private func findMenuBarStatusButton() -> NSStatusBarButton? {
        for window in NSApp.windows {
            if let button = findStatusButton(in: window.contentView) {
                return button
            }
        }
        return nil
    }

    private func findStatusButton(in view: NSView?) -> NSStatusBarButton? {
        guard let view else { return nil }
        if let btn = view as? NSStatusBarButton { return btn }
        for sub in view.subviews {
            if let found = findStatusButton(in: sub) { return found }
        }
        return nil
    }

    func openMainWindow(using openWindow: OpenWindowAction) {
        isMainWindowOpen = true
        applyDockPolicy()
        openWindow(id: "main")
        NSApp.activate(ignoringOtherApps: true)
    }
}
