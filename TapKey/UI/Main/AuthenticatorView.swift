import SwiftUI
import UniformTypeIdentifiers

struct AuthenticatorView: View {
    @EnvironmentObject private var appState: TapKeyAppState

    @State private var searchText = ""
    @State private var isAddSheetPresented = false
    @State private var isUnlockOATHSheetPresented = false
    @State private var oauthPasswordInput = ""
    @State private var saveOATHPasswordToKeychain = true
    @State private var unlockError: String?
    @State private var prefilledAccount: VaultAccount?
    @State private var entryBeingEdited: OATHCodeEntry?
    @State private var entryPendingDelete: OATHCodeEntry?
    @State private var deleteAlsoFromVault = true
    @State private var isCapturingQR = false

    private var filteredEntries: [OATHCodeEntry] {
        let q = searchText.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !q.isEmpty else { return appState.oathManager.entries }
        return appState.oathManager.entries.filter { entry in
            entry.credentialID.displayIssuer.localizedCaseInsensitiveContains(q)
                || entry.credentialID.displayAccount.localizedCaseInsensitiveContains(q)
        }
    }

    private let columns = [
        GridItem(.adaptive(minimum: 270, maximum: 380), spacing: 14)
    ]

    var body: some View {
        Group {
            if appState.oathManager.connectedKey == nil {
                disconnectedHero
            } else if appState.oathManager.needsOATHPassword {
                passwordLockedHero
            } else if appState.oathManager.entries.isEmpty {
                emptyKeyHero
            } else {
                liveCodesGrid
            }
        }
        .navigationTitle("Authenticator")
        .searchable(text: $searchText, placement: .toolbar, prompt: "Filter accounts")
        .toolbar {
            ToolbarItem(placement: .automatic) {
                Button {
                    startScreenQRScan()
                } label: {
                    Label("Scan QR", systemImage: "qrcode.viewfinder")
                }
                .disabled(isCapturingQR)
                .help("Capture a QR code directly from your screen")
            }

            ToolbarItem(placement: .automatic) {
                Button {
                    prefilledAccount = nil
                    isAddSheetPresented = true
                } label: {
                    Label("Add Account", systemImage: "plus")
                }
                .keyboardShortcut("n", modifiers: .command)
            }

            ToolbarItem(placement: .automatic) {
                Button {
                    appState.oathManager.refreshConnectedKey()
                } label: {
                    Label("Refresh", systemImage: "arrow.clockwise")
                }
                .keyboardShortcut("r", modifiers: .command)
            }
        }
        .sheet(isPresented: $isAddSheetPresented) {
            AddOATHAccountSheet(initialAccount: prefilledAccount)
                .environmentObject(appState)
        }
        .sheet(item: $entryBeingEdited) { entry in
            EditOATHAccountSheet(entry: entry)
                .environmentObject(appState)
        }
        .sheet(isPresented: $isUnlockOATHSheetPresented) {
            unlockOATHPasswordSheet
        }
        .alert("Delete Account?", isPresented: Binding(
            get: { entryPendingDelete != nil },
            set: { if !$0 { entryPendingDelete = nil } }
        )) {
            Button("Delete from Key & Vault", role: .destructive) {
                if let target = entryPendingDelete {
                    Task { try? await appState.deleteAccount(entry: target, removeFromVault: true) }
                }
            }
            Button("Delete from Key Only", role: .destructive) {
                if let target = entryPendingDelete {
                    Task { try? await appState.deleteAccount(entry: target, removeFromVault: false) }
                }
            }
            Button("Cancel", role: .cancel) {}
        } message: {
            if let target = entryPendingDelete {
                Text("Remove \(target.credentialID.displayIssuer) (\(target.credentialID.displayAccount)) from your connected YubiKey?")
            }
        }
    }

    // MARK: - Live OATH Cards (Semantic surfaces inside ScrollView — no glass inside scroll!)

    private var liveCodesGrid: some View {
        TimelineView(.periodic(from: .now, by: 0.25)) { context in
            ScrollView {
                LazyVGrid(columns: columns, spacing: 14) {
                    ForEach(filteredEntries) { entry in
                        OATHAccountCard(
                            entry: entry,
                            now: context.date,
                            isAwaitingTouch: appState.oathManager.isAwaitingTouchForID == entry.id,
                            isInVault: appState.vaultManager.accounts.contains(where: { $0.normalizedKey == entry.id }),
                            onCopy: {
                                appState.copyOrCalculateEntry(entry)
                            },
                            onEdit: {
                                entryBeingEdited = entry
                            },
                            onDelete: {
                                entryPendingDelete = entry
                            }
                        )
                    }
                }
                .padding(20)
            }
        }
    }

    // MARK: - Empty / Disconnected / Locked Heroes

    private var disconnectedHero: some View {
        VStack(spacing: 18) {
            ZStack {
                Circle()
                    .fill(TapKeyTheme.emerald.opacity(0.12))
                    .frame(width: 82, height: 82)
                Image(systemName: "key.viewfinder")
                    .font(.system(size: 36, weight: .light))
                    .foregroundStyle(TapKeyTheme.emerald)
            }

            VStack(spacing: 6) {
                Text("Connect Your YubiKey")
                    .font(.title2.weight(.semibold))
                Text("Insert a YubiKey 5 via USB to display hardware-backed OATH TOTP/HOTP codes automatically.")
                    .font(.callout)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 400)
            }

            if let err = appState.oathManager.lastError {
                Text(err)
                    .font(.caption)
                    .foregroundStyle(TapKeyTheme.coral)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 420)
            }

            TapKeyGlassGroup(spacing: 14) {
                HStack(spacing: 12) {
                    Button {
                        appState.oathManager.refreshConnectedKey()
                    } label: {
                        Label("Scan USB Slots", systemImage: "arrow.clockwise")
                    }
                    .tapKeyGlassButton()

                    Button {
                        appState.enableDemoMode(true)
                    } label: {
                        Label("Try Demo Mode", systemImage: "sparkles")
                    }
                    .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                }
            }
            .padding(.top, 4)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .padding(32)
    }

    private var passwordLockedHero: some View {
        VStack(spacing: 16) {
            Image(systemName: "lock.shield.fill")
                .font(.system(size: 42))
                .foregroundStyle(TapKeyTheme.amber)
            Text("YubiKey OATH Applet Locked")
                .font(.title2.weight(.semibold))
            Text("Enter your YubiKey OATH password to calculate codes on \(appState.connectedKeyDisplayTitle).")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 380)
            Button("Unlock YubiKey") {
                unlockError = nil
                oauthPasswordInput = ""
                isUnlockOATHSheetPresented = true
            }
            .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    private var emptyKeyHero: some View {
        VStack(spacing: 16) {
            Image(systemName: "qrcode.viewfinder")
                .font(.system(size: 40, weight: .light))
                .foregroundStyle(.secondary)
            Text("No OATH Accounts on Key")
                .font(.title3.weight(.semibold))
            Text("Scan a QR code from your screen or add an otpauth:// secret to get started.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .frame(maxWidth: 380)
            TapKeyGlassGroup(spacing: 12) {
                HStack(spacing: 12) {
                    Button {
                        startScreenQRScan()
                    } label: {
                        Label("Scan QR on Screen", systemImage: "qrcode.viewfinder")
                    }
                    .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)

                    Button {
                        prefilledAccount = nil
                        isAddSheetPresented = true
                    } label: {
                        Label("Add Manually", systemImage: "plus")
                    }
                    .tapKeyGlassButton()
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }

    // MARK: - OATH Unlock Sheet

    private var unlockOATHPasswordSheet: some View {
        VStack(alignment: .leading, spacing: 16) {
            Text("Unlock YubiKey OATH")
                .font(.title3.weight(.semibold))
            Text("Enter the OATH password for \(appState.connectedKeyDisplayTitle).")
                .font(.callout)
                .foregroundStyle(.secondary)

            SecureField("OATH Password", text: $oauthPasswordInput)
                .textFieldStyle(.roundedBorder)

            Toggle("Remember password in macOS Keychain", isOn: $saveOATHPasswordToKeychain)
                .font(.callout)

            if let unlockError {
                Text(unlockError)
                    .font(.caption)
                    .foregroundStyle(TapKeyTheme.coral)
            }

            HStack {
                Spacer()
                Button("Cancel") {
                    isUnlockOATHSheetPresented = false
                }
                .tapKeyGlassButton()
                Button("Unlock") {
                    Task {
                        do {
                            try await appState.oathManager.unlockOATH(password: oauthPasswordInput)
                            if saveOATHPasswordToKeychain, let key = appState.oathManager.connectedKey {
                                try? KeychainService.shared.saveKeySecret(
                                    oauthPasswordInput,
                                    kind: .oathPassword,
                                    keyIdentifier: key.deviceIdentifier
                                )
                            }
                            isUnlockOATHSheetPresented = false
                            appState.showToast("YubiKey unlocked")
                        } catch {
                            unlockError = error.localizedDescription
                        }
                    }
                }
                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                .disabled(oauthPasswordInput.isEmpty)
            }
        }
        .padding(24)
        .frame(width: 390)
    }

    // MARK: - Screen QR Scan

    private func startScreenQRScan() {
        isCapturingQR = true
        Task {
            defer { isCapturingQR = false }
            do {
                let parsed = try await QRScreenScanner.shared.scanQRFromScreen()
                prefilledAccount = parsed
                isAddSheetPresented = true
            } catch QRScannerError.cancelled {
                // Silent cancel
            } catch {
                appState.showToast(error.localizedDescription)
            }
        }
    }
}

// MARK: - Individual OATH Account Card

private struct OATHAccountCard: View {
    let entry: OATHCodeEntry
    let now: Date
    let isAwaitingTouch: Bool
    let isInVault: Bool
    let onCopy: () -> Void
    let onEdit: () -> Void
    let onDelete: () -> Void

    @State private var isHovering = false

    var body: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 10) {
                ServiceAvatarBadge(title: entry.credentialID.displayIssuer, size: 36)

                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 5) {
                        Text(entry.credentialID.displayIssuer)
                            .font(.headline)
                            .lineLimit(1)
                        if isInVault {
                            Image(systemName: "checkmark.shield.fill")
                                .font(.caption2)
                                .foregroundStyle(TapKeyTheme.emerald)
                                .help("Backed up in Encrypted Vault")
                        }
                    }
                    if !entry.credentialID.displayAccount.isEmpty {
                        Text(entry.credentialID.displayAccount)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }

                Spacer(minLength: 4)

                Menu {
                    Button {
                        onCopy()
                    } label: {
                        Label(entry.requireTouch ? "Calculate & Copy" : "Copy Code", systemImage: "doc.on.doc")
                    }
                    Button {
                        onEdit()
                    } label: {
                        Label("Edit / View Secret…", systemImage: "pencil")
                    }
                    Divider()
                    Button(role: .destructive) {
                        onDelete()
                    } label: {
                        Label("Delete Account…", systemImage: "trash")
                    }
                } label: {
                    Image(systemName: "ellipsis")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(.secondary)
                        .frame(width: 26, height: 26)
                        .contentShape(Rectangle())
                }
                .menuStyle(.borderlessButton)
                .menuIndicator(.hidden)
                .fixedSize()
            }

            HStack(alignment: .center) {
                if isAwaitingTouch {
                    HStack(spacing: 8) {
                        Image(systemName: "touchid")
                            .font(.title2)
                            .symbolEffect(.pulse)
                            .foregroundStyle(TapKeyTheme.amber)
                        Text("Touch your YubiKey…")
                            .font(.callout.weight(.semibold))
                            .foregroundStyle(TapKeyTheme.amber)
                    }
                } else {
                    Text(entry.formattedCode)
                        .font(.system(size: 26, weight: .semibold, design: .monospaced))
                        .monospacedDigit()
                        .foregroundStyle(entry.code == nil ? .secondary : .primary)
                        .contentTransition(.numericText())
                }

                Spacer()

                if entry.requireTouch && entry.code == nil {
                    HStack(spacing: 4) {
                        Image(systemName: "hand.tap.fill")
                        Text("Touch")
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(TapKeyTheme.amber)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 5)
                    .background(TapKeyTheme.amber.opacity(0.14), in: Capsule())
                } else if entry.type == .hotp {
                    Text("HOTP")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(TapKeyTheme.cyan)
                        .padding(.horizontal, 9)
                        .padding(.vertical, 5)
                        .background(TapKeyTheme.cyan.opacity(0.14), in: Capsule())
                } else {
                    CircularCountdownRing(
                        progress: entry.progress(at: now),
                        remainingSeconds: Int(ceil(entry.remainingSeconds(at: now))),
                        size: 30,
                        showSecondsText: true
                    )
                }
            }
        }
        .padding(16)
        .background(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .fill(Color(nsColor: .controlBackgroundColor))
        )
        .overlay(
            RoundedRectangle(cornerRadius: 16, style: .continuous)
                .strokeBorder(isHovering ? Color.accentColor.opacity(0.45) : Color.primary.opacity(0.08), lineWidth: 1)
        )
        .onHover { hovering in
            withAnimation(.easeInOut(duration: 0.14)) {
                isHovering = hovering
            }
        }
        .onTapGesture {
            onCopy()
        }
        .contextMenu {
            Button {
                onCopy()
            } label: {
                Label(entry.requireTouch ? "Calculate & Copy" : "Copy Code", systemImage: "doc.on.doc")
            }
            Button {
                onEdit()
            } label: {
                Label("Edit / View Secret…", systemImage: "pencil")
            }
            Divider()
            Button(role: .destructive) {
                onDelete()
            } label: {
                Label("Delete Account…", systemImage: "trash")
            }
        }
        .help(entry.requireTouch ? "Click and touch YubiKey to calculate & copy" : "Click to copy code")
    }
}

// MARK: - Add OATH Account Sheet (QR Screen / Image File / URI / Manual)

struct AddOATHAccountSheet: View {
    @EnvironmentObject private var appState: TapKeyAppState
    @Environment(\.dismiss) private var dismiss

    let initialAccount: VaultAccount?

    @State private var issuer = ""
    @State private var accountName = ""
    @State private var secretBase32 = ""
    @State private var otpAuthURIInput = ""
    @State private var type: OATHType = .totp
    @State private var algorithm: OATHAlgorithm = .sha1
    @State private var digits = 6
    @State private var period = 30
    @State private var requireTouch = false
    @State private var writeToConnectedKey = true
    @State private var saveToVault = false
    @State private var errorMessage: String?
    @State private var isSaving = false

    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            HStack {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Add OATH Account")
                        .font(.title2.weight(.semibold))
                    Text("Scan a QR code, paste an otpauth:// URI, or enter a Base32 secret.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }

            // Quick Import Strip
            TapKeyGlassGroup(spacing: 10) {
                HStack(spacing: 10) {
                    Button {
                        scanFromScreen()
                    } label: {
                        Label("Scan QR on Screen", systemImage: "qrcode.viewfinder")
                    }
                    .tapKeyGlassButton()
                    .controlSize(.small)

                    Button {
                        importQRImage()
                    } label: {
                        Label("Import QR Image…", systemImage: "photo")
                    }
                    .tapKeyGlassButton()
                    .controlSize(.small)

                    Button {
                        pasteURIFromClipboard()
                    } label: {
                        Label("Paste URI", systemImage: "doc.on.clipboard")
                    }
                    .tapKeyGlassButton()
                    .controlSize(.small)
                }
            }

            Form {
                Section("Quick URI Parse") {
                    HStack {
                        TextField("otpauth://totp/GitHub:user?secret=…", text: $otpAuthURIInput)
                            .textFieldStyle(.roundedBorder)
                        Button("Parse") {
                            parseURI(otpAuthURIInput)
                        }
                        .disabled(otpAuthURIInput.trimmingCharacters(in: .whitespaces).isEmpty)
                    }
                }

                Section("Account Details") {
                    TextField("Issuer (e.g. GitHub, AWS)", text: $issuer)
                    TextField("Account (e.g. alex@company.com)", text: $accountName)
                    TextField("Base32 Secret Key", text: $secretBase32)
                        .font(.system(.body, design: .monospaced))

                    HStack(spacing: 16) {
                        Picker("Type", selection: $type) {
                            ForEach(OATHType.allCases) { t in
                                Text(t.displayName).tag(t)
                            }
                        }
                        Picker("Algorithm", selection: $algorithm) {
                            ForEach(OATHAlgorithm.allCases) { a in
                                Text(a.displayName).tag(a)
                            }
                        }
                    }

                    HStack(spacing: 16) {
                        Picker("Digits", selection: $digits) {
                            Text("6 digits").tag(6)
                            Text("8 digits").tag(8)
                        }
                        if type == .totp {
                            Picker("Period", selection: $period) {
                                Text("30 sec").tag(30)
                                Text("60 sec").tag(60)
                                Text("15 sec").tag(15)
                            }
                        }
                    }

                    Toggle("Require physical YubiKey touch", isOn: $requireTouch)
                }

                Section("Storage & Sync") {
                    Toggle("Write to connected YubiKey (\(appState.connectedKeyDisplayTitle))", isOn: $writeToConnectedKey)
                        .disabled(appState.oathManager.connectedKey == nil)
                    Toggle("Save to Encrypted Vault for dual-key sync", isOn: $saveToVault)
                }
            }
            .formStyle(.grouped)
            .frame(height: 330)

            if let errorMessage {
                Text(errorMessage)
                    .font(.caption)
                    .foregroundStyle(TapKeyTheme.coral)
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .tapKeyGlassButton()
                Button {
                    saveAccount()
                } label: {
                    if isSaving {
                        ProgressView().controlSize(.small)
                    } else {
                        Text("Save Account")
                    }
                }
                .tapKeyProminentGlassButton(tint: TapKeyTheme.emerald)
                .disabled(isSaving || secretBase32.isEmpty || (issuer.isEmpty && accountName.isEmpty))
            }
        }
        .padding(24)
        .frame(width: 540)
        .onAppear {
            if let acc = initialAccount {
                applyParsedAccount(acc)
            }
            if appState.oathManager.connectedKey == nil {
                writeToConnectedKey = false
            }
            saveToVault = appState.vaultManager.localVaultEnabled
        }
    }

    private func applyParsedAccount(_ acc: VaultAccount) {
        issuer = acc.issuer
        accountName = acc.accountName
        secretBase32 = acc.secretBase32
        type = acc.type
        algorithm = acc.algorithm
        digits = acc.digits
        period = acc.period
        requireTouch = acc.requireTouch
        errorMessage = nil
    }

    private func parseURI(_ raw: String) {
        do {
            let parsed = try OTPAuthURI.parse(raw)
            applyParsedAccount(parsed)
        } catch {
            errorMessage = error.localizedDescription
        }
    }

    private func pasteURIFromClipboard() {
        if let str = NSPasteboard.general.string(forType: .string) {
            otpAuthURIInput = str
            parseURI(str)
        }
    }

    private func scanFromScreen() {
        Task {
            do {
                let parsed = try await QRScreenScanner.shared.scanQRFromScreen()
                applyParsedAccount(parsed)
            } catch QRScannerError.cancelled {
                // ignore
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func importQRImage() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image, .png, .jpeg, .heic]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let parsed = try QRScreenScanner.shared.scanQRFromImageURL(url)
                applyParsedAccount(parsed)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func saveAccount() {
        let cleanedSecret = secretBase32
            .uppercased()
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")

        guard Base32.decode(cleanedSecret) != nil else {
            errorMessage = "Secret key is not valid Base32."
            return
        }

        let finalAccount = VaultAccount(
            issuer: issuer.trimmingCharacters(in: .whitespaces),
            accountName: accountName.trimmingCharacters(in: .whitespaces).isEmpty ? issuer.trimmingCharacters(in: .whitespaces) : accountName.trimmingCharacters(in: .whitespaces),
            secretBase32: cleanedSecret,
            type: type,
            algorithm: algorithm,
            digits: digits,
            period: period,
            requireTouch: requireTouch
        )

        isSaving = true
        errorMessage = nil
        Task {
            defer { isSaving = false }
            do {
                try await appState.addAccount(
                    finalAccount,
                    writeToKey: writeToConnectedKey,
                    saveToVault: saveToVault
                )
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }
}
