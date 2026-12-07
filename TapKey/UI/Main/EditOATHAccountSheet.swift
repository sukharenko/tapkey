import SwiftUI
import CoreImage.CIFilterBuiltins
import UniformTypeIdentifiers

/// Sheet for inspecting (Touch ID–gated Base32 / otpauth URI / QR code), renaming (YKOATH RENAME),
/// or explicitly replacing the secret key and parameters of an existing OATH account.
struct EditOATHAccountSheet: View {
    @EnvironmentObject private var appState: TapKeyAppState
    @Environment(\.dismiss) private var dismiss

    let entry: OATHCodeEntry

    @State private var issuer: String = ""
    @State private var accountName: String = ""

    // Secret inspection (Touch ID–gated)
    @State private var isSecretRevealed = false
    @State private var showQRCode = false
    @State private var revealError: String?

    // Secret replacement (explicit danger-zone opt-in)
    @State private var isReplacingSecret = false
    @State private var newSecretBase32 = ""
    @State private var type: OATHType = .totp
    @State private var algorithm: OATHAlgorithm = .sha1
    @State private var digits: Int = 6
    @State private var period: Int = 30
    @State private var requireTouch: Bool = false
    @State private var saveToVault: Bool = false
    @State private var acknowledgedSecretOverwrite = false

    @State private var isSaving = false
    @State private var errorMessage: String?

    private var vaultAccount: VaultAccount? {
        guard appState.vaultManager.isUnlocked else { return nil }
        return appState.vaultManager.accounts.first { $0.normalizedKey == entry.credentialID.normalizedKey }
    }

    private var hasNameChanges: Bool {
        let origIssuer = entry.credentialID.issuer
        let origAccount = entry.credentialID.accountName
        return issuer.trimmingCharacters(in: .whitespaces) != origIssuer
            || accountName.trimmingCharacters(in: .whitespaces) != origAccount
    }

    private var canSave: Bool {
        guard !isSaving else { return false }
        let cleanedIssuer = issuer.trimmingCharacters(in: .whitespaces)
        let cleanedAccount = accountName.trimmingCharacters(in: .whitespaces)
        guard !cleanedIssuer.isEmpty || !cleanedAccount.isEmpty else { return false }

        if isReplacingSecret {
            let cleanedSecret = normalizedBase32(newSecretBase32)
            return !cleanedSecret.isEmpty
                && Base32.decode(cleanedSecret) != nil
                && acknowledgedSecretOverwrite
        }
        return hasNameChanges
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 16) {
            headerView

            ScrollView {
                VStack(alignment: .leading, spacing: 16) {
                    nameSection
                    inspectSecretSection
                    replaceSecretSection
                }
                .padding(.vertical, 2)
            }
            .frame(maxHeight: 470)

            if let errorMessage {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(TapKeyTheme.coral)
                    Text(errorMessage)
                        .font(.caption)
                        .foregroundStyle(TapKeyTheme.coral)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }

            HStack {
                Spacer()
                Button("Cancel") { dismiss() }
                    .tapKeyGlassButton()
                Button {
                    saveChanges()
                } label: {
                    if isSaving {
                        ProgressView().controlSize(.small)
                    } else {
                        Text(isReplacingSecret ? "Overwrite & Save" : "Save Changes")
                    }
                }
                .tapKeyProminentGlassButton(tint: isReplacingSecret ? TapKeyTheme.amber : TapKeyTheme.emerald)
                .disabled(!canSave)
            }
        }
        .padding(24)
        .frame(width: 540)
        .onAppear {
            issuer = entry.credentialID.issuer
            accountName = entry.credentialID.accountName
            type = entry.type
            algorithm = entry.algorithm
            digits = entry.digits
            period = entry.credentialID.period
            requireTouch = entry.requireTouch
            saveToVault = appState.vaultManager.localVaultEnabled || (vaultAccount != nil)
        }
    }

    // MARK: - Header

    private var headerView: some View {
        HStack(spacing: 12) {
            ServiceAvatarBadge(title: entry.credentialID.displayIssuer, size: 40)
            VStack(alignment: .leading, spacing: 2) {
                Text("Edit OATH Account")
                    .font(.title3.weight(.semibold))
                Text(entry.credentialID.normalizedKey)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            if vaultAccount != nil {
                Label("In Local Vault", systemImage: "checkmark.shield.fill")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(TapKeyTheme.emerald)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(TapKeyTheme.emerald.opacity(0.14), in: Capsule())
            } else {
                Label("Hardware Only", systemImage: "key.fill")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .background(Color.primary.opacity(0.08), in: Capsule())
            }
        }
    }

    // MARK: - Name Section

    private var nameSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text("Account Label")
                .font(.subheadline.weight(.semibold))

            VStack(spacing: 10) {
                HStack {
                    Text("Issuer")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .frame(width: 90, alignment: .leading)
                    TextField("e.g. GitHub, AWS", text: $issuer)
                        .textFieldStyle(.roundedBorder)
                }
                HStack {
                    Text("Account")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                        .frame(width: 90, alignment: .leading)
                    TextField("e.g. alex@company.com", text: $accountName)
                        .textFieldStyle(.roundedBorder)
                }
            }

            Text("Renaming updates the credential directly on your YubiKey without changing or exposing the secret key.")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    // MARK: - Inspect Secret Section (Touch ID–gated)

    private var inspectSecretSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("Secret Key (Base32)")
                    .font(.subheadline.weight(.semibold))
                Spacer()
                if vaultAccount != nil && isSecretRevealed {
                    Button("Hide") {
                        withAnimation(.easeInOut(duration: 0.15)) {
                            isSecretRevealed = false
                            showQRCode = false
                        }
                    }
                    .controlSize(.small)
                }
            }

            if let vaultAcc = vaultAccount {
                if isSecretRevealed {
                    VStack(alignment: .leading, spacing: 10) {
                        HStack(spacing: 8) {
                            Text(formattedBase32(vaultAcc.secretBase32))
                                .font(.system(.callout, design: .monospaced).weight(.medium))
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity, alignment: .leading)
                                .padding(10)
                                .background(Color.primary.opacity(0.05), in: RoundedRectangle(cornerRadius: 8, style: .continuous))

                            Button {
                                appState.clipboard.copyCode(vaultAcc.secretBase32, label: "Secret Key")
                                appState.showToast("Copied Base32 secret (auto-clears)")
                            } label: {
                                Label("Copy", systemImage: "doc.on.doc")
                            }
                            .controlSize(.small)
                        }

                        HStack(spacing: 10) {
                            Button {
                                appState.clipboard.copyCode(vaultAcc.otpAuthURI, label: "otpauth:// URI")
                                appState.showToast("Copied otpauth:// URI (auto-clears)")
                            } label: {
                                Label("Copy otpauth:// URI", systemImage: "link")
                            }
                            .controlSize(.small)

                            Button {
                                withAnimation(.easeInOut(duration: 0.18)) {
                                    showQRCode.toggle()
                                }
                            } label: {
                                Label(showQRCode ? "Hide QR Code" : "Show QR Code", systemImage: "qrcode")
                            }
                            .controlSize(.small)
                        }

                        if showQRCode, let qrImage = generateQRCode(from: vaultAcc.otpAuthURI) {
                            HStack {
                                Spacer()
                                Image(nsImage: qrImage)
                                    .interpolation(.none)
                                    .resizable()
                                    .frame(width: 156, height: 156)
                                    .padding(10)
                                    .background(Color.white, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                                Spacer()
                            }
                            .padding(.top, 4)
                        }
                    }
                } else {
                    HStack(spacing: 12) {
                        Text("•••• •••• •••• ••••")
                            .font(.system(.callout, design: .monospaced))
                            .foregroundStyle(.secondary)
                        Spacer()
                        Button {
                            authenticateAndRevealSecret()
                        } label: {
                            Label("Reveal with Touch ID", systemImage: "touchid")
                        }
                        .tapKeyGlassButton()
                        .controlSize(.small)
                    }
                }

                if let revealError {
                    Text(revealError)
                        .font(.caption)
                        .foregroundStyle(TapKeyTheme.coral)
                }
            } else if appState.vaultManager.localVaultEnabled && !appState.vaultManager.isUnlocked {
                HStack(spacing: 10) {
                    Image(systemName: "lock.fill")
                        .foregroundStyle(TapKeyTheme.amber)
                    Text("Local Vault is locked. Unlock it to check if a backup of this secret is stored.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    Spacer()
                    Button("Unlock") {
                        Task {
                            do {
                                try await appState.vaultManager.unlockWithTouchID()
                            } catch {
                                revealError = error.localizedDescription
                            }
                        }
                    }
                    .controlSize(.small)
                }
            } else {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "info.circle.fill")
                        .foregroundStyle(.secondary)
                    Text("This secret lives only inside your YubiKey hardware. YubiKeys never allow reading stored OATH secrets back out. You can still rename this account above, or replace the secret key below and save it to your Local Encrypted Vault.")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }
            }
        }
        .padding(14)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    // MARK: - Replace Secret Key (Danger Zone)

    private var replaceSecretSection: some View {
        VStack(alignment: .leading, spacing: 12) {
            Toggle(isOn: $isReplacingSecret.animation(.easeInOut(duration: 0.18))) {
                VStack(alignment: .leading, spacing: 2) {
                    Text("Replace Secret Key / Parameters")
                        .font(.subheadline.weight(.semibold))
                    Text("Use only if the service rotated your 2FA secret or you want to change touch/digits/algorithm.")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
            }
            .toggleStyle(.switch)

            if isReplacingSecret {
                HStack(alignment: .top, spacing: 10) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(TapKeyTheme.amber)
                    Text("Caution: Writing a new secret key permanently overwrites the previous seed on your YubiKey. Old codes for this account will immediately stop working.")
                        .font(.caption)
                        .foregroundStyle(.primary)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(10)
                .background(TapKeyTheme.amber.opacity(0.14), in: RoundedRectangle(cornerRadius: 10, style: .continuous))
                .overlay(
                    RoundedRectangle(cornerRadius: 10, style: .continuous)
                        .strokeBorder(TapKeyTheme.amber.opacity(0.35), lineWidth: 1)
                )

                // Quick import for rotated QR / URI
                HStack(spacing: 8) {
                    Button {
                        scanReplacementQR()
                    } label: {
                        Label("Scan QR", systemImage: "qrcode.viewfinder")
                    }
                    .controlSize(.small)

                    Button {
                        importReplacementQRImage()
                    } label: {
                        Label("QR Image…", systemImage: "photo")
                    }
                    .controlSize(.small)

                    Button {
                        pasteReplacementURI()
                    } label: {
                        Label("Paste URI", systemImage: "doc.on.clipboard")
                    }
                    .controlSize(.small)

                    if let existingSecret = vaultAccount?.secretBase32, newSecretBase32.isEmpty {
                        Button("Keep Current Secret") {
                            newSecretBase32 = existingSecret
                        }
                        .controlSize(.small)
                    }
                }

                VStack(alignment: .leading, spacing: 8) {
                    Text("New Base32 Secret Key")
                        .font(.caption.weight(.medium))
                        .foregroundStyle(.secondary)
                    TextField("JBSWY3DPEHPK3PXP…", text: $newSecretBase32)
                        .font(.system(.body, design: .monospaced))
                        .textFieldStyle(.roundedBorder)
                }

                HStack(spacing: 14) {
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

                HStack(spacing: 14) {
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
                    .font(.callout)

                Toggle("Save updated secret to Local Encrypted Vault", isOn: $saveToVault)
                    .font(.callout)

                Divider()

                Toggle(isOn: $acknowledgedSecretOverwrite) {
                    Text("I understand this will overwrite the secret key on my YubiKey")
                        .font(.callout.weight(.medium))
                        .foregroundStyle(acknowledgedSecretOverwrite ? .primary : TapKeyTheme.amber)
                }
                .toggleStyle(.checkbox)
            }
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
        .overlay(
            RoundedRectangle(cornerRadius: 12, style: .continuous)
                .strokeBorder(isReplacingSecret ? TapKeyTheme.amber.opacity(0.45) : Color.primary.opacity(0.08), lineWidth: 1)
        )
    }

    // MARK: - Actions

    private func authenticateAndRevealSecret() {
        revealError = nil
        Task {
            do {
                try await KeychainService.shared.authenticateUser(
                    reason: "Reveal Base32 secret key for \(entry.credentialID.displayIssuer)"
                )
                withAnimation(.easeInOut(duration: 0.18)) {
                    isSecretRevealed = true
                }
            } catch {
                revealError = error.localizedDescription
            }
        }
    }

    private func saveChanges() {
        let cleanedIssuer = issuer.trimmingCharacters(in: .whitespaces)
        let cleanedAccount = accountName.trimmingCharacters(in: .whitespaces)
        let finalAccountName = cleanedAccount.isEmpty ? cleanedIssuer : cleanedAccount
        let cleanedSecret = isReplacingSecret ? normalizedBase32(newSecretBase32) : nil

        isSaving = true
        errorMessage = nil
        Task {
            defer { isSaving = false }
            do {
                try await appState.updateAccount(
                    originalEntry: entry,
                    originalVaultAccount: vaultAccount,
                    newIssuer: cleanedIssuer,
                    newAccountName: finalAccountName,
                    replacingSecret: isReplacingSecret,
                    newSecretBase32: cleanedSecret,
                    newType: type,
                    newAlgorithm: algorithm,
                    newDigits: digits,
                    newPeriod: period,
                    newRequireTouch: requireTouch,
                    saveToVault: saveToVault
                )
                dismiss()
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func scanReplacementQR() {
        Task {
            do {
                let parsed = try await QRScreenScanner.shared.scanQRFromScreen()
                applyImportedSecret(parsed)
            } catch QRScannerError.cancelled {
                // ignore
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func importReplacementQRImage() {
        let panel = NSOpenPanel()
        panel.allowedContentTypes = [.image, .png, .jpeg, .heic]
        panel.allowsMultipleSelection = false
        if panel.runModal() == .OK, let url = panel.url {
            do {
                let parsed = try QRScreenScanner.shared.scanQRFromImageURL(url)
                applyImportedSecret(parsed)
            } catch {
                errorMessage = error.localizedDescription
            }
        }
    }

    private func pasteReplacementURI() {
        if let str = NSPasteboard.general.string(forType: .string) {
            do {
                let parsed = try OTPAuthURI.parse(str)
                applyImportedSecret(parsed)
            } catch {
                // Fallback: if clipboard is raw Base32
                let cleaned = normalizedBase32(str)
                if Base32.decode(cleaned) != nil {
                    newSecretBase32 = cleaned
                    errorMessage = nil
                } else {
                    errorMessage = error.localizedDescription
                }
            }
        }
    }

    private func applyImportedSecret(_ acc: VaultAccount) {
        newSecretBase32 = acc.secretBase32
        type = acc.type
        algorithm = acc.algorithm
        digits = acc.digits
        period = acc.period
        requireTouch = acc.requireTouch
        errorMessage = nil
    }

    private func normalizedBase32(_ raw: String) -> String {
        raw.uppercased()
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }

    private func formattedBase32(_ secret: String) -> String {
        var chunks: [String] = []
        var idx = secret.startIndex
        while idx < secret.endIndex {
            let next = secret.index(idx, offsetBy: 4, limitedBy: secret.endIndex) ?? secret.endIndex
            chunks.append(String(secret[idx..<next]))
            idx = next
        }
        return chunks.joined(separator: " ")
    }

    private func generateQRCode(from string: String) -> NSImage? {
        let context = CIContext()
        let filter = CIFilter.qrCodeGenerator()
        filter.message = Data(string.utf8)
        filter.correctionLevel = "M"
        guard let output = filter.outputImage else { return nil }
        let scaled = output.transformed(by: CGAffineTransform(scaleX: 8, y: 8))
        guard let cgImage = context.createCGImage(scaled, from: scaled.extent) else { return nil }
        return NSImage(cgImage: cgImage, size: NSSize(width: scaled.extent.width, height: scaled.extent.height))
    }
}
