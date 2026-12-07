import Foundation
import CryptoKit

enum VaultError: LocalizedError {
    case vaultDisabled
    case vaultLocked
    case keyMismatch
    case corruptedArchive(String)
    case wrongBackupPassphrase
    case encryptionFailed

    var errorDescription: String? {
        switch self {
        case .vaultDisabled: return "Local Encrypted Vault is disabled. Enable it in Settings to store secrets locally."
        case .vaultLocked: return "Vault is locked. Authenticate with Touch ID or your Mac password to unlock."
        case .keyMismatch: return "Existing vault.enc does not match the current Keychain key. Use Delete Local Data in Settings to start fresh."
        case .corruptedArchive(let msg): return "Invalid .tapkey backup file: \(msg)"
        case .wrongBackupPassphrase: return "Incorrect passphrase or tampered .tapkey backup file."
        case .encryptionFailed: return "Failed to encrypt Vault payload."
        }
    }
}

/// Wire format for `.tapkey` encrypted backup files (AES-256-GCM + Argon2id).
struct TapKeyBackupArchive: Codable {
    var format: String = "tapkey-backup-v1"
    var kdf: String = "argon2id"
    var kdfParams: Argon2id.Parameters
    var saltBase64: String
    var nonceBase64: String
    var ciphertextBase64: String
    var tagBase64: String
    var createdAt: Date
}

/// Manages the local AES-256-GCM encrypted OATH Vault, registered YubiKey profiles,
/// cached FIDO2 Passkey snapshots, dual-key diff calculations, and `.tapkey` backup export/import.
@MainActor
final class VaultManager: ObservableObject {
    @Published private(set) var isUnlocked: Bool = false
    @Published private(set) var accounts: [VaultAccount] = []
    @Published private(set) var keyProfiles: [KeyProfile] = []
    @Published private(set) var passkeySnapshots: [String: KeyPasskeySnapshot] = [:]
    @Published var localVaultEnabled: Bool {
        didSet {
            UserDefaults.standard.set(localVaultEnabled, forKey: "tapkey.localVaultEnabled")
            if localVaultEnabled {
                if !isUnlocked && !requireTouchIDOnLaunch {
                    try? unlockWithoutPrompt()
                }
            } else {
                lock()
            }
        }
    }
    @Published var requireTouchIDOnLaunch: Bool {
        didSet {
            UserDefaults.standard.set(requireTouchIDOnLaunch, forKey: "tapkey.requireTouchID")
        }
    }
    @Published private(set) var lastError: String?

    private var masterKey: SymmetricKey?
    private let keychain = KeychainService.shared
    private let customStorageURL: URL?
    var isDemoSession: Bool = false

    static let demoSerials: Set<String> = ["28491042", "28499811"]
    private static let demoNormalizedKeys: Set<String> = [
        "GitHub:alex@tapkey.app",
        "Cloudflare:infra@tapkey.app",
        "AWS Root:prod-us-east-1",
        "1Password:alex@tapkey.app",
        "Stripe:billing@tapkey.app",
        "Linear:alex@tapkey.app",
        "Tailscale:admin@tapkey.net",
        "Fastmail:alex@fastmail.com",
        "Figma:design@tapkey.app"
    ]

    init(storageURL: URL? = nil) {
        self.customStorageURL = storageURL
        self.requireTouchIDOnLaunch = UserDefaults.standard.object(forKey: "tapkey.requireTouchID") as? Bool ?? false
        if let saved = UserDefaults.standard.object(forKey: "tapkey.localVaultEnabled") as? Bool {
            self.localVaultEnabled = saved
        } else {
            self.localVaultEnabled = false
        }

        // Remove legacy iCloud preference key if present
        UserDefaults.standard.removeObject(forKey: "tapkey.icloudSyncEnabled")

        if localVaultEnabled && !requireTouchIDOnLaunch {
            try? unlockWithoutPrompt()
        }
    }

    // MARK: - Storage Locations (Local Only)

    var vaultFileURL: URL {
        if let customStorageURL { return customStorageURL }
        let appSupport = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask).first!
        let dir = appSupport.appendingPathComponent("TapKey", isDirectory: true)
        try? FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir.appendingPathComponent("vault.enc")
    }

    var hasVaultFileOnDisk: Bool {
        FileManager.default.fileExists(atPath: vaultFileURL.path)
    }

    // MARK: - Lock / Unlock / Wipe

    func enableLocalVaultAndUnlock() async throws {
        localVaultEnabled = true
        if requireTouchIDOnLaunch {
            try await unlockWithTouchID()
        } else {
            try unlockWithoutPrompt()
        }
    }

    func wipeLocalVault() {
        lock()
        localVaultEnabled = false
        accounts = []
        keyProfiles = []
        passkeySnapshots = [:]
        try? FileManager.default.removeItem(at: vaultFileURL)
        keychain.deleteVaultMasterKey()
    }

    func unlockWithTouchID() async throws {
        guard localVaultEnabled || isDemoSession else { throw VaultError.vaultDisabled }
        try await keychain.authenticateUser(reason: "Unlock TapKey Local Encrypted Vault")
        try unlockWithoutPrompt()
    }

    func unlockWithoutPrompt() throws {
        guard localVaultEnabled || isDemoSession else { throw VaultError.vaultDisabled }
        let key = try keychain.loadOrCreateVaultMasterKey()
        self.masterKey = key
        try loadVault(using: key)
        self.isUnlocked = true
        self.lastError = nil
    }

    func lock() {
        masterKey = nil
        isUnlocked = false
        accounts = []
    }

    // MARK: - Vault CRUD

    func upsertAccount(_ account: VaultAccount) throws {
        guard isUnlocked else { throw VaultError.vaultLocked }
        var updated = account
        updated.updatedAt = Date()
        if let idx = accounts.firstIndex(where: { $0.normalizedKey == updated.normalizedKey }) {
            updated.id = accounts[idx].id
            updated.createdAt = accounts[idx].createdAt
            accounts[idx] = updated
        } else {
            accounts.append(updated)
        }
        accounts.sort { $0.issuer.localizedCaseInsensitiveCompare($1.issuer) == .orderedAscending }
        try persistVault()
    }

    func removeAccount(normalizedKey: String) throws {
        guard isUnlocked else { throw VaultError.vaultLocked }
        accounts.removeAll { $0.normalizedKey == normalizedKey }
        try persistVault()
    }

    // MARK: - Key Profiles

    func registerOrUpdateKey(_ detected: ConnectedYubiKey) {
        let serial = detected.deviceIdentifier
        if let idx = keyProfiles.firstIndex(where: { $0.serial == serial }) {
            keyProfiles[idx].firmwareVersion = detected.firmwareVersion
            keyProfiles[idx].formFactor = detected.formFactor
            keyProfiles[idx].lastSeenAt = Date()
        } else {
            let isFirst = keyProfiles.isEmpty
            let defaultName = isFirst ? "Primary Key" : (keyProfiles.count == 1 ? "Backup Key" : "YubiKey \(keyProfiles.count + 1)")
            let profile = KeyProfile(
                serial: serial,
                customName: defaultName,
                firmwareVersion: detected.firmwareVersion,
                formFactor: detected.formFactor,
                lastSeenAt: Date(),
                lastOATHSyncAt: nil,
                lastPasskeyScanAt: nil,
                isPrimary: isFirst
            )
            keyProfiles.append(profile)
        }
        if isUnlocked {
            try? persistVault()
        }
    }

    func renameKeyProfile(serial: String, newName: String) {
        let cleaned = newName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !cleaned.isEmpty, let idx = keyProfiles.firstIndex(where: { $0.serial == serial }) else { return }
        keyProfiles[idx].customName = cleaned
        if isUnlocked { try? persistVault() }
    }

    func deleteKeyProfile(serial: String) {
        keyProfiles.removeAll { $0.serial == serial }
        passkeySnapshots.removeValue(forKey: serial)
        if isUnlocked { try? persistVault() }
    }

    func purgeDemoData() {
        let hadDemoProfiles = keyProfiles.contains { Self.demoSerials.contains($0.serial) }
        let hadDemoSnapshots = passkeySnapshots.keys.contains { Self.demoSerials.contains($0) }
        let hadDemoAccounts = accounts.contains { Self.demoNormalizedKeys.contains($0.normalizedKey) }

        guard hadDemoProfiles || hadDemoSnapshots || hadDemoAccounts else { return }

        keyProfiles.removeAll { Self.demoSerials.contains($0.serial) }
        for serial in Self.demoSerials {
            passkeySnapshots.removeValue(forKey: serial)
        }
        accounts.removeAll { Self.demoNormalizedKeys.contains($0.normalizedKey) }

        // If a real key was named "YubiKey 3" because of the 2 demo keys, normalize it nicely if it's now the only key
        if keyProfiles.count == 1 && keyProfiles[0].customName.hasPrefix("YubiKey ") {
            keyProfiles[0].customName = "Primary Key"
            keyProfiles[0].isPrimary = true
        }

        if isUnlocked && !isDemoSession {
            try? persistVault()
        }
    }

    func markOATHSynced(serial: String) {
        if let idx = keyProfiles.firstIndex(where: { $0.serial == serial }) {
            keyProfiles[idx].lastOATHSyncAt = Date()
            if isUnlocked { try? persistVault() }
        }
    }

    func profile(for serial: String) -> KeyProfile? {
        keyProfiles.first { $0.serial == serial }
    }

    // MARK: - Sync Matrix Computation

    func computeSyncDiff(hardwareEntries: [OATHCodeEntry]) -> [SyncDiffItem] {
        let vaultMap = Dictionary(uniqueKeysWithValues: accounts.map { ($0.normalizedKey, $0) })
        let hwMap = Dictionary(uniqueKeysWithValues: hardwareEntries.map { ($0.credentialID.normalizedKey, $0) })
        let allKeys = Set(vaultMap.keys).union(hwMap.keys)

        return allKeys.map { key in
            let v = vaultMap[key]
            let h = hwMap[key]
            let status: SyncItemStatus
            if v != nil && h != nil {
                status = .synced
            } else if v != nil {
                status = .missingOnKey
            } else {
                status = .onlyOnKey
            }
            let issuer = v?.issuer ?? h?.credentialID.displayIssuer ?? key
            let accountName = v?.accountName ?? h?.credentialID.displayAccount ?? ""
            return SyncDiffItem(
                normalizedKey: key,
                issuer: issuer,
                accountName: accountName,
                vaultAccount: v,
                hardwareEntry: h,
                status: status
            )
        }.sorted { lhs, rhs in
            if lhs.status != rhs.status {
                let order: [SyncItemStatus: Int] = [.missingOnKey: 0, .onlyOnKey: 1, .synced: 2]
                return (order[lhs.status] ?? 3) < (order[rhs.status] ?? 3)
            }
            return lhs.issuer.localizedCaseInsensitiveCompare(rhs.issuer) == .orderedAscending
        }
    }

    // MARK: - Passkeys Snapshots & Audit Matrix

    func savePasskeySnapshot(_ snapshot: KeyPasskeySnapshot) {
        passkeySnapshots[snapshot.keySerial] = snapshot
        if let idx = keyProfiles.firstIndex(where: { $0.serial == snapshot.keySerial }) {
            keyProfiles[idx].lastPasskeyScanAt = snapshot.scannedAt
        }
        if isUnlocked {
            try? persistVault()
        }
    }

    func computePasskeyAuditRows() -> [PasskeyAuditRow] {
        let orderedSerials = keyProfiles.map(\.serial)
        let snapshotSerials = Array(passkeySnapshots.keys).filter { !orderedSerials.contains($0) }.sorted()
        let allSerials = orderedSerials + snapshotSerials

        var grouped: [String: (rpID: String, rpName: String, user: String, map: [String: PasskeyCredential])] = [:]
        for serial in allSerials {
            guard let snap = passkeySnapshots[serial] else { continue }
            for cred in snap.credentials {
                let matchKey = cred.auditMatchKey
                if var existing = grouped[matchKey] {
                    existing.map[serial] = cred
                    grouped[matchKey] = existing
                } else {
                    grouped[matchKey] = (cred.rpID, cred.rpName, cred.displayUser, [serial: cred])
                }
            }
        }

        return grouped.map { key, val in
            PasskeyAuditRow(
                matchKey: key,
                rpID: val.rpID,
                rpName: val.rpName,
                displayUser: val.user,
                presenceByKeySerial: val.map,
                registeredKeySerials: allSerials
            )
        }.sorted { lhs, rhs in
            if lhs.hasDiscrepancy != rhs.hasDiscrepancy {
                return lhs.hasDiscrepancy && !rhs.hasDiscrepancy
            }
            return lhs.rpID.localizedCaseInsensitiveCompare(rhs.rpID) == .orderedAscending
        }
    }

    // MARK: - Demo Seed (Only used when user explicitly enables Demo Mode)

    func populateDemoVaultIfEmpty() {
        let demoPrimary = KeyProfile(
            serial: "28491042",
            customName: "Primary Key",
            firmwareVersion: "5.7.1",
            formFactor: "YubiKey 5C NFC",
            lastSeenAt: Date(),
            lastOATHSyncAt: Date().addingTimeInterval(-1800),
            lastPasskeyScanAt: Date().addingTimeInterval(-3600),
            isPrimary: true
        )
        let demoBackup = KeyProfile(
            serial: "28499811",
            customName: "Backup Key (Safe)",
            firmwareVersion: "5.7.1",
            formFactor: "YubiKey 5C NFC",
            lastSeenAt: Date().addingTimeInterval(-86400 * 3),
            lastOATHSyncAt: Date().addingTimeInterval(-86400 * 3),
            lastPasskeyScanAt: Date().addingTimeInterval(-86400 * 3),
            isPrimary: false
        )
        if !keyProfiles.contains(where: { $0.serial == demoPrimary.serial }) {
            keyProfiles.append(demoPrimary)
        }
        if !keyProfiles.contains(where: { $0.serial == demoBackup.serial }) {
            keyProfiles.append(demoBackup)
        }

        let demoAccounts: [VaultAccount] = [
            VaultAccount(issuer: "GitHub", accountName: "alex@tapkey.app", secretBase32: "JBSWY3DPEHPK3PXP"),
            VaultAccount(issuer: "Cloudflare", accountName: "infra@tapkey.app", secretBase32: "KRUGS4ZANFZSAYJA"),
            VaultAccount(issuer: "AWS Root", accountName: "prod-us-east-1", secretBase32: "MFRGGZDFMZTWQ2LK", requireTouch: true),
            VaultAccount(issuer: "1Password", accountName: "alex@tapkey.app", secretBase32: "NBSWY3DPFQQHO33SNRSCC"),
            VaultAccount(issuer: "Stripe", accountName: "billing@tapkey.app", secretBase32: "ORSXG5DJNZTQ====", requireTouch: true),
            VaultAccount(issuer: "Linear", accountName: "alex@tapkey.app", secretBase32: "GEZDGNBVGY3TQOJQ"),
            VaultAccount(issuer: "Tailscale", accountName: "admin@tapkey.net", secretBase32: "MFZWIZLTOQ======", digits: 8),
            // Two accounts intentionally in Vault but not yet synced to connected key so Sync Now shines:
            VaultAccount(issuer: "Fastmail", accountName: "alex@fastmail.com", secretBase32: "JBSWY3DPEHPK3PXR"),
            VaultAccount(issuer: "Figma", accountName: "design@tapkey.app", secretBase32: "NB2W45DFOIZA====", requireTouch: true)
        ]

        for acc in demoAccounts where !accounts.contains(where: { $0.normalizedKey == acc.normalizedKey }) {
            accounts.append(acc)
        }

        let demoSnaps = FIDO2Inspector.makeDemoSnapshots()
        if passkeySnapshots[demoSnaps.primary.keySerial] == nil {
            passkeySnapshots[demoSnaps.primary.keySerial] = demoSnaps.primary
        }
        if passkeySnapshots[demoSnaps.backup.keySerial] == nil {
            passkeySnapshots[demoSnaps.backup.keySerial] = demoSnaps.backup
        }
    }

    // MARK: - Encrypted .tapkey Backup Export / Import (Argon2id + AES-256-GCM)

    func exportBackupData(passphrase: String, kdfParams: Argon2id.Parameters = .standard) throws -> Data {
        guard isUnlocked else { throw VaultError.vaultLocked }
        let payload = TapKeyVaultPayload(
            schemaVersion: 1,
            updatedAt: Date(),
            accounts: accounts,
            keyProfiles: keyProfiles,
            passkeySnapshots: passkeySnapshots
        )
        let plaintext = try JSONEncoder().encode(payload)
        return try Self.encryptBackupPayload(plaintext, passphrase: passphrase, kdfParams: kdfParams)
    }

    func importBackupData(_ archiveData: Data, passphrase: String, merge: Bool = true) throws -> Int {
        guard isUnlocked else { throw VaultError.vaultLocked }
        let plaintext = try Self.decryptBackupPayload(archiveData, passphrase: passphrase)
        let imported = try JSONDecoder().decode(TapKeyVaultPayload.self, from: plaintext)

        var addedCount = 0
        if merge {
            for acc in imported.accounts {
                if !accounts.contains(where: { $0.normalizedKey == acc.normalizedKey }) {
                    accounts.append(acc)
                    addedCount += 1
                }
            }
            for profile in imported.keyProfiles {
                if !keyProfiles.contains(where: { $0.serial == profile.serial }) {
                    keyProfiles.append(profile)
                }
            }
            for (serial, snap) in imported.passkeySnapshots {
                if passkeySnapshots[serial] == nil {
                    passkeySnapshots[serial] = snap
                }
            }
        } else {
            accounts = imported.accounts
            keyProfiles = imported.keyProfiles
            passkeySnapshots = imported.passkeySnapshots
            addedCount = imported.accounts.count
        }
        accounts.sort { $0.issuer.localizedCaseInsensitiveCompare($1.issuer) == .orderedAscending }
        try persistVault()
        return addedCount
    }

    nonisolated static func encryptBackupPayload(
        _ plaintext: Data,
        passphrase: String,
        kdfParams: Argon2id.Parameters = .standard
    ) throws -> Data {
        var saltBytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, saltBytes.count, &saltBytes)
        let salt = Data(saltBytes)

        let derived = Argon2id.deriveKey(password: Data(passphrase.utf8), salt: salt, params: kdfParams)
        let key = SymmetricKey(data: derived)
        let sealed = try AES.GCM.seal(plaintext, using: key)

        let archive = TapKeyBackupArchive(
            kdfParams: kdfParams,
            saltBase64: salt.base64EncodedString(),
            nonceBase64: Data(sealed.nonce).base64EncodedString(),
            ciphertextBase64: sealed.ciphertext.base64EncodedString(),
            tagBase64: sealed.tag.base64EncodedString(),
            createdAt: Date()
        )
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        return try encoder.encode(archive)
    }

    nonisolated static func decryptBackupPayload(_ archiveData: Data, passphrase: String) throws -> Data {
        let archive: TapKeyBackupArchive
        do {
            archive = try JSONDecoder().decode(TapKeyBackupArchive.self, from: archiveData)
        } catch {
            throw VaultError.corruptedArchive(error.localizedDescription)
        }
        guard archive.format == "tapkey-backup-v1",
              let salt = Data(base64Encoded: archive.saltBase64),
              let nonceData = Data(base64Encoded: archive.nonceBase64),
              let ciphertext = Data(base64Encoded: archive.ciphertextBase64),
              let tag = Data(base64Encoded: archive.tagBase64) else {
            throw VaultError.corruptedArchive("Missing cryptographic fields.")
        }

        let derived = Argon2id.deriveKey(password: Data(passphrase.utf8), salt: salt, params: archive.kdfParams)
        let key = SymmetricKey(data: derived)
        do {
            let nonce = try AES.GCM.Nonce(data: nonceData)
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext, tag: tag)
            return try AES.GCM.open(box, using: key)
        } catch {
            throw VaultError.wrongBackupPassphrase
        }
    }

    // MARK: - Internal Encrypted Disk Persistence (AES-256-GCM)

    private func loadVault(using key: SymmetricKey) throws {
        let url = vaultFileURL
        guard FileManager.default.fileExists(atPath: url.path) else {
            accounts = []
            keyProfiles = []
            passkeySnapshots = [:]
            return
        }
        let combined = try Data(contentsOf: url)
        let box = try AES.GCM.SealedBox(combined: combined)
        let plaintext: Data
        do {
            plaintext = try AES.GCM.open(box, using: key)
        } catch CryptoKitError.authenticationFailure {
            throw VaultError.keyMismatch
        }
        let payload = try JSONDecoder().decode(TapKeyVaultPayload.self, from: plaintext)
        accounts = payload.accounts
        keyProfiles = payload.keyProfiles
        passkeySnapshots = payload.passkeySnapshots
    }

    private func persistVault() throws {
        guard !isDemoSession, localVaultEnabled else { return }
        guard let key = masterKey else { throw VaultError.vaultLocked }
        let payload = TapKeyVaultPayload(
            schemaVersion: 1,
            updatedAt: Date(),
            accounts: accounts,
            keyProfiles: keyProfiles,
            passkeySnapshots: passkeySnapshots
        )
        let plaintext = try JSONEncoder().encode(payload)
        let sealed = try AES.GCM.seal(plaintext, using: key)
        guard let combined = sealed.combined else { throw VaultError.encryptionFailed }
        try combined.write(to: vaultFileURL, options: [.atomic])
    }
}
