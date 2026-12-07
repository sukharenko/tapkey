import Foundation

// MARK: - Sidebar Navigation

enum SidebarSection: String, CaseIterable, Identifiable, Hashable {
    case authenticator
    case keySync
    case passkeysAudit
    case settings

    var id: String { rawValue }

    var title: String {
        switch self {
        case .authenticator: return "Authenticator"
        case .keySync: return "Key Sync"
        case .passkeysAudit: return "Passkeys Audit"
        case .settings: return "Settings"
        }
    }

    var systemImage: String {
        switch self {
        case .authenticator: return "key.viewfinder"
        case .keySync: return "arrow.trianglehead.2.clockwise.rotate.90"
        case .passkeysAudit: return "person.badge.key"
        case .settings: return "gearshape"
        }
    }
}

// MARK: - OATH Types & Algorithms (YKOATH Spec)

enum OATHType: UInt8, Codable, CaseIterable, Hashable, Identifiable {
    case hotp = 0x10
    case totp = 0x20

    var id: UInt8 { rawValue }

    var uriSchemeHost: String {
        switch self {
        case .hotp: return "hotp"
        case .totp: return "totp"
        }
    }

    var displayName: String {
        switch self {
        case .hotp: return "HOTP"
        case .totp: return "TOTP"
        }
    }
}

enum OATHAlgorithm: UInt8, Codable, CaseIterable, Hashable, Identifiable {
    case sha1 = 0x01
    case sha256 = 0x02
    case sha512 = 0x03

    var id: UInt8 { rawValue }

    var uriValue: String {
        switch self {
        case .sha1: return "SHA1"
        case .sha256: return "SHA256"
        case .sha512: return "SHA512"
        }
    }

    var displayName: String {
        switch self {
        case .sha1: return "SHA-1"
        case .sha256: return "SHA-256"
        case .sha512: return "SHA-512"
        }
    }

    var hashByteLength: Int {
        switch self {
        case .sha1: return 20
        case .sha256: return 32
        case .sha512: return 64
        }
    }

    init?(uriString: String) {
        switch uriString.uppercased().replacingOccurrences(of: "-", with: "") {
        case "SHA1": self = .sha1
        case "SHA256": self = .sha256
        case "SHA512": self = .sha512
        default: return nil
        }
    }
}

// MARK: - Live Hardware OATH Entry

struct OATHCredentialID: Hashable, Codable {
    let rawName: Data
    let issuer: String
    let accountName: String
    let period: Int

    var displayIssuer: String {
        issuer.isEmpty ? accountName : issuer
    }

    var displayAccount: String {
        issuer.isEmpty ? "" : accountName
    }

    var normalizedKey: String {
        let base = issuer.isEmpty ? accountName : "\(issuer):\(accountName)"
        return period == 30 ? base : "\(period)/\(base)"
    }

    init(rawName: Data) {
        self.rawName = rawName
        let str = String(data: rawName, encoding: .utf8) ?? rawName.hexString
        var working = str
        var parsedPeriod = 30

        // Yubico convention: optional "<period>/" prefix for non-30s TOTP
        if let slashIdx = working.firstIndex(of: "/") {
            let prefix = String(working[..<slashIdx])
            if let p = Int(prefix), p > 0 {
                parsedPeriod = p
                working = String(working[working.index(after: slashIdx)...])
            }
        }

        if let colonIdx = working.firstIndex(of: ":") {
            self.issuer = String(working[..<colonIdx]).trimmingCharacters(in: .whitespaces)
            self.accountName = String(working[working.index(after: colonIdx)...]).trimmingCharacters(in: .whitespaces)
        } else {
            self.issuer = ""
            self.accountName = working.trimmingCharacters(in: .whitespaces)
        }
        self.period = parsedPeriod
    }

    init(issuer: String, accountName: String, period: Int = 30) {
        self.issuer = issuer.trimmingCharacters(in: .whitespaces)
        self.accountName = accountName.trimmingCharacters(in: .whitespaces)
        self.period = period
        let base = self.issuer.isEmpty ? self.accountName : "\(self.issuer):\(self.accountName)"
        let full = period == 30 ? base : "\(period)/\(base)"
        self.rawName = Data(full.utf8)
    }
}

struct OATHCodeEntry: Identifiable, Hashable {
    var id: String { credentialID.normalizedKey }
    let credentialID: OATHCredentialID
    let type: OATHType
    let algorithm: OATHAlgorithm
    let digits: Int
    let requireTouch: Bool
    var code: String?
    var validFrom: Date
    var validUntil: Date
    var isAwaitingTouch: Bool = false

    var formattedCode: String {
        guard let code, !code.isEmpty else {
            if requireTouch { return String(repeating: "•", count: digits) }
            if type == .hotp { return String(repeating: "•", count: digits) }
            return String(repeating: "–", count: digits)
        }
        if code.count == 6 {
            return "\(code.prefix(3)) \(code.suffix(3))"
        } else if code.count == 8 {
            return "\(code.prefix(4)) \(code.suffix(4))"
        }
        return code
    }

    func remainingSeconds(at now: Date) -> Double {
        max(0, validUntil.timeIntervalSince(now))
    }

    func progress(at now: Date) -> Double {
        let total = validUntil.timeIntervalSince(validFrom)
        guard total > 0 else { return 0 }
        return min(1, max(0, remainingSeconds(at: now) / total))
    }
}

// MARK: - Encrypted Vault Account (stores full otpauth secret)

struct VaultAccount: Identifiable, Codable, Hashable {
    var id: UUID = UUID()
    var issuer: String
    var accountName: String
    var secretBase32: String
    var type: OATHType = .totp
    var algorithm: OATHAlgorithm = .sha1
    var digits: Int = 6
    var period: Int = 30
    var counter: UInt32 = 0
    var requireTouch: Bool = false
    var createdAt: Date = Date()
    var updatedAt: Date = Date()

    var credentialID: OATHCredentialID {
        OATHCredentialID(issuer: issuer, accountName: accountName, period: period)
    }

    var normalizedKey: String {
        credentialID.normalizedKey
    }

    var otpAuthURI: String {
        OTPAuthURI.build(from: self)
    }

    var secretData: Data? {
        Base32.decode(secretBase32)
    }
}

// MARK: - YubiKey Device & Profile

struct ConnectedYubiKey: Equatable, Hashable {
    let slotName: String
    let serial: UInt32?
    let firmwareVersion: String
    let formFactor: String
    let oathDeviceID: Data
    let isPasswordProtected: Bool
    let isDemo: Bool

    var serialString: String {
        if let serial {
            return "#\(serial)"
        }
        return oathDeviceID.prefix(4).hexString.uppercased()
    }

    var deviceIdentifier: String {
        if let serial {
            return String(serial)
        }
        return oathDeviceID.hexString
    }
}

struct KeyProfile: Identifiable, Codable, Hashable {
    var id: String { serial }
    let serial: String
    var customName: String
    var firmwareVersion: String
    var formFactor: String
    var lastSeenAt: Date
    var lastOATHSyncAt: Date?
    var lastPasskeyScanAt: Date?
    var isPrimary: Bool

    var displayTitle: String {
        "\(customName) #\(serial)"
    }
}

// MARK: - Key Sync Matrix

enum SyncItemStatus: Hashable {
    case synced
    case missingOnKey
    case onlyOnKey
}

struct SyncDiffItem: Identifiable, Hashable {
    var id: String { normalizedKey }
    let normalizedKey: String
    let issuer: String
    let accountName: String
    let vaultAccount: VaultAccount?
    let hardwareEntry: OATHCodeEntry?
    let status: SyncItemStatus
}

// MARK: - FIDO2 Passkeys Audit

struct PasskeyCredential: Identifiable, Codable, Hashable {
    var id: String { "\(rpID)|\(credentialIDHex)" }
    let rpID: String
    let rpName: String
    let userName: String
    let userDisplayName: String
    let userIDHex: String
    let credentialIDHex: String
    let algorithmCOSE: Int32
    let discoverable: Bool
    let scannedAt: Date

    /// Canonical key used to match the same service+account across two distinct physical keys
    var auditMatchKey: String {
        let user = userName.isEmpty ? userDisplayName : userName
        return "\(rpID.lowercased())::\(user.lowercased())"
    }

    var displayUser: String {
        if !userName.isEmpty { return userName }
        if !userDisplayName.isEmpty { return userDisplayName }
        return String(userIDHex.prefix(12))
    }
}

struct KeyPasskeySnapshot: Codable, Hashable {
    let keySerial: String
    let scannedAt: Date
    let existingCount: Int
    let remainingSlots: Int
    let credentials: [PasskeyCredential]
}

struct PasskeyAuditRow: Identifiable, Hashable {
    var id: String { matchKey }
    let matchKey: String
    let rpID: String
    let rpName: String
    let displayUser: String
    /// keySerial -> PasskeyCredential
    let presenceByKeySerial: [String: PasskeyCredential]
    let registeredKeySerials: [String]

    var missingKeySerials: [String] {
        registeredKeySerials.filter { presenceByKeySerial[$0] == nil }
    }

    var hasDiscrepancy: Bool {
        registeredKeySerials.count >= 2 && !missingKeySerials.isEmpty
    }
}

// MARK: - Vault Container Model (Serialized & Encrypted)

struct TapKeyVaultPayload: Codable {
    var schemaVersion: Int = 1
    var updatedAt: Date = Date()
    var accounts: [VaultAccount] = []
    var keyProfiles: [KeyProfile] = []
    var passkeySnapshots: [String: KeyPasskeySnapshot] = [:]
}

// MARK: - Global Hotkey & Settings

struct HotkeyConfiguration: Codable, Equatable {
    /// Carbon virtual keyCode (default 40 = 'K')
    var keyCode: UInt32 = 40
    /// Carbon modifier flags (default cmdKey | shiftKey = 0x0300)
    var modifiers: UInt32 = 0x0300

    var displayString: String {
        var parts: [String] = []
        if (modifiers & 0x1000) != 0 { parts.append("⌃") }
        if (modifiers & 0x0800) != 0 { parts.append("⌥") }
        if (modifiers & 0x0200) != 0 { parts.append("⇧") }
        if (modifiers & 0x0100) != 0 { parts.append("⌘") }
        parts.append(Self.keyCodeToString(keyCode))
        return parts.joined()
    }

    static func keyCodeToString(_ code: UInt32) -> String {
        let map: [UInt32: String] = [
            0: "A", 1: "S", 2: "D", 3: "F", 4: "H", 5: "G", 6: "Z", 7: "X", 8: "C", 9: "V",
            11: "B", 12: "Q", 13: "W", 14: "E", 15: "R", 16: "Y", 17: "T",
            18: "1", 19: "2", 20: "3", 21: "4", 22: "6", 23: "5", 24: "=", 25: "9", 26: "7",
            27: "-", 28: "8", 29: "0", 31: "O", 32: "U", 34: "I", 35: "P",
            37: "L", 38: "J", 40: "K", 45: "N", 46: "M", 49: "Space"
        ]
        return map[code] ?? "Key(\(code))"
    }
}

enum DockVisibilityMode: String, Codable, CaseIterable, Identifiable {
    case alwaysShow
    case hideWhenWindowClosed

    var id: String { rawValue }

    var title: String {
        switch self {
        case .alwaysShow: return "Always show in Dock"
        case .hideWhenWindowClosed: return "Menu Bar only when window is closed"
        }
    }
}

// MARK: - Helpers

extension Data {
    var hexString: String {
        map { String(format: "%02x", $0) }.joined()
    }

    init?(hexString: String) {
        let cleaned = hexString.replacingOccurrences(of: " ", with: "")
        guard cleaned.count % 2 == 0 else { return nil }
        var bytes = [UInt8]()
        bytes.reserveCapacity(cleaned.count / 2)
        var idx = cleaned.startIndex
        while idx < cleaned.endIndex {
            let next = cleaned.index(idx, offsetBy: 2)
            guard let byte = UInt8(cleaned[idx..<next], radix: 16) else { return nil }
            bytes.append(byte)
            idx = next
        }
        self = Data(bytes)
    }
}
