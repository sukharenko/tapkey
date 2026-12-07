import Foundation
import Security
import LocalAuthentication
import CryptoKit

enum KeychainError: LocalizedError {
    case unexpectedStatus(OSStatus)
    case biometryFailed(String)
    case itemNotFound

    var errorDescription: String? {
        switch self {
        case .unexpectedStatus(let status):
            let msg = SecCopyErrorMessageString(status, nil) as String? ?? "OSStatus \(status)"
            return "Keychain error: \(msg)"
        case .biometryFailed(let msg):
            return "Authentication failed: \(msg)"
        case .itemNotFound:
            return "Secret not found in Keychain."
        }
    }
}

/// Manages the 256-bit local Vault master encryption key and optional cached hardware key PINs
/// strictly in the local macOS Login Keychain (no iCloud / no paid Apple Developer entitlements required),
/// gated by Touch ID / system authentication via LocalAuthentication.
final class KeychainService {
    static let shared = KeychainService()

    private let serviceName = "com.sukharenko.tapkey.vault"
    private let masterKeyAccount = "vault-master-key-v1"
    private let pinServiceName = "com.sukharenko.tapkey.keypins"

    // MARK: - Biometrics / Touch ID

    var canUseBiometrics: Bool {
        let context = LAContext()
        var err: NSError?
        return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &err)
    }

    func authenticateUser(reason: String) async throws {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        var authError: NSError?

        let policy: LAPolicy = context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &authError)
            ? .deviceOwnerAuthenticationWithBiometrics
            : .deviceOwnerAuthentication

        do {
            let success = try await context.evaluatePolicy(policy, localizedReason: reason)
            guard success else {
                throw KeychainError.biometryFailed("Authentication was not approved.")
            }
        } catch {
            if policy == .deviceOwnerAuthenticationWithBiometrics {
                let fallbackCtx = LAContext()
                let fallbackOK = try await fallbackCtx.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason)
                guard fallbackOK else {
                    throw KeychainError.biometryFailed(error.localizedDescription)
                }
            } else {
                throw KeychainError.biometryFailed(error.localizedDescription)
            }
        }
    }

    // MARK: - Local Vault 256-bit Master Key

    func loadOrCreateVaultMasterKey() throws -> SymmetricKey {
        if let existing = try loadMasterKeyData() {
            return SymmetricKey(data: existing)
        }
        let newKey = SymmetricKey(size: .bits256)
        let rawData = newKey.withUnsafeBytes { Data($0) }
        try storeMasterKeyData(rawData)
        return newKey
    }

    func deleteVaultMasterKey() {
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: masterKeyAccount
        ]
        SecItemDelete(deleteQuery as CFDictionary)
    }

    private func loadMasterKeyData() throws -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: masterKeyAccount,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]

        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        if status == errSecItemNotFound {
            return nil
        }
        guard status == errSecSuccess, let data = item as? Data else {
            throw KeychainError.unexpectedStatus(status)
        }
        return data
    }

    private func storeMasterKeyData(_ data: Data) throws {
        deleteVaultMasterKey()

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: serviceName,
            kSecAttrAccount as String: masterKeyAccount,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]

        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    // MARK: - Cached Hardware Key PINs / OATH Passwords

    enum PinKind: String {
        case oathPassword = "oath"
        case fido2PIN = "fido2"
    }

    func saveKeySecret(_ secret: String, kind: PinKind, keyIdentifier: String) throws {
        let account = "\(kind.rawValue):\(keyIdentifier)"
        deleteKeySecret(kind: kind, keyIdentifier: keyIdentifier)

        let addQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pinServiceName,
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(secret.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw KeychainError.unexpectedStatus(status)
        }
    }

    func loadKeySecret(kind: PinKind, keyIdentifier: String) -> String? {
        let account = "\(kind.rawValue):\(keyIdentifier)"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pinServiceName,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        guard status == errSecSuccess, let data = item as? Data else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    func deleteKeySecret(kind: PinKind, keyIdentifier: String) {
        let account = "\(kind.rawValue):\(keyIdentifier)"
        let deleteQuery: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: pinServiceName,
            kSecAttrAccount as String: account
        ]
        SecItemDelete(deleteQuery as CFDictionary)
    }
}
