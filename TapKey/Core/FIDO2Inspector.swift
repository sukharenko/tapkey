import Foundation
import AppKit

enum FIDO2Error: LocalizedError {
    case inputMonitoringDenied
    case noDeviceFound
    case openFailed(String)
    case pinRequired
    case pinInvalid(retriesLeft: Int?)
    case credManUnsupported
    case operationFailed(String)

    var errorDescription: String? {
        switch self {
        case .inputMonitoringDenied:
            return "Input Monitoring permission is required to read FIDO2 Passkeys over USB HID."
        case .noDeviceFound:
            return "No FIDO2 security key detected."
        case .openFailed(let msg):
            return "Could not open FIDO2 device: \(msg)"
        case .pinRequired:
            return "A FIDO2 PIN is required to enumerate resident Passkeys."
        case .pinInvalid(let retries):
            if let retries {
                return "Invalid FIDO2 PIN (\(retries) attempts remaining)."
            }
            return "Invalid FIDO2 PIN."
        case .credManUnsupported:
            return "This security key does not support FIDO2 Credential Management."
        case .operationFailed(let msg):
            return "FIDO2 error: \(msg)"
        }
    }
}

/// Native C-interop wrapper around `libfido2` for inspecting and deleting FIDO2 Discoverable Credentials (Passkeys).
final class FIDO2Inspector {
    private static var initialized = false

    init() {
        if !Self.initialized {
            fido_init(0)
            Self.initialized = true
        }
    }

    // MARK: - macOS Input Monitoring Permission

    var hasInputMonitoringPermission: Bool {
        IOHIDCheckAccess(kIOHIDRequestTypeListenEvent) == kIOHIDAccessTypeGranted
    }

    @discardableResult
    func requestInputMonitoringPermission() -> Bool {
        IOHIDRequestAccess(kIOHIDRequestTypeListenEvent)
    }

    func openInputMonitoringSettings() {
        if let url = URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_ListenEvent") {
            NSWorkspace.shared.open(url)
        }
    }

    // MARK: - Device Discovery & Passkey Enumeration

    func scanPasskeys(pin: String, keySerial: String) async throws -> KeyPasskeySnapshot {
        guard !pin.isEmpty else {
            throw FIDO2Error.pinRequired
        }

        return try await Task.detached(priority: .userInitiated) {
            let maxDevices = 16
            var devList = fido_dev_info_new(maxDevices)
            defer { fido_dev_info_free(&devList, maxDevices) }
            guard let devList else {
                throw FIDO2Error.operationFailed("Failed to allocate device list.")
            }

            var foundCount: Int = 0
            let manifestStatus = fido_dev_info_manifest(devList, maxDevices, &foundCount)
            guard manifestStatus == FIDO_OK else {
                throw FIDO2Error.operationFailed(Self.errorString(manifestStatus))
            }
            guard foundCount > 0 else {
                throw FIDO2Error.noDeviceFound
            }

            // Pick first YubiKey or fallback to first FIDO2 HID device
            var selectedPath: String?
            for idx in 0..<foundCount {
                guard let info = fido_dev_info_ptr(devList, idx) else { continue }
                let path = fido_dev_info_path(info).map { String(cString: $0) } ?? ""
                let product = fido_dev_info_product_string(info).map { String(cString: $0) } ?? ""
                if product.lowercased().contains("yubikey") {
                    selectedPath = path
                    break
                }
                if selectedPath == nil && !path.isEmpty {
                    selectedPath = path
                }
            }

            guard let devicePath = selectedPath else {
                throw FIDO2Error.noDeviceFound
            }

            var dev = fido_dev_new()
            defer {
                if dev != nil {
                    _ = fido_dev_close(dev)
                    fido_dev_free(&dev)
                }
            }
            guard let dev else {
                throw FIDO2Error.operationFailed("Failed to allocate FIDO device.")
            }

            let openStatus = fido_dev_open(dev, devicePath)
            guard openStatus == FIDO_OK else {
                if openStatus == FIDO_ERR_INTERNAL || openStatus == FIDO_ERR_TX {
                    throw FIDO2Error.inputMonitoringDenied
                }
                throw FIDO2Error.openFailed(Self.errorString(openStatus))
            }

            // 1. Metadata
            var metadata = fido_credman_metadata_new()
            defer { fido_credman_metadata_free(&metadata) }
            guard let metadata else {
                throw FIDO2Error.operationFailed("Failed to allocate metadata.")
            }

            let metaStatus = pin.withCString { pinCStr in
                fido_credman_get_dev_metadata(dev, metadata, pinCStr)
            }
            if metaStatus != FIDO_OK {
                throw Self.mapFidoError(status: metaStatus, dev: dev)
            }

            let existingCount = Int(fido_credman_rk_existing(metadata))
            let remainingSlots = Int(fido_credman_rk_remaining(metadata))

            if existingCount == 0 {
                return KeyPasskeySnapshot(
                    keySerial: keySerial,
                    scannedAt: Date(),
                    existingCount: 0,
                    remainingSlots: remainingSlots,
                    credentials: []
                )
            }

            // 2. Relying Parties
            var rpList = fido_credman_rp_new()
            defer { fido_credman_rp_free(&rpList) }
            guard let rpList else {
                throw FIDO2Error.operationFailed("Failed to allocate RP list.")
            }

            let rpStatus = pin.withCString { pinCStr in
                fido_credman_get_dev_rp(dev, rpList, pinCStr)
            }
            guard rpStatus == FIDO_OK else {
                throw Self.mapFidoError(status: rpStatus, dev: dev)
            }

            let rpCount = fido_credman_rp_count(rpList)
            var collected: [PasskeyCredential] = []
            let now = Date()

            // 3. Resident Keys per RP
            for rpIdx in 0..<rpCount {
                guard let rpIDPtr = fido_credman_rp_id(rpList, rpIdx) else { continue }
                let rpID = String(cString: rpIDPtr)
                let rpName = fido_credman_rp_name(rpList, rpIdx).map { String(cString: $0) } ?? rpID

                var rkList = fido_credman_rk_new()
                defer { fido_credman_rk_free(&rkList) }
                guard let rkList else { continue }

                let rkStatus = rpID.withCString { rpCStr in
                    pin.withCString { pinCStr in
                        fido_credman_get_dev_rk(dev, rpCStr, rkList, pinCStr)
                    }
                }
                guard rkStatus == FIDO_OK else { continue }

                let rkCount = fido_credman_rk_count(rkList)
                for rkIdx in 0..<rkCount {
                    guard let cred = fido_credman_rk(rkList, rkIdx) else { continue }
                    let userName = fido_cred_user_name(cred).map { String(cString: $0) } ?? ""
                    let displayName = fido_cred_display_name(cred).map { String(cString: $0) } ?? ""

                    let userIDData: Data
                    if let uPtr = fido_cred_user_id_ptr(cred) {
                        userIDData = Data(bytes: uPtr, count: fido_cred_user_id_len(cred))
                    } else {
                        userIDData = Data()
                    }

                    let credIDData: Data
                    if let cPtr = fido_cred_id_ptr(cred) {
                        credIDData = Data(bytes: cPtr, count: fido_cred_id_len(cred))
                    } else {
                        credIDData = Data()
                    }

                    let alg = fido_cred_type(cred)
                    collected.append(PasskeyCredential(
                        rpID: rpID,
                        rpName: rpName.isEmpty ? rpID : rpName,
                        userName: userName,
                        userDisplayName: displayName,
                        userIDHex: userIDData.hexString,
                        credentialIDHex: credIDData.hexString,
                        algorithmCOSE: alg,
                        discoverable: true,
                        scannedAt: now
                    ))
                }
            }

            collected.sort {
                if $0.rpID.localizedCaseInsensitiveCompare($1.rpID) == .orderedSame {
                    return $0.displayUser.localizedCaseInsensitiveCompare($1.displayUser) == .orderedAscending
                }
                return $0.rpID.localizedCaseInsensitiveCompare($1.rpID) == .orderedAscending
            }

            return KeyPasskeySnapshot(
                keySerial: keySerial,
                scannedAt: now,
                existingCount: existingCount,
                remainingSlots: remainingSlots,
                credentials: collected
            )
        }.value
    }

    func deletePasskey(credentialIDHex: String, pin: String) async throws {
        guard let credIDData = Data(hexString: credentialIDHex), !credIDData.isEmpty else {
            throw FIDO2Error.operationFailed("Invalid credential ID.")
        }

        try await Task.detached(priority: .userInitiated) {
            let maxDevices = 16
            var devList = fido_dev_info_new(maxDevices)
            defer { fido_dev_info_free(&devList, maxDevices) }
            guard let devList else { throw FIDO2Error.noDeviceFound }

            var foundCount: Int = 0
            guard fido_dev_info_manifest(devList, maxDevices, &foundCount) == FIDO_OK, foundCount > 0,
                  let info = fido_dev_info_ptr(devList, 0),
                  let pathPtr = fido_dev_info_path(info) else {
                throw FIDO2Error.noDeviceFound
            }

            var dev = fido_dev_new()
            defer {
                if dev != nil {
                    _ = fido_dev_close(dev)
                    fido_dev_free(&dev)
                }
            }
            guard let dev, fido_dev_open(dev, pathPtr) == FIDO_OK else {
                throw FIDO2Error.openFailed("Unable to open FIDO2 device.")
            }

            let status = credIDData.withUnsafeBytes { bytes in
                pin.withCString { pinCStr in
                    fido_credman_del_dev_rk(
                        dev,
                        bytes.bindMemory(to: UInt8.self).baseAddress,
                        credIDData.count,
                        pinCStr
                    )
                }
            }
            if status != FIDO_OK {
                throw Self.mapFidoError(status: status, dev: dev)
            }
        }.value
    }

    // MARK: - Demo Snapshots for UI Preview

    static func makeDemoSnapshots() -> (primary: KeyPasskeySnapshot, backup: KeyPasskeySnapshot) {
        let now = Date()
        let shared: [(String, String, String)] = [
            ("github.com", "GitHub", "alex@tapkey.app"),
            ("google.com", "Google", "alex.dev@gmail.com"),
            ("apple.com", "Apple ID", "alex@icloud.com"),
            ("1password.com", "1Password", "alex@tapkey.app"),
            ("dash.cloudflare.com", "Cloudflare", "infra@tapkey.app")
        ]
        let primaryOnly: [(String, String, String)] = [
            ("stripe.com", "Stripe Dashboard", "billing@tapkey.app"),
            ("linear.app", "Linear", "alex@tapkey.app"),
            ("aws.amazon.com", "AWS Root", "root@tapkey.app")
        ]
        let backupOnly: [(String, String, String)] = [
            ("gitlab.com", "GitLab", "alex-backup@tapkey.app")
        ]

        func makeCred(_ item: (String, String, String), suffix: String) -> PasskeyCredential {
            PasskeyCredential(
                rpID: item.0,
                rpName: item.1,
                userName: item.2,
                userDisplayName: item.2,
                userIDHex: Data("\(item.0)-\(item.2)".utf8).hexString,
                credentialIDHex: Data("\(item.0)-\(item.2)-\(suffix)".utf8).hexString,
                algorithmCOSE: -7,
                discoverable: true,
                scannedAt: now
            )
        }

        let primaryCreds = (shared + primaryOnly).map { makeCred($0, suffix: "key1") }
        let backupCreds = (shared + backupOnly).map { makeCred($0, suffix: "key2") }

        let primarySnap = KeyPasskeySnapshot(
            keySerial: "28491042",
            scannedAt: now.addingTimeInterval(-3600),
            existingCount: primaryCreds.count,
            remainingSlots: 100 - primaryCreds.count,
            credentials: primaryCreds
        )
        let backupSnap = KeyPasskeySnapshot(
            keySerial: "28499811",
            scannedAt: now.addingTimeInterval(-86400 * 3),
            existingCount: backupCreds.count,
            remainingSlots: 100 - backupCreds.count,
            credentials: backupCreds
        )
        return (primarySnap, backupSnap)
    }

    // MARK: - Error Mapping

    private static func errorString(_ code: Int32) -> String {
        if let ptr = fido_strerr(code) {
            return String(cString: ptr)
        }
        return "Code \(code)"
    }

    private static func mapFidoError(status: Int32, dev: OpaquePointer) -> FIDO2Error {
        switch status {
        case FIDO_ERR_PIN_INVALID:
            var retries: Int32 = -1
            if fido_dev_get_retry_count(dev, &retries) == FIDO_OK && retries >= 0 {
                return .pinInvalid(retriesLeft: Int(retries))
            }
            return .pinInvalid(retriesLeft: nil)
        case FIDO_ERR_PIN_REQUIRED:
            return .pinRequired
        case FIDO_ERR_UNSUPPORTED_OPTION, FIDO_ERR_INVALID_COMMAND:
            return .credManUnsupported
        default:
            return .operationFailed(errorString(status))
        }
    }
}
