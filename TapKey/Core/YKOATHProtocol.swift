import Foundation
import CommonCrypto
import CryptoKit

// MARK: - APDU Types & Errors

enum YKOATHError: LocalizedError, Equatable {
    case noKeyConnected
    case sessionFailed(String)
    case appletNotFound
    case authRequired
    case wrongPassword
    case touchRequired
    case touchTimedOut
    case storageFull
    case credentialNotFound
    case invalidResponse(String)
    case statusWord(UInt16)

    var errorDescription: String? {
        switch self {
        case .noKeyConnected: return "No YubiKey connected."
        case .sessionFailed(let msg): return "SmartCard session failed: \(msg)"
        case .appletNotFound: return "YubiKey OATH applet was not found on this smart card."
        case .authRequired: return "This YubiKey OATH applet is protected by a password."
        case .wrongPassword: return "Incorrect YubiKey OATH password."
        case .touchRequired: return "Touch your YubiKey to generate this code."
        case .touchTimedOut: return "YubiKey touch timed out."
        case .storageFull: return "YubiKey OATH storage is full (max credentials reached)."
        case .credentialNotFound: return "Account was not found on the YubiKey."
        case .invalidResponse(let msg): return "Invalid YubiKey response: \(msg)"
        case .statusWord(let sw): return String(format: "YubiKey returned error status 0x%04X.", sw)
        }
    }
}

struct APDUResponse {
    let data: Data
    let sw1: UInt8
    let sw2: UInt8

    var statusWord: UInt16 {
        (UInt16(sw1) << 8) | UInt16(sw2)
    }

    var isSuccess: Bool {
        statusWord == 0x9000
    }

    var hasMoreBytes: Bool {
        sw1 == 0x61
    }

    init(raw: Data) throws {
        guard raw.count >= 2 else {
            throw YKOATHError.invalidResponse("APDU response shorter than 2 bytes.")
        }
        let payloadEnd = raw.count - 2
        self.data = raw.prefix(payloadEnd)
        self.sw1 = raw[raw.startIndex + payloadEnd]
        self.sw2 = raw[raw.startIndex + payloadEnd + 1]
    }
}

// MARK: - Protocol Constants & Builders

enum YKOATHProtocol {
    // Application Identifiers (AIDs)
    static let oathAID = Data([0xA0, 0x00, 0x00, 0x05, 0x27, 0x21, 0x01])
    static let managementAID = Data([0xA0, 0x00, 0x00, 0x05, 0x27, 0x47, 0x11, 0x17])

    // Instructions
    enum INS: UInt8 {
        case put = 0x01
        case delete = 0x02
        case setCode = 0x03
        case validate = 0x04
        case reset = 0x05
        case rename = 0x06
        case list = 0xA1
        case calculate = 0xA2
        case calculateAll = 0xA4
        case sendRemaining = 0xA5
        case readConfig = 0x1D
    }

    // TLV Tags
    enum Tag: UInt8 {
        case name = 0x71
        case nameList = 0x72
        case key = 0x73
        case challenge = 0x74
        case response = 0x75
        case truncatedResponse = 0x76
        case hotpResponse = 0x77
        case property = 0x78
        case version = 0x79
        case imf = 0x7A
        case algorithm = 0x7B
        case touchResponse = 0x7C
    }

    // Properties
    static let propertyRequireTouch: UInt8 = 0x02

    // MARK: APDU Framing

    static func buildAPDU(cla: UInt8 = 0x00, ins: UInt8, p1: UInt8 = 0x00, p2: UInt8 = 0x00, data: Data = Data()) -> Data {
        var apdu = Data([cla, ins, p1, p2])
        if !data.isEmpty {
            apdu.append(UInt8(data.count))
            apdu.append(data)
        }
        return apdu
    }

    // MARK: Management Applet Commands

    static func selectManagementAppletAPDU() -> Data {
        buildAPDU(cla: 0x00, ins: 0xA4, p1: 0x04, p2: 0x00, data: managementAID)
    }

    static func readManagementConfigAPDU() -> Data {
        buildAPDU(cla: 0x00, ins: INS.readConfig.rawValue, p1: 0x00, p2: 0x00)
    }

    struct ManagementDeviceInfo: Equatable {
        let serial: UInt32?
        let firmwareVersion: String
        let formFactor: String
    }

    static func parseManagementConfig(_ data: Data) throws -> ManagementDeviceInfo {
        let tags = try TLVParser.parseManagementConfig(data)

        var serial: UInt32?
        if let serialData = tags[0x02], serialData.count == 4 {
            serial = serialData.withUnsafeBytes { ptr in
                ptr.load(as: UInt32.self).bigEndian
            }
        }

        var firmware = "5.x"
        if let verData = tags[0x05], verData.count >= 3 {
            firmware = "\(verData[0]).\(verData[1]).\(verData[2])"
        }

        var formFactor = "YubiKey 5"
        if let ffData = tags[0x04], let ff = ffData.first {
            switch ff & 0x0F {
            case 0x01: formFactor = "YubiKey 5 USB-A"
            case 0x02: formFactor = "YubiKey 5 Nano"
            case 0x03: formFactor = "YubiKey 5C"
            case 0x04: formFactor = "YubiKey 5C Nano"
            case 0x05: formFactor = "YubiKey 5Ci"
            case 0x06: formFactor = "YubiKey Bio USB-A"
            case 0x07: formFactor = "YubiKey Bio USB-C"
            default: formFactor = "YubiKey 5 Series"
            }
        }

        return ManagementDeviceInfo(serial: serial, firmwareVersion: firmware, formFactor: formFactor)
    }

    // MARK: OATH Applet Commands

    static func selectOATHAppletAPDU() -> Data {
        buildAPDU(cla: 0x00, ins: 0xA4, p1: 0x04, p2: 0x00, data: oathAID)
    }

    struct SelectOATHResponse: Equatable {
        let version: String
        let deviceID: Data
        let challenge: Data?
        let algorithm: OATHAlgorithm?
    }

    static func parseSelectOATHResponse(_ data: Data) throws -> SelectOATHResponse {
        let items = try TLVParser.parse(data)
        var version = "5.0.0"
        var deviceID = Data()
        var challenge: Data?
        var algorithm: OATHAlgorithm?

        for item in items {
            switch item.tag {
            case Tag.version.rawValue:
                if item.value.count >= 3 {
                    version = "\(item.value[0]).\(item.value[1]).\(item.value[2])"
                }
            case Tag.name.rawValue:
                deviceID = item.value
            case Tag.challenge.rawValue:
                challenge = item.value
            case Tag.algorithm.rawValue:
                if let byte = item.value.first {
                    algorithm = OATHAlgorithm(rawValue: byte)
                }
            default:
                break
            }
        }

        return SelectOATHResponse(version: version, deviceID: deviceID, challenge: challenge, algorithm: algorithm)
    }

    // MARK: LIST (INS 0xA1)

    static func listAPDU() -> Data {
        buildAPDU(ins: INS.list.rawValue)
    }

    struct ListedCredential: Equatable {
        let type: OATHType
        let algorithm: OATHAlgorithm
        let credentialID: OATHCredentialID
    }

    static func parseListResponse(_ data: Data) throws -> [ListedCredential] {
        let items = try TLVParser.parse(data)
        var result: [ListedCredential] = []
        for item in items where item.tag == Tag.nameList.rawValue {
            guard item.value.count >= 2 else { continue }
            let typeAlgo = item.value[0]
            let type = OATHType(rawValue: typeAlgo & 0xF0) ?? .totp
            let algo = OATHAlgorithm(rawValue: typeAlgo & 0x0F) ?? .sha1
            let nameData = item.value.dropFirst()
            result.append(ListedCredential(type: type, algorithm: algo, credentialID: OATHCredentialID(rawName: Data(nameData))))
        }
        return result
    }

    // MARK: CALCULATE ALL (INS 0xA4, P2 = 0x01 truncated) & SEND REMAINING (0xA5)

    static func calculateAllAPDU(timestamp: Date = Date(), period: Int = 30) -> Data {
        let challenge = totpChallengeBytes(timestamp: timestamp, period: period)
        let payload = TLVParser.encode(tag: Tag.challenge.rawValue, value: challenge)
        return buildAPDU(ins: INS.calculateAll.rawValue, p1: 0x00, p2: 0x01, data: payload)
    }

    static func sendRemainingAPDU() -> Data {
        buildAPDU(ins: INS.sendRemaining.rawValue)
    }

    static func parseCalculateAllResponse(_ data: Data, referenceDate: Date = Date()) throws -> [OATHCodeEntry] {
        let items = try TLVParser.parse(data)
        var entries: [OATHCodeEntry] = []

        var i = 0
        while i < items.count {
            let item = items[i]
            if item.tag == Tag.name.rawValue {
                let credID = OATHCredentialID(rawName: item.value)
                let period = credID.period
                let step = floor(referenceDate.timeIntervalSince1970 / Double(period))
                let validFrom = Date(timeIntervalSince1970: step * Double(period))
                let validUntil = Date(timeIntervalSince1970: (step + 1) * Double(period))

                var type: OATHType = .totp
                var digits = 6
                var requireTouch = false
                var code: String? = nil

                if i + 1 < items.count {
                    let next = items[i + 1]
                    switch next.tag {
                    case Tag.truncatedResponse.rawValue:
                        if let parsed = decodeTruncatedCode(next.value) {
                            digits = parsed.digits
                            code = parsed.code
                        }
                        i += 2
                    case Tag.touchResponse.rawValue:
                        requireTouch = true
                        if let d = next.value.first, d == 6 || d == 8 { digits = Int(d) }
                        i += 2
                    case Tag.hotpResponse.rawValue:
                        type = .hotp
                        if let d = next.value.first, d == 6 || d == 8 { digits = Int(d) }
                        i += 2
                    default:
                        i += 1
                    }
                } else {
                    i += 1
                }

                entries.append(OATHCodeEntry(
                    credentialID: credID,
                    type: type,
                    algorithm: .sha1,
                    digits: digits,
                    requireTouch: requireTouch,
                    code: code,
                    validFrom: validFrom,
                    validUntil: validUntil
                ))
            } else {
                i += 1
            }
        }
        return entries
    }

    // MARK: CALCULATE (Single credential — INS 0xA2, P2 = 0x01)

    static func calculateAPDU(credentialName: Data, timestamp: Date = Date(), period: Int = 30, type: OATHType = .totp) -> Data {
        var payload = TLVParser.encode(tag: Tag.name.rawValue, value: credentialName)
        if type == .totp {
            let challenge = totpChallengeBytes(timestamp: timestamp, period: period)
            payload.append(TLVParser.encode(tag: Tag.challenge.rawValue, value: challenge))
        } else {
            payload.append(TLVParser.encode(tag: Tag.challenge.rawValue, value: Data()))
        }
        return buildAPDU(ins: INS.calculate.rawValue, p1: 0x00, p2: 0x01, data: payload)
    }

    static func parseCalculateResponse(_ data: Data) throws -> (digits: Int, code: String) {
        let items = try TLVParser.parse(data)
        for item in items where item.tag == Tag.truncatedResponse.rawValue {
            if let decoded = decodeTruncatedCode(item.value) {
                return decoded
            }
        }
        throw YKOATHError.invalidResponse("Missing truncated response TLV (0x76).")
    }

    // MARK: PUT (INS 0x01)

    static func putAPDU(account: VaultAccount) throws -> Data {
        guard var keyBytes = account.secretData, !keyBytes.isEmpty else {
            throw OTPAuthURIError.invalidSecret
        }

        // Per YKOATH spec, secret keys longer than the HMAC block size (64B for SHA1/256, 128B for SHA512) are hashed first,
        // and keys shorter than 14 bytes are zero-padded to 14 bytes.
        let blockSize = account.algorithm == .sha512 ? 128 : 64
        if keyBytes.count > blockSize {
            switch account.algorithm {
            case .sha1:
                var digest = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
                keyBytes.withUnsafeBytes { _ = CC_SHA1($0.baseAddress, CC_LONG(keyBytes.count), &digest) }
                keyBytes = Data(digest)
            case .sha256:
                keyBytes = Data(SHA256.hash(data: keyBytes))
            case .sha512:
                keyBytes = Data(SHA512.hash(data: keyBytes))
            }
        }
        if keyBytes.count < 14 {
            keyBytes.append(Data(repeating: 0x00, count: 14 - keyBytes.count))
        }

        var payload = Data()
        payload.append(TLVParser.encode(tag: Tag.name.rawValue, value: account.credentialID.rawName))

        var keyField = Data([account.type.rawValue | account.algorithm.rawValue, UInt8(account.digits)])
        keyField.append(keyBytes)
        payload.append(TLVParser.encode(tag: Tag.key.rawValue, value: keyField))

        if account.requireTouch {
            payload.append(Data([Tag.property.rawValue, propertyRequireTouch]))
        }

        if account.type == .hotp && account.counter > 0 {
            var bigEndianCounter = account.counter.bigEndian
            let imfData = Data(bytes: &bigEndianCounter, count: 4)
            payload.append(TLVParser.encode(tag: Tag.imf.rawValue, value: imfData))
        }

        return buildAPDU(ins: INS.put.rawValue, data: payload)
    }

    // MARK: DELETE (INS 0x02) & RENAME (INS 0x06, FW 5.3.1+)

    static func deleteAPDU(credentialName: Data) -> Data {
        let payload = TLVParser.encode(tag: Tag.name.rawValue, value: credentialName)
        return buildAPDU(ins: INS.delete.rawValue, data: payload)
    }

    static func renameAPDU(oldName: Data, newName: Data) -> Data {
        var payload = Data()
        payload.append(TLVParser.encode(tag: Tag.name.rawValue, value: oldName))
        payload.append(TLVParser.encode(tag: Tag.name.rawValue, value: newName))
        return buildAPDU(ins: INS.rename.rawValue, data: payload)
    }

    // MARK: SET CODE (INS 0x03) & VALIDATE (INS 0x04)

    /// Derives the 16-byte YKOATH authentication key using PBKDF2-HMAC-SHA1 (1000 iterations, salt = deviceID).
    static func deriveOATHKey(password: String, deviceID: Data) -> Data {
        let passwordData = Data(password.utf8)
        var derived = [UInt8](repeating: 0, count: 16)
        _ = passwordData.withUnsafeBytes { pwPtr in
            deviceID.withUnsafeBytes { saltPtr in
                CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2),
                    pwPtr.bindMemory(to: Int8.self).baseAddress,
                    passwordData.count,
                    saltPtr.bindMemory(to: UInt8.self).baseAddress,
                    deviceID.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1),
                    1000,
                    &derived,
                    derived.count
                )
            }
        }
        return Data(derived)
    }

    static func hmacSHA1(key: Data, message: Data) -> Data {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA1_DIGEST_LENGTH))
        key.withUnsafeBytes { keyPtr in
            message.withUnsafeBytes { msgPtr in
                CCHmac(
                    CCHmacAlgorithm(kCCHmacAlgSHA1),
                    keyPtr.baseAddress,
                    key.count,
                    msgPtr.baseAddress,
                    message.count,
                    &mac
                )
            }
        }
        return Data(mac)
    }

    static func validateAPDU(password: String, deviceID: Data, cardChallenge: Data) -> (apdu: Data, expectedCardResponse: Data) {
        let key = deriveOATHKey(password: password, deviceID: deviceID)
        let responseToCard = hmacSHA1(key: key, message: cardChallenge)

        var hostChallengeBytes = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, hostChallengeBytes.count, &hostChallengeBytes)
        let hostChallenge = Data(hostChallengeBytes)
        let expectedCardResponse = hmacSHA1(key: key, message: hostChallenge)

        var payload = Data()
        payload.append(TLVParser.encode(tag: Tag.response.rawValue, value: responseToCard))
        payload.append(TLVParser.encode(tag: Tag.challenge.rawValue, value: hostChallenge))
        return (buildAPDU(ins: INS.validate.rawValue, data: payload), expectedCardResponse)
    }

    static func setCodeAPDU(password: String?, deviceID: Data) -> Data {
        guard let password, !password.isEmpty else {
            // Clear OATH password: empty key tag
            return buildAPDU(ins: INS.setCode.rawValue, data: TLVParser.encode(tag: Tag.key.rawValue, value: Data()))
        }

        let key = deriveOATHKey(password: password, deviceID: deviceID)
        var challengeBytes = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, challengeBytes.count, &challengeBytes)
        let challenge = Data(challengeBytes)
        let response = hmacSHA1(key: key, message: challenge)

        var keyField = Data([OATHType.totp.rawValue | OATHAlgorithm.sha1.rawValue])
        keyField.append(key)

        var payload = Data()
        payload.append(TLVParser.encode(tag: Tag.key.rawValue, value: keyField))
        payload.append(TLVParser.encode(tag: Tag.challenge.rawValue, value: challenge))
        payload.append(TLVParser.encode(tag: Tag.response.rawValue, value: response))
        return buildAPDU(ins: INS.setCode.rawValue, data: payload)
    }

    // MARK: Helpers

    static func totpChallengeBytes(timestamp: Date, period: Int = 30) -> Data {
        let counter = UInt64(floor(timestamp.timeIntervalSince1970 / Double(max(1, period))))
        var bigEndian = counter.bigEndian
        return Data(bytes: &bigEndian, count: 8)
    }

    static func decodeTruncatedCode(_ value: Data) -> (digits: Int, code: String)? {
        guard value.count >= 5 else { return nil }
        let digits = Int(value[0])
        guard digits == 6 || digits == 8 else { return nil }
        let rawInt: UInt32 = (UInt32(value[1]) << 24)
            | (UInt32(value[2]) << 16)
            | (UInt32(value[3]) << 8)
            | UInt32(value[4])
        let masked = rawInt & 0x7FFF_FFFF
        let modulus: UInt32 = digits == 8 ? 100_000_000 : 1_000_000
        let numericCode = masked % modulus
        let formatted = String(format: "%0\(digits)u", numericCode)
        return (digits, formatted)
    }

    /// Maps non-9000 YKOATH status words to semantic errors.
    static func mapStatusWord(_ sw: UInt16) -> YKOATHError {
        switch sw {
        case 0x6982: return .authRequired
        case 0x6985: return .touchTimedOut
        case 0x6A82: return .appletNotFound
        case 0x6A84: return .storageFull
        case 0x6A80: return .wrongPassword
        case 0x6984: return .credentialNotFound
        default: return .statusWord(sw)
        }
    }
}
