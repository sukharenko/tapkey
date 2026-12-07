import XCTest
@testable import TapKey

final class TapKeyCoreTests: XCTestCase {

    // MARK: - Base32 Tests

    func testBase32EncodeDecodeRoundTrip() {
        let original = Data("Hello, TapKey!".utf8)
        let encoded = Base32.encode(original)
        XCTAssertEqual(encoded, "JBSWY3DPFQQFIYLQJNSXSII")
        let decoded = Base32.decode(encoded)
        XCTAssertEqual(decoded, original)
    }

    func testBase32DecodesWithSpacesAndPadding() {
        let decoded = Base32.decode("jbsw y3dp ehpk-3pxp====")
        XCTAssertEqual(decoded, Data([0x48, 0x65, 0x6C, 0x6C, 0x6F, 0x21, 0xDE, 0xAD, 0xBE, 0xEF]))
    }

    // MARK: - OTPAuth URI Tests

    func testOTPAuthURIParseAndBuild() throws {
        let uri = "otpauth://totp/GitHub:alex%40tapkey.app?secret=JBSWY3DPEHPK3PXP&issuer=GitHub&algorithm=SHA256&digits=8&period=60&touch=true"
        let account = try OTPAuthURI.parse(uri)
        XCTAssertEqual(account.issuer, "GitHub")
        XCTAssertEqual(account.accountName, "alex@tapkey.app")
        XCTAssertEqual(account.type, .totp)
        XCTAssertEqual(account.algorithm, .sha256)
        XCTAssertEqual(account.digits, 8)
        XCTAssertEqual(account.period, 60)
        XCTAssertTrue(account.requireTouch)

        let rebuilt = OTPAuthURI.build(from: account)
        let reparsed = try OTPAuthURI.parse(rebuilt)
        XCTAssertEqual(reparsed.issuer, account.issuer)
        XCTAssertEqual(reparsed.accountName, account.accountName)
        XCTAssertEqual(reparsed.secretBase32, account.secretBase32)
        XCTAssertEqual(reparsed.algorithm, account.algorithm)
        XCTAssertEqual(reparsed.digits, account.digits)
        XCTAssertEqual(reparsed.period, account.period)
        XCTAssertEqual(reparsed.requireTouch, account.requireTouch)
    }

    // MARK: - TLV & YKOATH Protocol Tests

    func testTLVEncodeAndParse() throws {
        var payload = Data()
        payload.append(TLVParser.encode(tag: 0x71, value: Data("GitHub:alex".utf8)))
        payload.append(TLVParser.encode(tag: 0x76, value: Data([0x06, 0x00, 0x01, 0xE2, 0x40])))

        let parsed = try TLVParser.parse(payload)
        XCTAssertEqual(parsed.count, 2)
        XCTAssertEqual(parsed[0].tag, 0x71)
        XCTAssertEqual(String(data: parsed[0].value, encoding: .utf8), "GitHub:alex")
        XCTAssertEqual(parsed[1].tag, 0x76)
        XCTAssertEqual(parsed[1].value.count, 5)
    }

    func testManagementConfigSerialParsing() throws {
        // Total len = 13: tag 0x02 len 4 serial 0x01B2BC22 (28490786), tag 0x05 len 3 fw 5.7.1, tag 0x04 len 1 formFactor 0x03 (5C)
        let raw = Data([
            0x0E,
            0x02, 0x04, 0x01, 0xB2, 0xBC, 0x22,
            0x05, 0x03, 0x05, 0x07, 0x01,
            0x04, 0x01, 0x03
        ])
        let info = try YKOATHProtocol.parseManagementConfig(raw)
        XCTAssertEqual(info.serial, 28_490_786)
        XCTAssertEqual(info.firmwareVersion, "5.7.1")
        XCTAssertEqual(info.formFactor, "YubiKey 5C")
    }

    func testCalculateAllResponseParsing() throws {
        var responseData = Data()
        // Normal TOTP: 123456 = 0x0001E240
        responseData.append(TLVParser.encode(tag: YKOATHProtocol.Tag.name.rawValue, value: Data("GitHub:alex".utf8)))
        responseData.append(TLVParser.encode(tag: YKOATHProtocol.Tag.truncatedResponse.rawValue, value: Data([0x06, 0x00, 0x01, 0xE2, 0x40])))
        // Touch-required TOTP
        responseData.append(TLVParser.encode(tag: YKOATHProtocol.Tag.name.rawValue, value: Data("AWS:root".utf8)))
        responseData.append(TLVParser.encode(tag: YKOATHProtocol.Tag.touchResponse.rawValue, value: Data([0x06])))

        let entries = try YKOATHProtocol.parseCalculateAllResponse(responseData, referenceDate: Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertEqual(entries.count, 2)
        XCTAssertEqual(entries[0].credentialID.issuer, "GitHub")
        XCTAssertEqual(entries[0].code, "123456")
        XCTAssertFalse(entries[0].requireTouch)

        XCTAssertEqual(entries[1].credentialID.issuer, "AWS")
        XCTAssertNil(entries[1].code)
        XCTAssertTrue(entries[1].requireTouch)
    }

    func testPutAPDUIncludesTouchPropertyAndMinimumKeyLength() throws {
        let acc = VaultAccount(
            issuer: "Stripe",
            accountName: "billing",
            secretBase32: "JBSWY3DP", // 5 bytes -> should pad to 14 bytes
            type: .totp,
            algorithm: .sha1,
            digits: 6,
            period: 30,
            requireTouch: true
        )
        let apdu = try YKOATHProtocol.putAPDU(account: acc)
        XCTAssertEqual(apdu[0], 0x00)
        XCTAssertEqual(apdu[1], YKOATHProtocol.INS.put.rawValue)
        // Ends with property tag 0x78 + requireTouch 0x02
        XCTAssertEqual(apdu.suffix(2), Data([0x78, 0x02]))
    }

    func testRenameAPDUEncoding() throws {
        let oldName = Data("OldIssuer:user".utf8)
        let newName = Data("NewIssuer:user".utf8)
        let apdu = YKOATHProtocol.renameAPDU(oldName: oldName, newName: newName)
        XCTAssertEqual(apdu[0], 0x00)
        XCTAssertEqual(apdu[1], YKOATHProtocol.INS.rename.rawValue)
        let payload = Data(apdu.dropFirst(5))
        let tlvs = try TLVParser.parse(payload)
        XCTAssertEqual(tlvs.count, 2)
        XCTAssertEqual(tlvs[0].tag, YKOATHProtocol.Tag.name.rawValue)
        XCTAssertEqual(tlvs[0].value, oldName)
        XCTAssertEqual(tlvs[1].tag, YKOATHProtocol.Tag.name.rawValue)
        XCTAssertEqual(tlvs[1].value, newName)
    }

    // MARK: - Argon2id + AES-256-GCM Backup Encryption Tests

    func testArgon2idDeterministicDerivation() {
        let pw = Data("correct-horse-battery-staple".utf8)
        let salt = Data("0123456789abcdef".utf8)
        let k1 = Argon2id.deriveKey(password: pw, salt: salt, params: .fastForTests)
        let k2 = Argon2id.deriveKey(password: pw, salt: salt, params: .fastForTests)
        let k3 = Argon2id.deriveKey(password: Data("wrong-passphrase".utf8), salt: salt, params: .fastForTests)

        XCTAssertEqual(k1.count, 32)
        XCTAssertEqual(k1, k2)
        XCTAssertNotEqual(k1, k3)
    }

    func testTapKeyBackupEncryptDecryptRoundTrip() throws {
        let sample = Data("{\"accounts\":[\"github\",\"aws\"]}".utf8)
        let archive = try VaultManager.encryptBackupPayload(sample, passphrase: "super-secret-passphrase", kdfParams: .fastForTests)

        let decrypted = try VaultManager.decryptBackupPayload(archive, passphrase: "super-secret-passphrase")
        XCTAssertEqual(decrypted, sample)

        XCTAssertThrowsError(try VaultManager.decryptBackupPayload(archive, passphrase: "wrong-passphrase"))
    }
}
