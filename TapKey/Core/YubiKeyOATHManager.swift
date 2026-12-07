import Foundation
import CryptoTokenKit
import CommonCrypto
import CryptoKit

/// Manages real-time YubiKey CCID detection and YKOATH / Management Applet communication via CryptoTokenKit.
/// Never logs secrets, passwords, or raw APDU payloads containing key material.
@MainActor
final class YubiKeyOATHManager: NSObject, ObservableObject {
    @Published private(set) var connectedKey: ConnectedYubiKey?
    @Published private(set) var entries: [OATHCodeEntry] = []
    @Published private(set) var isScanning: Bool = false
    @Published private(set) var isAwaitingTouchForID: String?
    @Published private(set) var needsOATHPassword: Bool = false
    @Published private(set) var lastError: String?
    @Published var demoModeEnabled: Bool = false {
        didSet {
            if demoModeEnabled {
                loadDemoHardwareState()
            } else {
                connectedKey = nil
                entries = []
                needsOATHPassword = false
                refreshConnectedKey()
            }
        }
    }

    private var slotManager: TKSmartCardSlotManager?
    private var slotObservation: NSKeyValueObservation?
    private var activeSlotName: String?
    private var cachedOATHPasswords: [String: String] = [:] // deviceIdentifier -> password (memory only, optionally backed by Keychain)
    private var refreshTimer: Timer?
    private var lastPeriodStep: Int64 = -1

    /// Callback invoked whenever a physical key connects so VaultManager can register/update its KeyProfile.
    var onKeyDetected: ((ConnectedYubiKey) -> Void)?
    /// Optional lookup for cached OATH password in Keychain (after Touch ID or stored access).
    var passwordProvider: ((String) -> String?)?

    override init() {
        super.init()
        if !CommandLine.arguments.contains("--demo") {
            startSlotMonitoring()
        }
        startTicker()
    }

    deinit {
        refreshTimer?.invalidate()
        slotObservation?.invalidate()
    }

    // MARK: - Slot Monitoring (CryptoTokenKit KVO)

    private func startSlotMonitoring() {
        guard let manager = TKSmartCardSlotManager.default else {
            return
        }
        self.slotManager = manager
        self.slotObservation = manager.observe(\.slotNames, options: [.initial, .new]) { [weak self] _, _ in
            Task { @MainActor in
                self?.handleSlotsChanged()
            }
        }
    }

    private func handleSlotsChanged() {
        guard !demoModeEnabled else { return }
        let slots = slotManager?.slotNames ?? []
        let yubiSlot = slots.first { name in
            let lower = name.lowercased()
            return lower.contains("yubikey") || lower.contains("yubico")
        } ?? slots.first

        if yubiSlot == nil {
            activeSlotName = nil
            connectedKey = nil
            entries = []
            needsOATHPassword = false
            lastError = nil
            return
        }

        activeSlotName = yubiSlot
        refreshConnectedKey()
    }

    private func startTicker() {
        refreshTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in
            Task { @MainActor in
                self?.tick()
            }
        }
    }

    private func tick() {
        let now = Date()
        let step30 = Int64(floor(now.timeIntervalSince1970 / 30.0))
        guard step30 != lastPeriodStep else { return }
        lastPeriodStep = step30

        if demoModeEnabled {
            refreshDemoCodes(at: now)
        } else if connectedKey != nil && !needsOATHPassword && isAwaitingTouchForID == nil {
            Task {
                await refreshCodes()
            }
        }
    }

    // MARK: - Public Operations

    func refreshConnectedKey() {
        if demoModeEnabled {
            loadDemoHardwareState()
            return
        }
        if slotManager == nil {
            startSlotMonitoring()
        }
        let slots = slotManager?.slotNames ?? []
        let yubiSlot = slots.first { name in
            let lower = name.lowercased()
            return lower.contains("yubikey") || lower.contains("yubico")
        } ?? slots.first

        activeSlotName = yubiSlot
        guard let slotName = yubiSlot else {
            connectedKey = nil
            entries = []
            needsOATHPassword = false
            return
        }
        Task {
            await probeAndCalculate(slotName: slotName)
        }
    }

    func unlockOATH(password: String) async throws {
        if demoModeEnabled {
            needsOATHPassword = false
            refreshDemoCodes(at: Date())
            return
        }
        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }
        cachedOATHPasswords[key.deviceIdentifier] = password
        do {
            try await performRefreshCodes(slotName: key.slotName, explicitPassword: password)
            needsOATHPassword = false
            lastError = nil
        } catch {
            cachedOATHPasswords.removeValue(forKey: key.deviceIdentifier)
            throw error
        }
    }

    func refreshCodes() async {
        if demoModeEnabled {
            refreshDemoCodes(at: Date())
            return
        }
        guard let key = connectedKey else { return }
        do {
            try await performRefreshCodes(slotName: key.slotName, explicitPassword: nil)
            lastError = nil
        } catch YKOATHError.authRequired {
            needsOATHPassword = true
        } catch {
            lastError = error.localizedDescription
        }
    }

    /// Calculates a single entry (used for `requireTouch` TOTP and HOTP accounts).
    func calculateSingle(entry: OATHCodeEntry) async throws -> String {
        if demoModeEnabled {
            isAwaitingTouchForID = entry.id
            try? await Task.sleep(nanoseconds: 900_000_000)
            isAwaitingTouchForID = nil
            let generated = Self.computeLocalOTP(
                secret: Data("TAPKEYDEMO\(entry.id)".utf8),
                timestamp: Date(),
                period: entry.credentialID.period,
                digits: entry.digits,
                algorithm: entry.algorithm
            )
            updateEntryCode(id: entry.id, code: generated)
            return generated
        }

        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }
        isAwaitingTouchForID = entry.id
        defer { isAwaitingTouchForID = nil }

        let password = resolvePassword(for: key.deviceIdentifier)
        let now = Date()
        let code = try await runSmartCardSession(slotName: key.slotName) { card in
            let selectResp = try await Self.selectOATH(card: card)
            if let challenge = selectResp.challenge {
                guard let pw = password else { throw YKOATHError.authRequired }
                try await Self.validateOATH(card: card, password: pw, deviceID: selectResp.deviceID, challenge: challenge)
            }
            let apdu = YKOATHProtocol.calculateAPDU(
                credentialName: entry.credentialID.rawName,
                timestamp: now,
                period: entry.credentialID.period,
                type: entry.type
            )
            let resp = try await Self.transmitChained(card: card, apdu: apdu)
            let parsed = try YKOATHProtocol.parseCalculateResponse(resp)
            return parsed.code
        }

        updateEntryCode(id: entry.id, code: code)
        return code
    }

    func putAccount(_ account: VaultAccount) async throws {
        if demoModeEnabled {
            let now = Date()
            let step = floor(now.timeIntervalSince1970 / Double(account.period))
            let code: String? = (account.requireTouch || account.type == .hotp) ? nil : Self.computeLocalOTP(
                secret: account.secretData ?? Data(),
                timestamp: now,
                period: account.period,
                digits: account.digits,
                algorithm: account.algorithm
            )
            let newEntry = OATHCodeEntry(
                credentialID: account.credentialID,
                type: account.type,
                algorithm: account.algorithm,
                digits: account.digits,
                requireTouch: account.requireTouch,
                code: code,
                validFrom: Date(timeIntervalSince1970: step * Double(account.period)),
                validUntil: Date(timeIntervalSince1970: (step + 1) * Double(account.period))
            )
            entries.removeAll { $0.id == newEntry.id }
            entries.append(newEntry)
            entries.sort { $0.credentialID.displayIssuer.localizedCaseInsensitiveCompare($1.credentialID.displayIssuer) == .orderedAscending }
            return
        }

        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }
        let password = resolvePassword(for: key.deviceIdentifier)
        let apdu = try YKOATHProtocol.putAPDU(account: account)

        try await runSmartCardSession(slotName: key.slotName) { card in
            let selectResp = try await Self.selectOATH(card: card)
            if let challenge = selectResp.challenge {
                guard let pw = password else { throw YKOATHError.authRequired }
                try await Self.validateOATH(card: card, password: pw, deviceID: selectResp.deviceID, challenge: challenge)
            }
            _ = try await Self.transmitChained(card: card, apdu: apdu)
        }

        await refreshCodes()
    }

    func deleteAccount(credentialID: OATHCredentialID) async throws {
        if demoModeEnabled {
            entries.removeAll { $0.credentialID.normalizedKey == credentialID.normalizedKey }
            return
        }

        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }
        let password = resolvePassword(for: key.deviceIdentifier)
        let apdu = YKOATHProtocol.deleteAPDU(credentialName: credentialID.rawName)

        try await runSmartCardSession(slotName: key.slotName) { card in
            let selectResp = try await Self.selectOATH(card: card)
            if let challenge = selectResp.challenge {
                guard let pw = password else { throw YKOATHError.authRequired }
                try await Self.validateOATH(card: card, password: pw, deviceID: selectResp.deviceID, challenge: challenge)
            }
            _ = try await Self.transmitChained(card: card, apdu: apdu)
        }

        await refreshCodes()
    }

    /// Renames an existing credential directly on YubiKey (FW 5.3.1+) using YKOATH `RENAME` (`INS = 0x06`),
    /// without requiring access to the original secret key.
    func renameAccount(oldID: OATHCredentialID, newID: OATHCredentialID) async throws {
        guard oldID.rawName != newID.rawName else { return }

        if demoModeEnabled {
            if let idx = entries.firstIndex(where: { $0.credentialID.normalizedKey == oldID.normalizedKey }) {
                let old = entries[idx]
                entries[idx] = OATHCodeEntry(
                    credentialID: newID,
                    type: old.type,
                    algorithm: old.algorithm,
                    digits: old.digits,
                    requireTouch: old.requireTouch,
                    code: old.code,
                    validFrom: old.validFrom,
                    validUntil: old.validUntil
                )
                entries.sort { $0.credentialID.displayIssuer.localizedCaseInsensitiveCompare($1.credentialID.displayIssuer) == .orderedAscending }
            }
            return
        }

        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }
        let password = resolvePassword(for: key.deviceIdentifier)
        let apdu = YKOATHProtocol.renameAPDU(oldName: oldID.rawName, newName: newID.rawName)

        try await runSmartCardSession(slotName: key.slotName) { card in
            let selectResp = try await Self.selectOATH(card: card)
            if let challenge = selectResp.challenge {
                guard let pw = password else { throw YKOATHError.authRequired }
                try await Self.validateOATH(card: card, password: pw, deviceID: selectResp.deviceID, challenge: challenge)
            }
            _ = try await Self.transmitChained(card: card, apdu: apdu)
        }

        await refreshCodes()
    }

    func setOATHPassword(currentPassword: String?, newPassword: String?) async throws {
        guard !demoModeEnabled else { return }
        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }

        try await runSmartCardSession(slotName: key.slotName) { card in
            let selectResp = try await Self.selectOATH(card: card)
            if let challenge = selectResp.challenge {
                guard let pw = currentPassword ?? self.resolvePassword(for: key.deviceIdentifier) else {
                    throw YKOATHError.authRequired
                }
                try await Self.validateOATH(card: card, password: pw, deviceID: selectResp.deviceID, challenge: challenge)
            }
            let setAPDU = YKOATHProtocol.setCodeAPDU(password: newPassword, deviceID: selectResp.deviceID)
            _ = try await Self.transmitChained(card: card, apdu: setAPDU)
        }

        if let newPassword, !newPassword.isEmpty {
            cachedOATHPasswords[key.deviceIdentifier] = newPassword
        } else {
            cachedOATHPasswords.removeValue(forKey: key.deviceIdentifier)
        }
        refreshConnectedKey()
    }

    // MARK: - Internal SmartCard Flow

    private func probeAndCalculate(slotName: String) async {
        isScanning = true
        defer { isScanning = false }

        do {
            let (detected, maybeEntries, authNeeded) = try await runSmartCardSession(slotName: slotName) { card -> (ConnectedYubiKey, [OATHCodeEntry], Bool) in
                // 1. Try Management Applet for serial & firmware
                var mgmtInfo = YKOATHProtocol.ManagementDeviceInfo(serial: nil, firmwareVersion: "5.x", formFactor: "YubiKey 5")
                if let selectMgmtRaw = try? await card.transmit(YKOATHProtocol.selectManagementAppletAPDU()),
                   let selectMgmt = try? APDUResponse(raw: selectMgmtRaw),
                   selectMgmt.isSuccess,
                   let configData = try? await Self.transmitChained(card: card, apdu: YKOATHProtocol.readManagementConfigAPDU()),
                   let parsedInfo = try? YKOATHProtocol.parseManagementConfig(configData) {
                    mgmtInfo = parsedInfo
                }

                // 2. Select OATH Applet
                let selectOATH = try await Self.selectOATH(card: card)
                let key = ConnectedYubiKey(
                    slotName: slotName,
                    serial: mgmtInfo.serial,
                    firmwareVersion: mgmtInfo.firmwareVersion == "5.x" ? selectOATH.version : mgmtInfo.firmwareVersion,
                    formFactor: mgmtInfo.formFactor,
                    oathDeviceID: selectOATH.deviceID,
                    isPasswordProtected: selectOATH.challenge != nil,
                    isDemo: false
                )

                // 3. Authenticate if required
                if let challenge = selectOATH.challenge {
                    guard let pw = await MainActor.run(body: { self.resolvePassword(for: key.deviceIdentifier) }) else {
                        return (key, [], true)
                    }
                    do {
                        try await Self.validateOATH(card: card, password: pw, deviceID: selectOATH.deviceID, challenge: challenge)
                    } catch {
                        return (key, [], true)
                    }
                }

                // 4. Calculate All + handle custom periods
                let listData = try? await Self.transmitChained(card: card, apdu: YKOATHProtocol.listAPDU())
                let listMeta = (try? listData.map { try YKOATHProtocol.parseListResponse($0) }) ?? []
                let algoMap = Dictionary(uniqueKeysWithValues: listMeta.map { ($0.credentialID.normalizedKey, ($0.type, $0.algorithm)) })

                let now = Date()
                let calcData = try await Self.transmitChained(card: card, apdu: YKOATHProtocol.calculateAllAPDU(timestamp: now, period: 30))
                var calculated = try YKOATHProtocol.parseCalculateAllResponse(calcData, referenceDate: now)

                for idx in calculated.indices {
                    if let meta = algoMap[calculated[idx].id] {
                        calculated[idx] = OATHCodeEntry(
                            credentialID: calculated[idx].credentialID,
                            type: meta.0,
                            algorithm: meta.1,
                            digits: calculated[idx].digits,
                            requireTouch: calculated[idx].requireTouch,
                            code: calculated[idx].code,
                            validFrom: calculated[idx].validFrom,
                            validUntil: calculated[idx].validUntil
                        )
                    }
                    // Recalculate non-30s TOTP that don't require touch
                    if calculated[idx].type == .totp && !calculated[idx].requireTouch && calculated[idx].credentialID.period != 30 {
                        let singleAPDU = YKOATHProtocol.calculateAPDU(
                            credentialName: calculated[idx].credentialID.rawName,
                            timestamp: now,
                            period: calculated[idx].credentialID.period,
                            type: .totp
                        )
                        if let singleData = try? await Self.transmitChained(card: card, apdu: singleAPDU),
                           let parsed = try? YKOATHProtocol.parseCalculateResponse(singleData) {
                            calculated[idx].code = parsed.code
                        }
                    }
                }

                calculated.sort { $0.credentialID.displayIssuer.localizedCaseInsensitiveCompare($1.credentialID.displayIssuer) == .orderedAscending }
                return (key, calculated, false)
            }

            self.connectedKey = detected
            self.needsOATHPassword = authNeeded
            self.entries = maybeEntries
            self.lastError = nil
            self.lastPeriodStep = Int64(floor(Date().timeIntervalSince1970 / 30.0))
            self.onKeyDetected?(detected)
        } catch {
            self.lastError = error.localizedDescription
        }
    }

    private func performRefreshCodes(slotName: String, explicitPassword: String?) async throws {
        guard let key = connectedKey else { throw YKOATHError.noKeyConnected }
        let pwToUse = explicitPassword ?? resolvePassword(for: key.deviceIdentifier)
        let now = Date()

        let calculated: [OATHCodeEntry] = try await runSmartCardSession(slotName: slotName) { card in
            let selectResp = try await Self.selectOATH(card: card)
            if let challenge = selectResp.challenge {
                guard let pw = pwToUse else { throw YKOATHError.authRequired }
                try await Self.validateOATH(card: card, password: pw, deviceID: selectResp.deviceID, challenge: challenge)
            }
            let calcData = try await Self.transmitChained(card: card, apdu: YKOATHProtocol.calculateAllAPDU(timestamp: now, period: 30))
            var parsed = try YKOATHProtocol.parseCalculateAllResponse(calcData, referenceDate: now)
            for idx in parsed.indices where parsed[idx].type == .totp && !parsed[idx].requireTouch && parsed[idx].credentialID.period != 30 {
                let singleAPDU = YKOATHProtocol.calculateAPDU(
                    credentialName: parsed[idx].credentialID.rawName,
                    timestamp: now,
                    period: parsed[idx].credentialID.period,
                    type: .totp
                )
                if let singleData = try? await Self.transmitChained(card: card, apdu: singleAPDU),
                   let res = try? YKOATHProtocol.parseCalculateResponse(singleData) {
                    parsed[idx].code = res.code
                }
            }
            parsed.sort { $0.credentialID.displayIssuer.localizedCaseInsensitiveCompare($1.credentialID.displayIssuer) == .orderedAscending }
            return parsed
        }

        self.entries = calculated
    }

    private func resolvePassword(for deviceID: String) -> String? {
        if let mem = cachedOATHPasswords[deviceID] { return mem }
        if let stored = passwordProvider?(deviceID) {
            cachedOATHPasswords[deviceID] = stored
            return stored
        }
        return nil
    }

    private func updateEntryCode(id: String, code: String) {
        if let idx = entries.firstIndex(where: { $0.id == id }) {
            let now = Date()
            let period = entries[idx].credentialID.period
            let step = floor(now.timeIntervalSince1970 / Double(period))
            entries[idx].code = code
            entries[idx].validFrom = Date(timeIntervalSince1970: step * Double(period))
            entries[idx].validUntil = Date(timeIntervalSince1970: (step + 1) * Double(period))
        }
    }

    // MARK: - Low-Level CryptoTokenKit Session Scope

    private func runSmartCardSession<T>(slotName: String, operation: @escaping (TKSmartCard) async throws -> T) async throws -> T {
        guard let manager = slotManager else {
            throw YKOATHError.sessionFailed("SmartCard subsystem unavailable (missing smartcard entitlement).")
        }
        guard let slot = await manager.getSlot(withName: slotName) else {
            throw YKOATHError.noKeyConnected
        }

        // Wait briefly if card was just physically inserted and ATR is still settling
        var smartCard = slot.makeSmartCard()
        if smartCard == nil {
            for _ in 0..<5 {
                try? await Task.sleep(nanoseconds: 200_000_000)
                if let ready = slot.makeSmartCard() {
                    smartCard = ready
                    break
                }
            }
        }
        guard let card = smartCard else {
            throw YKOATHError.noKeyConnected
        }

        let started = try await card.beginSession()
        guard started else {
            throw YKOATHError.sessionFailed("Unable to acquire exclusive SmartCard session.")
        }
        defer {
            card.endSession()
        }
        return try await operation(card)
    }

    private nonisolated static func selectOATH(card: TKSmartCard) async throws -> YKOATHProtocol.SelectOATHResponse {
        let data = try await transmitChained(card: card, apdu: YKOATHProtocol.selectOATHAppletAPDU())
        return try YKOATHProtocol.parseSelectOATHResponse(data)
    }

    private nonisolated static func validateOATH(card: TKSmartCard, password: String, deviceID: Data, challenge: Data) async throws {
        let (apdu, expectedCardResp) = YKOATHProtocol.validateAPDU(password: password, deviceID: deviceID, cardChallenge: challenge)
        let data = try await transmitChained(card: card, apdu: apdu)
        let items = try TLVParser.parse(data)
        guard let cardResp = items.first(where: { $0.tag == YKOATHProtocol.Tag.response.rawValue })?.value,
              cardResp == expectedCardResp else {
            throw YKOATHError.wrongPassword
        }
    }

    /// Transmits an APDU and automatically chains `SEND REMAINING` (`0xA5`) whenever `SW1 == 0x61`.
    private nonisolated static func transmitChained(card: TKSmartCard, apdu: Data) async throws -> Data {
        var accumulated = Data()
        var currentAPDU = apdu

        for _ in 0..<32 {
            let raw = try await card.transmit(currentAPDU)
            let response = try APDUResponse(raw: raw)
            accumulated.append(response.data)

            if response.isSuccess {
                return accumulated
            } else if response.hasMoreBytes {
                currentAPDU = YKOATHProtocol.sendRemainingAPDU()
            } else {
                throw YKOATHProtocol.mapStatusWord(response.statusWord)
            }
        }
        throw YKOATHError.invalidResponse("Exceeded maximum SEND REMAINING APDU chain.")
    }

    // MARK: - Demo Mode (for UI preview when no physical YubiKey is plugged in)

    private func loadDemoHardwareState() {
        let demoKey = ConnectedYubiKey(
            slotName: "Yubico YubiKey OTP+FIDO+CCID (Demo)",
            serial: 28491042,
            firmwareVersion: "5.7.1",
            formFactor: "YubiKey 5C NFC",
            oathDeviceID: Data([0xDE, 0xAD, 0xBE, 0xEF, 0x28, 0x49, 0x10, 0x42]),
            isPasswordProtected: false,
            isDemo: true
        )
        connectedKey = demoKey
        needsOATHPassword = false
        lastError = nil
        refreshDemoCodes(at: Date())
        onKeyDetected?(demoKey)
    }

    private func refreshDemoCodes(at now: Date) {
        let specs: [(issuer: String, account: String, secret: String, digits: Int, touch: Bool)] = [
            ("GitHub", "alex@tapkey.app", "JBSWY3DPEHPK3PXP", 6, false),
            ("Cloudflare", "infra@tapkey.app", "KRUGS4ZANFZSAYJA", 6, false),
            ("AWS Root", "prod-us-east-1", "MFRGGZDFMZTWQ2LK", 6, true),
            ("1Password", "alex@tapkey.app", "NBSWY3DPFQQHO33SNRSCC", 6, false),
            ("Stripe", "billing@tapkey.app", "ORSXG5DJNZTQ====", 6, true),
            ("Linear", "alex@tapkey.app", "GEZDGNBVGY3TQOJQ", 6, false),
            ("Tailscale", "admin@tapkey.net", "MFZWIZLTOQ======", 8, false),
            ("Vercel", "deploy@tapkey.app", "MZXW6YTBOI======", 6, false),
        ]

        let step = floor(now.timeIntervalSince1970 / 30.0)
        let validFrom = Date(timeIntervalSince1970: step * 30.0)
        let validUntil = Date(timeIntervalSince1970: (step + 1) * 30.0)

        let existingTouchCodes = Dictionary(uniqueKeysWithValues: entries.compactMap { e -> (String, String)? in
            guard e.requireTouch, let c = e.code, e.validUntil > now else { return nil }
            return (e.id, c)
        })

        entries = specs.map { spec in
            let cred = OATHCredentialID(issuer: spec.issuer, accountName: spec.account, period: 30)
            let code: String?
            if spec.touch {
                code = existingTouchCodes[cred.normalizedKey]
            } else {
                code = Self.computeLocalOTP(
                    secret: Base32.decode(spec.secret) ?? Data(),
                    timestamp: now,
                    period: 30,
                    digits: spec.digits,
                    algorithm: .sha1
                )
            }
            return OATHCodeEntry(
                credentialID: cred,
                type: .totp,
                algorithm: .sha1,
                digits: spec.digits,
                requireTouch: spec.touch,
                code: code,
                validFrom: validFrom,
                validUntil: validUntil
            )
        }
    }

    /// Standard RFC 6238 TOTP computation used exclusively for Demo Mode preview.
    static func computeLocalOTP(secret: Data, timestamp: Date, period: Int = 30, digits: Int = 6, algorithm: OATHAlgorithm = .sha1) -> String {
        let counter = UInt64(floor(timestamp.timeIntervalSince1970 / Double(max(1, period))))
        var bigEndian = counter.bigEndian
        let counterData = Data(bytes: &bigEndian, count: 8)

        let hmac: Data
        switch algorithm {
        case .sha1:
            hmac = YKOATHProtocol.hmacSHA1(key: secret, message: counterData)
        case .sha256:
            let mac = HMAC<SHA256>.authenticationCode(for: counterData, using: SymmetricKey(data: secret))
            hmac = Data(mac)
        case .sha512:
            let mac = HMAC<SHA512>.authenticationCode(for: counterData, using: SymmetricKey(data: secret))
            hmac = Data(mac)
        }

        guard let last = hmac.last else { return String(repeating: "0", count: digits) }
        let offset = Int(last & 0x0F)
        guard offset + 4 <= hmac.count else { return String(repeating: "0", count: digits) }

        let binary = (UInt32(hmac[offset] & 0x7F) << 24)
            | (UInt32(hmac[offset + 1]) << 16)
            | (UInt32(hmac[offset + 2]) << 8)
            | UInt32(hmac[offset + 3])
        let modulus: UInt32 = digits == 8 ? 100_000_000 : 1_000_000
        return String(format: "%0\(digits)u", binary % modulus)
    }
}
