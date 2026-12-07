import Foundation

enum OTPAuthURIError: LocalizedError {
    case invalidURL
    case unsupportedScheme
    case unsupportedType
    case missingSecret
    case invalidSecret
    case missingAccountName
    case invalidDigits
    case invalidPeriod

    var errorDescription: String? {
        switch self {
        case .invalidURL: return "Invalid otpauth:// URI format."
        case .unsupportedScheme: return "URI must start with otpauth://."
        case .unsupportedType: return "Only TOTP and HOTP accounts are supported."
        case .missingSecret: return "URI is missing the required Base32 secret."
        case .invalidSecret: return "Secret is not valid Base32."
        case .missingAccountName: return "Account label is missing."
        case .invalidDigits: return "Digits must be 6 or 8."
        case .invalidPeriod: return "Period must be a positive number of seconds."
        }
    }
}

enum OTPAuthURI {
    static func parse(_ uriString: String) throws -> VaultAccount {
        let trimmed = uriString.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let components = URLComponents(string: trimmed) else {
            throw OTPAuthURIError.invalidURL
        }
        guard components.scheme?.lowercased() == "otpauth" else {
            throw OTPAuthURIError.unsupportedScheme
        }

        let type: OATHType
        switch components.host?.lowercased() {
        case "totp": type = .totp
        case "hotp": type = .hotp
        default: throw OTPAuthURIError.unsupportedType
        }

        let rawLabel = components.path.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        let decodedLabel = rawLabel.removingPercentEncoding ?? rawLabel
        guard !decodedLabel.isEmpty else {
            throw OTPAuthURIError.missingAccountName
        }

        var labelIssuer = ""
        var accountName = decodedLabel
        if let colonIndex = decodedLabel.firstIndex(of: ":") {
            labelIssuer = String(decodedLabel[..<colonIndex]).trimmingCharacters(in: .whitespaces)
            accountName = String(decodedLabel[decodedLabel.index(after: colonIndex)...]).trimmingCharacters(in: .whitespaces)
        }

        let queryItems = components.queryItems ?? []
        var params: [String: String] = [:]
        for item in queryItems {
            if let value = item.value {
                params[item.name.lowercased()] = value
            }
        }

        guard let secretRaw = params["secret"], !secretRaw.isEmpty else {
            throw OTPAuthURIError.missingSecret
        }
        let cleanedSecret = secretRaw
            .uppercased()
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
        guard Base32.decode(cleanedSecret) != nil else {
            throw OTPAuthURIError.invalidSecret
        }

        let issuer = (params["issuer"]?.trimmingCharacters(in: .whitespaces)).flatMap { $0.isEmpty ? nil : $0 } ?? labelIssuer

        let algorithm: OATHAlgorithm
        if let algoStr = params["algorithm"], let parsed = OATHAlgorithm(uriString: algoStr) {
            algorithm = parsed
        } else {
            algorithm = .sha1
        }

        let digits: Int
        if let digitsStr = params["digits"] {
            guard let parsed = Int(digitsStr), parsed == 6 || parsed == 8 else {
                throw OTPAuthURIError.invalidDigits
            }
            digits = parsed
        } else {
            digits = 6
        }

        let period: Int
        if let periodStr = params["period"] {
            guard let parsed = Int(periodStr), parsed > 0 && parsed <= 3600 else {
                throw OTPAuthURIError.invalidPeriod
            }
            period = parsed
        } else {
            period = 30
        }

        let counter: UInt32
        if let counterStr = params["counter"], let parsed = UInt32(counterStr) {
            counter = parsed
        } else {
            counter = 0
        }

        let requireTouch = (params["touch"]?.lowercased() == "true" || params["touch"] == "1")

        return VaultAccount(
            issuer: issuer,
            accountName: accountName,
            secretBase32: cleanedSecret,
            type: type,
            algorithm: algorithm,
            digits: digits,
            period: period,
            counter: counter,
            requireTouch: requireTouch
        )
    }

    static func build(from account: VaultAccount) -> String {
        var components = URLComponents()
        components.scheme = "otpauth"
        components.host = account.type.uriSchemeHost
        let label = account.issuer.isEmpty ? account.accountName : "\(account.issuer):\(account.accountName)"
        components.path = "/\(label)"

        var queryItems: [URLQueryItem] = [
            URLQueryItem(name: "secret", value: account.secretBase32)
        ]
        if !account.issuer.isEmpty {
            queryItems.append(URLQueryItem(name: "issuer", value: account.issuer))
        }
        if account.algorithm != .sha1 {
            queryItems.append(URLQueryItem(name: "algorithm", value: account.algorithm.uriValue))
        }
        if account.digits != 6 {
            queryItems.append(URLQueryItem(name: "digits", value: String(account.digits)))
        }
        if account.type == .totp && account.period != 30 {
            queryItems.append(URLQueryItem(name: "period", value: String(account.period)))
        }
        if account.type == .hotp {
            queryItems.append(URLQueryItem(name: "counter", value: String(account.counter)))
        }
        if account.requireTouch {
            queryItems.append(URLQueryItem(name: "touch", value: "true"))
        }

        components.queryItems = queryItems
        return components.string ?? ""
    }
}
