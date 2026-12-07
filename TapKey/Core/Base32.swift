import Foundation

/// RFC 4648 Base32 encoder & decoder for OATH shared secrets.
enum Base32 {
    private static let alphabet = Array("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567")

    private static let decodeTable: [UInt8: UInt8] = {
        var table: [UInt8: UInt8] = [:]
        for (i, ch) in alphabet.enumerated() {
            if let ascii = ch.asciiValue {
                table[ascii] = UInt8(i)
            }
            if let lowerAscii = ch.lowercased().first?.asciiValue {
                table[lowerAscii] = UInt8(i)
            }
        }
        return table
    }()

    static func decode(_ input: String) -> Data? {
        let cleaned = input
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .replacingOccurrences(of: " ", with: "")
            .replacingOccurrences(of: "-", with: "")
            .replacingOccurrences(of: "=", with: "")

        guard !cleaned.isEmpty else { return nil }

        var output = Data()
        output.reserveCapacity(cleaned.count * 5 / 8)

        var buffer: UInt32 = 0
        var bitsLeft = 0

        for byte in cleaned.utf8 {
            guard let val = decodeTable[byte] else {
                return nil
            }
            buffer = (buffer << 5) | UInt32(val)
            bitsLeft += 5
            if bitsLeft >= 8 {
                bitsLeft -= 8
                output.append(UInt8((buffer >> bitsLeft) & 0xFF))
            }
        }

        return output.isEmpty ? nil : output
    }

    static func encode(_ data: Data) -> String {
        guard !data.isEmpty else { return "" }
        var result = ""
        result.reserveCapacity((data.count * 8 + 4) / 5)

        var buffer: UInt32 = 0
        var bitsLeft = 0

        for byte in data {
            buffer = (buffer << 8) | UInt32(byte)
            bitsLeft += 8
            while bitsLeft >= 5 {
                bitsLeft -= 5
                let index = Int((buffer >> bitsLeft) & 0x1F)
                result.append(alphabet[index])
            }
        }

        if bitsLeft > 0 {
            let index = Int((buffer << (5 - bitsLeft)) & 0x1F)
            result.append(alphabet[index])
        }

        return result
    }
}
