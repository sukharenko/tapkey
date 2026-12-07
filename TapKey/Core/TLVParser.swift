import Foundation

/// TLV (Tag-Length-Value) encoding/decoding for YKOATH & YubiKey Management APDU payloads.
struct TLVItem: Equatable {
    let tag: UInt8
    let value: Data
}

enum TLVError: LocalizedError {
    case truncatedData
    case unsupportedLengthEncoding

    var errorDescription: String? {
        switch self {
        case .truncatedData: return "Malformed TLV payload: unexpected end of data."
        case .unsupportedLengthEncoding: return "Unsupported TLV length encoding."
        }
    }
}

enum TLVParser {
    /// Parses a sequence of YKOATH / ISO 7816 single-byte-tag TLV items.
    static func parse(_ data: Data) throws -> [TLVItem] {
        var items: [TLVItem] = []
        var offset = 0
        let bytes = [UInt8](data)

        while offset < bytes.count {
            let tag = bytes[offset]
            offset += 1
            guard offset < bytes.count else { throw TLVError.truncatedData }

            let lengthByte = bytes[offset]
            offset += 1
            let length: Int

            if lengthByte < 0x80 {
                length = Int(lengthByte)
            } else if lengthByte == 0x81 {
                guard offset < bytes.count else { throw TLVError.truncatedData }
                length = Int(bytes[offset])
                offset += 1
            } else if lengthByte == 0x82 {
                guard offset + 1 < bytes.count else { throw TLVError.truncatedData }
                length = (Int(bytes[offset]) << 8) | Int(bytes[offset + 1])
                offset += 2
            } else {
                throw TLVError.unsupportedLengthEncoding
            }

            guard offset + length <= bytes.count else { throw TLVError.truncatedData }
            let value = Data(bytes[offset..<(offset + length)])
            offset += length
            items.append(TLVItem(tag: tag, value: value))
        }

        return items
    }

    /// Encodes a single TLV field using YKOATH/BER-TLV length encoding.
    static func encode(tag: UInt8, value: Data) -> Data {
        var result = Data([tag])
        let len = value.count
        if len < 0x80 {
            result.append(UInt8(len))
        } else if len <= 0xFF {
            result.append(0x81)
            result.append(UInt8(len))
        } else {
            result.append(0x82)
            result.append(UInt8((len >> 8) & 0xFF))
            result.append(UInt8(len & 0xFF))
        }
        result.append(value)
        return result
    }

    static func encode(tag: UInt8, byte: UInt8) -> Data {
        Data([tag, 0x01, byte])
    }

    /// Management Applet `READ CONFIG` uses a 1-byte total length header followed by simple 1-byte tag, 1-byte length TLVs.
    static func parseManagementConfig(_ data: Data) throws -> [UInt8: Data] {
        guard !data.isEmpty else { return [:] }
        let bytes = [UInt8](data)
        let declaredLength = Int(bytes[0])
        let end = min(bytes.count, 1 + declaredLength)
        var offset = 1
        var map: [UInt8: Data] = [:]

        while offset + 2 <= end {
            let tag = bytes[offset]
            let len = Int(bytes[offset + 1])
            offset += 2
            guard offset + len <= end else { break }
            map[tag] = Data(bytes[offset..<(offset + len)])
            offset += len
        }
        return map
    }
}
