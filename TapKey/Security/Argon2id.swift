import Foundation

/// Pure-Swift implementation of BLAKE2b (RFC 7693) and Argon2id (RFC 9106)
/// used for password-based encryption of `.tapkey` backup archives.
enum Argon2id {
    struct Parameters: Codable, Equatable {
        /// Memory cost in KiB (default 32 MiB = 32768 KiB)
        let memoryKiB: UInt32
        /// Time cost (iterations, default 3)
        let iterations: UInt32
        /// Parallelism (lanes, default 1)
        let parallelism: UInt32
        /// Output hash length in bytes (default 32 for AES-256)
        let outputLength: Int

        static let standard = Parameters(memoryKiB: 32768, iterations: 3, parallelism: 1, outputLength: 32)
        static let fastForTests = Parameters(memoryKiB: 1024, iterations: 2, parallelism: 1, outputLength: 32)
    }

    // MARK: - Argon2id Entry Point

    static func deriveKey(password: Data, salt: Data, params: Parameters = .standard) -> Data {
        let p = max(UInt32(1), params.parallelism)
        let t = max(UInt32(1), params.iterations)
        let outLen = max(4, params.outputLength)
        let lanes = Int(p)

        // Memory blocks: m' = 4 * p * floor(m / (4 * p)), minimum 8 * p
        let minBlocks = 8 * lanes
        let segmentLength = max(2, Int(params.memoryKiB) / (4 * lanes))
        let laneLength = segmentLength * 4
        let totalBlocks = max(minBlocks, laneLength * lanes)

        // Initial hash H0 = BLAKE2b-512(p || outLen || m || t || v=0x13 || y=2(Argon2id) || len(P) || P || len(S) || S || 0 || 0)
        var h0Input = Data()
        h0Input.appendLE(p)
        h0Input.appendLE(UInt32(outLen))
        h0Input.appendLE(params.memoryKiB)
        h0Input.appendLE(t)
        h0Input.appendLE(UInt32(0x13)) // Argon2 version 1.3
        h0Input.appendLE(UInt32(2))    // Argon2id = 2
        h0Input.appendLE(UInt32(password.count))
        h0Input.append(password)
        h0Input.appendLE(UInt32(salt.count))
        h0Input.append(salt)
        h0Input.appendLE(UInt32(0))    // secret length
        h0Input.appendLE(UInt32(0))    // associated data length

        let h0 = Blake2b.hash(h0Input, outputLength: 64)

        // Allocate memory blocks (each block = 128 UInt64 words = 1024 bytes)
        var blocks = [[UInt64]](repeating: [UInt64](repeating: 0, count: 128), count: totalBlocks)

        // Initialize first two blocks in each lane
        for lane in 0..<lanes {
            for idx in 0..<2 {
                var seed = h0
                seed.appendLE(UInt32(idx))
                seed.appendLE(UInt32(lane))
                let blockBytes = variableLengthHash(seed, outputLength: 1024)
                blocks[lane * laneLength + idx] = bytesToWords(blockBytes)
            }
        }

        // Fill memory across passes & 4 slices
        var addressBlock = [UInt64](repeating: 0, count: 128)
        var inputBlock = [UInt64](repeating: 0, count: 128)
        let zeroBlock = [UInt64](repeating: 0, count: 128)

        for pass in 0..<Int(t) {
            for slice in 0..<4 {
                let dataIndependent = (pass == 0 && slice < 2) // Argon2id hybrid rule

                for lane in 0..<lanes {
                    var addressCounter: UInt64 = 0
                    if dataIndependent {
                        inputBlock = zeroBlock
                        inputBlock[0] = UInt64(pass)
                        inputBlock[1] = UInt64(lane)
                        inputBlock[2] = UInt64(slice)
                        inputBlock[3] = UInt64(totalBlocks)
                        inputBlock[4] = UInt64(t)
                        inputBlock[5] = 2 // Argon2id
                    }

                    let startIndex = (pass == 0 && slice == 0) ? 2 : 0
                    for index in startIndex..<segmentLength {
                        let currentOffset = slice * segmentLength + index
                        let prevOffset = (currentOffset == 0) ? (laneLength - 1) : (currentOffset - 1)
                        let currentPos = lane * laneLength + currentOffset
                        let prevPos = lane * laneLength + prevOffset

                        let j1: UInt32
                        let j2: UInt32

                        if dataIndependent {
                            let addrIdx = index % 128
                            if addrIdx == 0 || (pass == 0 && slice == 0 && index == 2) {
                                addressCounter += 1
                                inputBlock[6] = addressCounter
                                let tmp = compress(zeroBlock, inputBlock)
                                addressBlock = compress(zeroBlock, tmp)
                            }
                            let val = addressBlock[addrIdx]
                            j1 = UInt32(truncatingIfNeeded: val)
                            j2 = UInt32(truncatingIfNeeded: val >> 32)
                        } else {
                            let val = blocks[prevPos][0]
                            j1 = UInt32(truncatingIfNeeded: val)
                            j2 = UInt32(truncatingIfNeeded: val >> 32)
                        }

                        var refLane = Int(j2) % lanes
                        if pass == 0 && slice == 0 {
                            refLane = lane
                        }

                        let refAreaSize: Int
                        if pass == 0 {
                            if slice == 0 {
                                refAreaSize = index - 1
                            } else if refLane == lane {
                                refAreaSize = slice * segmentLength + index - 1
                            } else {
                                refAreaSize = slice * segmentLength + (index == 0 ? -1 : 0)
                            }
                        } else {
                            if refLane == lane {
                                refAreaSize = laneLength - segmentLength + index - 1
                            } else {
                                refAreaSize = laneLength - segmentLength + (index == 0 ? -1 : 0)
                            }
                        }

                        let safeArea = max(1, refAreaSize)
                        var relPos = UInt64(j1)
                        relPos = (relPos &* relPos) >> 32
                        relPos = UInt64(safeArea) - 1 - ((UInt64(safeArea) &* relPos) >> 32)

                        let startPos = (pass != 0 && slice != 3) ? ((slice + 1) * segmentLength) : 0
                        let refIndex = (startPos + Int(relPos)) % laneLength
                        let refPos = refLane * laneLength + refIndex

                        let newBlock = compress(blocks[prevPos], blocks[refPos])
                        if pass == 0 {
                            blocks[currentPos] = newBlock
                        } else {
                            for w in 0..<128 {
                                blocks[currentPos][w] ^= newBlock[w]
                            }
                        }
                    }
                }
            }
        }

        // Finalize: XOR last block of each lane
        var finalBlock = blocks[laneLength - 1]
        for lane in 1..<lanes {
            let last = blocks[lane * laneLength + laneLength - 1]
            for w in 0..<128 {
                finalBlock[w] ^= last[w]
            }
        }

        let finalBytes = wordsToBytes(finalBlock)
        return variableLengthHash(finalBytes, outputLength: outLen)
    }

    // MARK: - Argon2 Variable-Length Hash H'

    private static func variableLengthHash(_ input: Data, outputLength: Int) -> Data {
        var prefixed = Data()
        prefixed.appendLE(UInt32(outputLength))
        prefixed.append(input)

        if outputLength <= 64 {
            return Blake2b.hash(prefixed, outputLength: outputLength)
        }

        let r = (outputLength + 31) / 32 - 2
        var vPrev = Blake2b.hash(prefixed, outputLength: 64)
        var result = Data(vPrev.prefix(32))

        for _ in 1..<r {
            vPrev = Blake2b.hash(vPrev, outputLength: 64)
            result.append(vPrev.prefix(32))
        }

        let remaining = outputLength - result.count
        result.append(Blake2b.hash(vPrev, outputLength: remaining))
        return result
    }

    // MARK: - Argon2 Compression Function G

    private static func compress(_ x: [UInt64], _ y: [UInt64]) -> [UInt64] {
        var r = [UInt64](repeating: 0, count: 128)
        for i in 0..<128 { r[i] = x[i] ^ y[i] }
        var z = r

        // Apply Blake2b round function row-wise (8 rows of 16 words)
        for i in 0..<8 {
            let base = i * 16
            blake2Round(
                &z,
                base + 0, base + 1, base + 2, base + 3,
                base + 4, base + 5, base + 6, base + 7,
                base + 8, base + 9, base + 10, base + 11,
                base + 12, base + 13, base + 14, base + 15
            )
        }

        // Apply Blake2b round function column-wise (8 columns of 16 words)
        for i in 0..<8 {
            let c = i * 2
            blake2Round(
                &z,
                c + 0, c + 1, c + 16, c + 17,
                c + 32, c + 33, c + 48, c + 49,
                c + 64, c + 65, c + 80, c + 81,
                c + 96, c + 97, c + 112, c + 113
            )
        }

        for i in 0..<128 {
            z[i] ^= r[i]
        }
        return z
    }

    @inline(__always)
    private static func fBlaMka(_ x: UInt64, _ y: UInt64) -> UInt64 {
        let m: UInt64 = 0xFFFF_FFFF
        let xy = (x & m) &* (y & m)
        return x &+ y &+ (xy << 1)
    }

    @inline(__always)
    private static func rotr64(_ x: UInt64, _ n: UInt64) -> UInt64 {
        (x >> n) | (x << (64 - n))
    }

    @inline(__always)
    private static func g(_ z: inout [UInt64], _ a: Int, _ b: Int, _ c: Int, _ d: Int) {
        z[a] = fBlaMka(z[a], z[b]); z[d] = rotr64(z[d] ^ z[a], 32)
        z[c] = fBlaMka(z[c], z[d]); z[b] = rotr64(z[b] ^ z[c], 24)
        z[a] = fBlaMka(z[a], z[b]); z[d] = rotr64(z[d] ^ z[a], 16)
        z[c] = fBlaMka(z[c], z[d]); z[b] = rotr64(z[b] ^ z[c], 63)
    }

    private static func blake2Round(
        _ z: inout [UInt64],
        _ v0: Int, _ v1: Int, _ v2: Int, _ v3: Int,
        _ v4: Int, _ v5: Int, _ v6: Int, _ v7: Int,
        _ v8: Int, _ v9: Int, _ v10: Int, _ v11: Int,
        _ v12: Int, _ v13: Int, _ v14: Int, _ v15: Int
    ) {
        g(&z, v0, v4, v8, v12)
        g(&z, v1, v5, v9, v13)
        g(&z, v2, v6, v10, v14)
        g(&z, v3, v7, v11, v15)
        g(&z, v0, v5, v10, v15)
        g(&z, v1, v6, v11, v12)
        g(&z, v2, v7, v8, v13)
        g(&z, v3, v4, v9, v14)
    }

    private static func bytesToWords(_ data: Data) -> [UInt64] {
        var words = [UInt64](repeating: 0, count: 128)
        data.withUnsafeBytes { ptr in
            let u64 = ptr.bindMemory(to: UInt64.self)
            for i in 0..<min(128, u64.count) {
                words[i] = UInt64(littleEndian: u64[i])
            }
        }
        return words
    }

    private static func wordsToBytes(_ words: [UInt64]) -> Data {
        var data = Data(capacity: words.count * 8)
        for w in words {
            var le = w.littleEndian
            data.append(Data(bytes: &le, count: 8))
        }
        return data
    }
}

// MARK: - RFC 7693 BLAKE2b

enum Blake2b {
    private static let iv: [UInt64] = [
        0x6a09e667f3bcc908, 0xbb67ae8584caa73b,
        0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
        0x510e527fade682d1, 0x9b05688c2b3e6c1f,
        0x1f83d9abfb41bd6b, 0x5be0cd19137e2179
    ]

    private static let sigma: [[Int]] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
        [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
        [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
        [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
        [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
        [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
        [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
        [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
        [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
        [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0]
    ]

    static func hash(_ data: Data, outputLength: Int = 64) -> Data {
        let outLen = min(64, max(1, outputLength))
        var h = iv
        h[0] ^= 0x01010000 ^ UInt64(outLen)

        var t0: UInt64 = 0
        var t1: UInt64 = 0
        let bytes = [UInt8](data)
        var offset = 0

        if bytes.isEmpty {
            compress(&h, block: [UInt8](repeating: 0, count: 128), t0: 0, t1: 0, isFinal: true)
        } else {
            while offset < bytes.count {
                let remaining = bytes.count - offset
                let chunkSize = min(128, remaining)
                let isFinal = (offset + chunkSize) == bytes.count

                let (newT0, overflow) = t0.addingReportingOverflow(UInt64(chunkSize))
                t0 = newT0
                if overflow { t1 &+= 1 }

                var block = [UInt8](repeating: 0, count: 128)
                for i in 0..<chunkSize {
                    block[i] = bytes[offset + i]
                }
                compress(&h, block: block, t0: t0, t1: t1, isFinal: isFinal)
                offset += chunkSize
            }
        }

        var output = Data(capacity: 64)
        for word in h {
            var le = word.littleEndian
            output.append(Data(bytes: &le, count: 8))
        }
        return Data(output.prefix(outLen))
    }

    private static func compress(_ h: inout [UInt64], block: [UInt8], t0: UInt64, t1: UInt64, isFinal: Bool) {
        var m = [UInt64](repeating: 0, count: 16)
        block.withUnsafeBytes { ptr in
            let u64 = ptr.bindMemory(to: UInt64.self)
            for i in 0..<16 {
                m[i] = UInt64(littleEndian: u64[i])
            }
        }

        var v = [UInt64](repeating: 0, count: 16)
        for i in 0..<8 {
            v[i] = h[i]
            v[i + 8] = iv[i]
        }
        v[12] ^= t0
        v[13] ^= t1
        if isFinal { v[14] = ~v[14] }

        @inline(__always)
        func rotr(_ x: UInt64, _ n: UInt64) -> UInt64 { (x >> n) | (x << (64 - n)) }

        @inline(__always)
        func mix(_ a: Int, _ b: Int, _ c: Int, _ d: Int, _ x: UInt64, _ y: UInt64) {
            v[a] = v[a] &+ v[b] &+ x
            v[d] = rotr(v[d] ^ v[a], 32)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 24)
            v[a] = v[a] &+ v[b] &+ y
            v[d] = rotr(v[d] ^ v[a], 16)
            v[c] = v[c] &+ v[d]
            v[b] = rotr(v[b] ^ v[c], 63)
        }

        for r in 0..<12 {
            let s = sigma[r % 10]
            mix(0, 4, 8, 12, m[s[0]], m[s[1]])
            mix(1, 5, 9, 13, m[s[2]], m[s[3]])
            mix(2, 6, 10, 14, m[s[4]], m[s[5]])
            mix(3, 7, 11, 15, m[s[6]], m[s[7]])
            mix(0, 5, 10, 15, m[s[8]], m[s[9]])
            mix(1, 6, 11, 12, m[s[10]], m[s[11]])
            mix(2, 7, 8, 13, m[s[12]], m[s[13]])
            mix(3, 4, 9, 14, m[s[14]], m[s[15]])
        }

        for i in 0..<8 {
            h[i] ^= v[i] ^ v[i + 8]
        }
    }
}

private extension Data {
    mutating func appendLE(_ value: UInt32) {
        var le = value.littleEndian
        append(Data(bytes: &le, count: 4))
    }
}
