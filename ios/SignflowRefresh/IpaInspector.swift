import Compression
import Foundation

struct IpaMetadata: Equatable, Sendable, Identifiable {
    var id: String { filePath }
    let filePath: String
    let fileName: String
    let name: String
    let bundleId: String
    let version: String
    let build: String
    let fileSizeBytes: Int64
}

enum IpaInspector {
    private static let maxArchiveSize: Int64 = 4 * 1024 * 1024 * 1024
    private static let maxPlistBytes = 1024 * 1024
    private static let maxCdEntries = 100_000

    static var documentsDirectory: URL {
        FileManager.default.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }

    static func sanitizeFilename(_ rawName: String, expectedExtension: String) -> String? {
        let base = URL(fileURLWithPath: rawName).lastPathComponent.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !base.isEmpty, base != ".", base != "..",
              !base.contains("/"), !base.contains("\\"), !base.contains("\0") else {
            return nil
        }
        if base.lowercased().hasSuffix(".\(expectedExtension.lowercased())") {
            return base
        }
        return "\(base).\(expectedExtension)"
    }

    @discardableResult
    static func importIpa(from sourceURL: URL) throws -> URL {
        let accessed = sourceURL.startAccessingSecurityScopedResource()
        defer {
            if accessed {
                sourceURL.stopAccessingSecurityScopedResource()
            }
        }
        let values = try sourceURL.resourceValues(forKeys: [.isRegularFileKey, .fileSizeKey])
        guard values.isRegularFile != false else {
            throw NSError(domain: "SignflowIpa", code: 1, userInfo: [NSLocalizedDescriptionKey: "Выберите обычный .ipa файл."])
        }
        guard let safeName = sanitizeFilename(sourceURL.lastPathComponent, expectedExtension: "ipa") else {
            throw NSError(domain: "SignflowIpa", code: 2, userInfo: [NSLocalizedDescriptionKey: "Некорректное имя файла IPA."])
        }
        // Validate Info.plist inside IPA before copying into Documents.
        let _ = try inspect(at: sourceURL)

        let dst = documentsDirectory.appendingPathComponent(safeName, isDirectory: false)
        if dst.standardizedFileURL != sourceURL.standardizedFileURL {
            if FileManager.default.fileExists(atPath: dst.path) {
                try FileManager.default.removeItem(at: dst)
            }
            try FileManager.default.copyItem(at: sourceURL, to: dst)
        }
        return dst
    }

    static func scanDocuments() -> [IpaMetadata] {
        let items = (try? FileManager.default.contentsOfDirectory(
            at: documentsDirectory,
            includingPropertiesForKeys: [.isRegularFileKey, .fileSizeKey]
        )) ?? []
        return items
            .filter { $0.pathExtension.lowercased() == "ipa" }
            .sorted { $0.lastPathComponent.localizedCaseInsensitiveCompare($1.lastPathComponent) == .orderedAscending }
            .map { url in
                if let parsed = try? inspect(at: url) {
                    return parsed
                }
                let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize).map(Int64.init) ?? 0
                let stem = url.deletingPathExtension().lastPathComponent
                return IpaMetadata(
                    filePath: url.path,
                    fileName: url.lastPathComponent,
                    name: stem,
                    bundleId: "",
                    version: "—",
                    build: "",
                    fileSizeBytes: size
                )
            }
    }

    static func inspect(at url: URL) throws -> IpaMetadata {
        let fh = try FileHandle(forReadingFrom: url)
        defer { try? fh.close() }

        let fileSize = try Int64(fh.seekToEnd())
        guard fileSize > 22, fileSize <= maxArchiveSize else {
            throw NSError(domain: "SignflowIpa", code: 3, userInfo: [NSLocalizedDescriptionKey: "Некорректный размер IPA."])
        }

        let tailLen = min(fileSize, 65_557)
        try fh.seek(toOffset: UInt64(fileSize - tailLen))
        let tail = fh.readData(ofLength: Int(tailLen))
        guard let eocdOffset = findEocd(in: tail) else {
            throw NSError(domain: "SignflowIpa", code: 4, userInfo: [NSLocalizedDescriptionKey: "Повреждённый ZIP/IPA архив."])
        }

        let cdCount = Int(readU16LE(tail, eocdOffset + 10))
        let cdSize = Int(readU32LE(tail, eocdOffset + 12))
        let cdOffset = Int64(readU32LE(tail, eocdOffset + 16))
        guard cdCount > 0, cdCount <= maxCdEntries, cdSize > 0, cdSize <= 64 * 1024 * 1024,
              cdOffset >= 0, cdOffset + Int64(cdSize) <= fileSize else {
            throw NSError(domain: "SignflowIpa", code: 5, userInfo: [NSLocalizedDescriptionKey: "Некорректный каталог архива IPA."])
        }

        try fh.seek(toOffset: UInt64(cdOffset))
        let cdData = fh.readData(ofLength: cdSize)
        guard cdData.count == cdSize else {
            throw NSError(domain: "SignflowIpa", code: 6, userInfo: [NSLocalizedDescriptionKey: "Не удалось прочитать каталог IPA."])
        }

        var cursor = 0
        var match: (method: UInt16, compSize: Int, uncompSize: Int, localOffset: Int64)?
        var matches = 0

        for _ in 0..<cdCount {
            guard cursor + 46 <= cdData.count, readU32LE(cdData, cursor) == 0x0201_4B50 else {
                break
            }
            let flags = readU16LE(cdData, cursor + 8)
            let method = readU16LE(cdData, cursor + 10)
            let compSize = Int(readU32LE(cdData, cursor + 20))
            let uncompSize = Int(readU32LE(cdData, cursor + 24))
            let nameLen = Int(readU16LE(cdData, cursor + 28))
            let extraLen = Int(readU16LE(cdData, cursor + 30))
            let commentLen = Int(readU16LE(cdData, cursor + 32))
            let localOffset = Int64(readU32LE(cdData, cursor + 42))
            let totalEntryLen = 46 + nameLen + extraLen + commentLen
            guard cursor + totalEntryLen <= cdData.count else { break }

            let nameSlice = cdData[(cursor + 46)..<(cursor + 46 + nameLen)]
            if let entryName = String(data: nameSlice, encoding: .utf8), isMainInfoPlist(entryName) {
                guard (flags & 0x1) == 0, method == 0 || method == 8 else {
                    throw NSError(domain: "SignflowIpa", code: 7, userInfo: [NSLocalizedDescriptionKey: "Info.plist зашифрован или сжатие не поддерживается."])
                }
                guard uncompSize > 0, uncompSize <= maxPlistBytes, compSize > 0, compSize <= maxPlistBytes * 2 else {
                    throw NSError(domain: "SignflowIpa", code: 8, userInfo: [NSLocalizedDescriptionKey: "Недопустимый размер Info.plist."])
                }
                match = (method, compSize, uncompSize, localOffset)
                matches += 1
            }
            cursor += totalEntryLen
        }

        guard matches == 1, let info = match else {
            throw NSError(domain: "SignflowIpa", code: 9, userInfo: [NSLocalizedDescriptionKey: "В IPA должен быть один основной файл Info.plist."])
        }

        try fh.seek(toOffset: UInt64(info.localOffset))
        let lfh = fh.readData(ofLength: 30)
        guard lfh.count == 30, readU32LE(lfh, 0) == 0x0403_4B50 else {
            throw NSError(domain: "SignflowIpa", code: 10, userInfo: [NSLocalizedDescriptionKey: "Повреждён заголовок Info.plist."])
        }
        let lfhNameLen = Int(readU16LE(lfh, 26))
        let lfhExtraLen = Int(readU16LE(lfh, 28))
        let dataOffset = info.localOffset + 30 + Int64(lfhNameLen + lfhExtraLen)
        guard dataOffset + Int64(info.compSize) <= fileSize else {
            throw NSError(domain: "SignflowIpa", code: 11, userInfo: [NSLocalizedDescriptionKey: "Смещение Info.plist выходит за пределы файла."])
        }

        try fh.seek(toOffset: UInt64(dataOffset))
        let compressed = fh.readData(ofLength: info.compSize)
        guard compressed.count == info.compSize else {
            throw NSError(domain: "SignflowIpa", code: 12, userInfo: [NSLocalizedDescriptionKey: "Неполные данные Info.plist."])
        }

        let plistData: Data
        if info.method == 0 {
            plistData = compressed
        } else {
            plistData = try inflateRawDeflate(compressed, expectedSize: info.uncompSize)
        }

        guard let obj = try PropertyListSerialization.propertyList(from: plistData, options: [], format: nil) as? [String: Any] else {
            throw NSError(domain: "SignflowIpa", code: 13, userInfo: [NSLocalizedDescriptionKey: "Info.plist имеет неверный формат."])
        }

        let bundleId = (obj["CFBundleIdentifier"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
        let displayName = ["CFBundleDisplayName", "CFBundleName", "CFBundleExecutable"]
            .compactMap { (obj[$0] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) }
            .first(where: { !$0.isEmpty }) ?? url.deletingPathExtension().lastPathComponent
        let version = (obj["CFBundleShortVersionString"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? "1.0"
        let build: String
        if let s = obj["CFBundleVersion"] as? String {
            build = s.trimmingCharacters(in: .whitespacesAndNewlines)
        } else if let n = obj["CFBundleVersion"] as? NSNumber {
            build = n.stringValue
        } else {
            build = "1"
        }

        guard !bundleId.isEmpty else {
            throw NSError(domain: "SignflowIpa", code: 14, userInfo: [NSLocalizedDescriptionKey: "Отсутствует CFBundleIdentifier в Info.plist."])
        }

        return IpaMetadata(
            filePath: url.path,
            fileName: url.lastPathComponent,
            name: displayName,
            bundleId: bundleId,
            version: version,
            build: build,
            fileSizeBytes: fileSize
        )
    }

    private static func isMainInfoPlist(_ name: String) -> Bool {
        let parts = name.split(separator: "/", omittingEmptySubsequences: false)
        return parts.count == 3
            && parts[0] == "Payload"
            && parts[1].hasSuffix(".app")
            && !parts[1].contains("\\")
            && parts[2] == "Info.plist"
    }

    private static func inflateRawDeflate(_ input: Data, expectedSize: Int) throws -> Data {
        guard expectedSize > 0, expectedSize <= maxPlistBytes else {
            throw NSError(domain: "SignflowIpa", code: 15, userInfo: [NSLocalizedDescriptionKey: "Неверный размер Info.plist."])
        }
        var out = Data(count: expectedSize + 1)
        let decodedCount = input.withUnsafeBytes { srcRaw -> Int in
            guard let srcBase = srcRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return 0 }
            return out.withUnsafeMutableBytes { dstRaw -> Int in
                guard let dstBase = dstRaw.baseAddress?.assumingMemoryBound(to: UInt8.self) else { return 0 }
                return compression_decode_buffer(
                    dstBase,
                    expectedSize + 1,
                    srcBase,
                    input.count,
                    nil,
                    COMPRESSION_ZLIB
                )
            }
        }
        guard decodedCount == expectedSize else {
            throw NSError(domain: "SignflowIpa", code: 16, userInfo: [NSLocalizedDescriptionKey: "Не удалось распаковать Info.plist."])
        }
        return out.prefix(decodedCount)
    }

    private static func findEocd(in tail: Data) -> Int? {
        guard tail.count >= 22 else { return nil }
        for idx in stride(from: tail.count - 22, through: 0, by: -1) {
            if tail[idx] == 0x50, tail[idx + 1] == 0x4B, tail[idx + 2] == 0x05, tail[idx + 3] == 0x06 {
                let commentLen = Int(readU16LE(tail, idx + 20))
                if idx + 22 + commentLen == tail.count {
                    return idx
                }
            }
        }
        return nil
    }

    private static func readU16LE(_ data: Data, _ offset: Int) -> UInt16 {
        UInt16(data[offset]) | (UInt16(data[offset + 1]) << 8)
    }

    private static func readU32LE(_ data: Data, _ offset: Int) -> UInt32 {
        UInt32(data[offset])
            | (UInt32(data[offset + 1]) << 8)
            | (UInt32(data[offset + 2]) << 16)
            | (UInt32(data[offset + 3]) << 24)
    }
}
