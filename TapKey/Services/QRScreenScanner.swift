import Foundation
import AppKit
import ScreenCaptureKit
import Vision

enum QRScannerError: LocalizedError {
    case cancelled
    case screenPermissionDenied
    case captureFailed(String)
    case noQRCodeFound
    case notOTPAuthURI(String)

    var errorDescription: String? {
        switch self {
        case .cancelled: return "QR capture was cancelled."
        case .screenPermissionDenied: return "Screen Recording permission is required to capture QR codes from your screen."
        case .captureFailed(let msg): return "Screen capture failed: \(msg)"
        case .noQRCodeFound: return "No QR code was detected in the selected area."
        case .notOTPAuthURI(let found): return "QR code found, but it is not an otpauth:// authenticator URI (\(found.prefix(40))...)."
        }
    }
}

/// Captures a user-selected screen region strictly in memory using ScreenCaptureKit
/// and decodes QR codes using Apple Vision (`VNDetectBarcodesRequest`).
@MainActor
final class QRScreenScanner {
    static let shared = QRScreenScanner()

    private var overlayWindows: [SelectionOverlayWindow] = []

    /// Launches a translucent crosshair overlay across displays, captures only the chosen rect via ScreenCaptureKit,
    /// and returns the parsed `VaultAccount` without ever writing an image to disk.
    func scanQRFromScreen() async throws -> VaultAccount {
        guard CGPreflightScreenCaptureAccess() || CGRequestScreenCaptureAccess() else {
            throw QRScannerError.screenPermissionDenied
        }

        let selection = try await presentSelectionOverlay()
        let cgImage = try await captureRegionInMemory(selection: selection)
        let payloads = try decodeQRCodes(in: cgImage)

        guard !payloads.isEmpty else {
            throw QRScannerError.noQRCodeFound
        }
        for payload in payloads {
            if let account = try? OTPAuthURI.parse(payload) {
                return account
            }
        }
        throw QRScannerError.notOTPAuthURI(payloads[0])
    }

    /// Decodes a QR code directly from an image file (PNG/JPG/HEIC/TIFF) in memory.
    func scanQRFromImageURL(_ url: URL) throws -> VaultAccount {
        guard let image = NSImage(contentsOf: url),
              let cgImage = image.cgImage(forProposedRect: nil, context: nil, hints: nil) else {
            throw QRScannerError.captureFailed("Could not open image file.")
        }
        let payloads = try decodeQRCodes(in: cgImage)
        guard !payloads.isEmpty else {
            throw QRScannerError.noQRCodeFound
        }
        for payload in payloads {
            if let account = try? OTPAuthURI.parse(payload) {
                return account
            }
        }
        throw QRScannerError.notOTPAuthURI(payloads[0])
    }

    // MARK: - Vision QR Decoding

    nonisolated func decodeQRCodes(in cgImage: CGImage) throws -> [String] {
        let request = VNDetectBarcodesRequest()
        request.symbologies = [.qr]
        let handler = VNImageRequestHandler(cgImage: cgImage, options: [:])
        try handler.perform([request])
        let observations = request.results ?? []
        return observations.compactMap(\.payloadStringValue)
    }

    // MARK: - ScreenCaptureKit In-Memory Region Capture

    private struct ScreenSelection {
        let screen: NSScreen
        /// Rect in AppKit display-local points (origin bottom-left)
        let localRect: CGRect
    }

    private func captureRegionInMemory(selection: ScreenSelection) async throws -> CGImage {
        let content = try await SCShareableContent.excludingDesktopWindows(false, onScreenWindowsOnly: true)

        let screenNumber = selection.screen.deviceDescription[NSDeviceDescriptionKey("NSScreenNumber")] as? CGDirectDisplayID
        guard let display = content.displays.first(where: { $0.displayID == screenNumber }) ?? content.displays.first else {
            throw QRScannerError.captureFailed("No display available for ScreenCaptureKit.")
        }

        // Convert AppKit bottom-left local rect to top-left display coordinates
        let flippedY = selection.screen.frame.height - selection.localRect.maxY
        let sourceRect = CGRect(
            x: max(0, selection.localRect.minX),
            y: max(0, flippedY),
            width: max(8, selection.localRect.width),
            height: max(8, selection.localRect.height)
        )

        let filter = SCContentFilter(display: display, excludingWindows: [])
        let config = SCStreamConfiguration()
        let scale = selection.screen.backingScaleFactor
        config.sourceRect = sourceRect
        config.width = Int(sourceRect.width * scale)
        config.height = Int(sourceRect.height * scale)
        config.showsCursor = false
        config.scalesToFit = false

        return try await SCScreenshotManager.captureImage(contentFilter: filter, configuration: config)
    }

    // MARK: - Interactive Selection Overlay

    private func presentSelectionOverlay() async throws -> ScreenSelection {
        try await withCheckedThrowingContinuation { continuation in
            var resumed = false

            @MainActor
            func finish(_ result: Result<ScreenSelection, Error>) {
                guard !resumed else { return }
                resumed = true
                for win in self.overlayWindows {
                    win.orderOut(nil)
                }
                self.overlayWindows.removeAll()
                NSCursor.arrow.set()
                continuation.resume(with: result)
            }

            self.overlayWindows.removeAll()
            for screen in NSScreen.screens {
                let win = SelectionOverlayWindow(screen: screen) { rect in
                    Task { @MainActor in
                        if let rect, rect.width >= 12, rect.height >= 12 {
                            finish(.success(ScreenSelection(screen: screen, localRect: rect)))
                        } else {
                            finish(.failure(QRScannerError.cancelled))
                        }
                    }
                }
                self.overlayWindows.append(win)
                win.makeKeyAndOrderFront(nil)
            }
            NSApp.activate(ignoringOtherApps: true)
            NSCursor.crosshair.set()
        }
    }
}

private final class SelectionOverlayWindow: NSWindow {
    init(screen: NSScreen, onComplete: @escaping (CGRect?) -> Void) {
        super.init(
            contentRect: screen.frame,
            styleMask: [.borderless],
            backing: .buffered,
            defer: false
        )
        self.setFrame(screen.frame, display: true)
        self.level = .screenSaver
        self.isOpaque = false
        self.backgroundColor = .clear
        self.hasShadow = false
        self.ignoresMouseEvents = false
        self.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]

        let view = SelectionCanvasView(frame: NSRect(origin: .zero, size: screen.frame.size), onComplete: onComplete)
        self.contentView = view
    }

    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { true }
}

private final class SelectionCanvasView: NSView {
    private let onComplete: (CGRect?) -> Void
    private var startPoint: NSPoint?
    private var currentPoint: NSPoint?

    init(frame: NSRect, onComplete: @escaping (CGRect?) -> Void) {
        self.onComplete = onComplete
        super.init(frame: frame)
    }

    required init?(coder: NSCoder) { fatalError() }

    override var acceptsFirstResponder: Bool { true }

    override func keyDown(with event: NSEvent) {
        if event.keyCode == 53 { // Escape
            onComplete(nil)
        }
    }

    override func mouseDown(with event: NSEvent) {
        startPoint = convert(event.locationInWindow, from: nil)
        currentPoint = startPoint
        needsDisplay = true
    }

    override func mouseDragged(with event: NSEvent) {
        currentPoint = convert(event.locationInWindow, from: nil)
        needsDisplay = true
    }

    override func mouseUp(with event: NSEvent) {
        currentPoint = convert(event.locationInWindow, from: nil)
        let rect = selectionRect
        onComplete(rect)
    }

    private var selectionRect: CGRect? {
        guard let start = startPoint, let end = currentPoint else { return nil }
        return CGRect(
            x: min(start.x, end.x),
            y: min(start.y, end.y),
            width: abs(end.x - start.x),
            height: abs(end.y - start.y)
        )
    }

    override func draw(_ dirtyRect: NSRect) {
        NSColor.black.withAlphaComponent(0.28).setFill()
        bounds.fill()

        if let rect = selectionRect, rect.width > 2, rect.height > 2 {
            NSColor.clear.setFill()
            rect.fill(using: .copy)

            let path = NSBezierPath(roundedRect: rect, xRadius: 8, yRadius: 8)
            NSColor(calibratedRed: 0.063, green: 0.725, blue: 0.506, alpha: 0.95).setStroke()
            path.lineWidth = 2.0
            path.stroke()
        }

        // Subtle instruction pill at top center
        let text = "Drag to select QR code  •  Press Esc to cancel"
        let attrs: [NSAttributedString.Key: Any] = [
            .font: NSFont.systemFont(ofSize: 13, weight: .semibold),
            .foregroundColor: NSColor.white
        ]
        let size = text.size(withAttributes: attrs)
        let pillRect = NSRect(
            x: (bounds.width - size.width - 28) / 2,
            y: bounds.height - 76,
            width: size.width + 28,
            height: 32
        )
        let pillPath = NSBezierPath(roundedRect: pillRect, xRadius: 16, yRadius: 16)
        NSColor.black.withAlphaComponent(0.72).setFill()
        pillPath.fill()
        text.draw(
            at: NSPoint(x: pillRect.minX + 14, y: pillRect.minY + (pillRect.height - size.height) / 2),
            withAttributes: attrs
        )
    }
}
