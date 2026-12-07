import Foundation
import AppKit
import Carbon
import ServiceManagement

// MARK: - Clipboard Auto-Clear Service

/// Copies OTP codes to `NSPasteboard` and clears them after the configured timeout
/// ONLY if the user has not copied something else in the meantime (`changeCount` check).
@MainActor
final class ClipboardService: ObservableObject {
    static let shared = ClipboardService()

    @Published var autoClearSeconds: Int {
        didSet {
            UserDefaults.standard.set(autoClearSeconds, forKey: "tapkey.clipboardAutoClearSeconds")
        }
    }
    @Published private(set) var lastCopiedLabel: String?

    private var clearWorkItem: DispatchWorkItem?

    init() {
        let saved = UserDefaults.standard.object(forKey: "tapkey.clipboardAutoClearSeconds") as? Int
        self.autoClearSeconds = saved ?? 30
    }

    func copyCode(_ code: String, label: String) {
        let pasteboard = NSPasteboard.general
        pasteboard.clearContents()
        pasteboard.setString(code, forType: .string)
        // Mark as concealed/transient for clipboard managers
        pasteboard.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.TransientType"))
        pasteboard.setData(Data(), forType: NSPasteboard.PasteboardType("org.nspasteboard.ConcealedType"))

        let expectedChangeCount = pasteboard.changeCount
        lastCopiedLabel = label

        clearWorkItem?.cancel()
        if autoClearSeconds > 0 {
            let work = DispatchWorkItem {
                if NSPasteboard.general.changeCount == expectedChangeCount {
                    NSPasteboard.general.clearContents()
                }
            }
            clearWorkItem = work
            DispatchQueue.main.asyncAfter(deadline: .now() + .seconds(autoClearSeconds), execute: work)
        }
    }
}

// MARK: - Global Hotkey Service (Carbon RegisterEventHotKey)

@MainActor
final class GlobalHotkeyService: ObservableObject {
    static let shared = GlobalHotkeyService()

    @Published var configuration: HotkeyConfiguration {
        didSet {
            if let data = try? JSONEncoder().encode(configuration) {
                UserDefaults.standard.set(data, forKey: "tapkey.globalHotkey")
            }
            registerCurrentHotkey()
        }
    }

    var onTrigger: (() -> Void)?

    private var hotKeyRef: EventHotKeyRef?
    private var eventHandlerRef: EventHandlerRef?
    private let hotKeyID = EventHotKeyID(signature: OSType(0x5441504B), id: 1) // 'TAPK'

    init() {
        if let data = UserDefaults.standard.data(forKey: "tapkey.globalHotkey"),
           let decoded = try? JSONDecoder().decode(HotkeyConfiguration.self, from: data) {
            self.configuration = decoded
        } else {
            self.configuration = HotkeyConfiguration()
        }
        installHandler()
        registerCurrentHotkey()
    }

    deinit {
        if let ref = hotKeyRef {
            UnregisterEventHotKey(ref)
        }
        if let handler = eventHandlerRef {
            RemoveEventHandler(handler)
        }
    }

    private func installHandler() {
        var eventType = EventTypeSpec(
            eventClass: OSType(kEventClassKeyboard),
            eventKind: UInt32(kEventHotKeyPressed)
        )

        let callback: EventHandlerUPP = { _, _, _ in
            Task { @MainActor in
                GlobalHotkeyService.shared.onTrigger?()
            }
            return noErr
        }

        InstallEventHandler(
            GetApplicationEventTarget(),
            callback,
            1,
            &eventType,
            nil,
            &eventHandlerRef
        )
    }

    func registerCurrentHotkey() {
        if let ref = hotKeyRef {
            UnregisterEventHotKey(ref)
            hotKeyRef = nil
        }

        RegisterEventHotKey(
            configuration.keyCode,
            configuration.modifiers,
            hotKeyID,
            GetApplicationEventTarget(),
            0,
            &hotKeyRef
        )
    }
}

// MARK: - Launch at Login Service (SMAppService)

@MainActor
final class LoginItemService: ObservableObject {
    static let shared = LoginItemService()

    @Published private(set) var isEnabled: Bool = false

    init() {
        refreshStatus()
    }

    func refreshStatus() {
        isEnabled = (SMAppService.mainApp.status == .enabled)
    }

    func setEnabled(_ enabled: Bool) {
        do {
            if enabled {
                try SMAppService.mainApp.register()
            } else {
                try SMAppService.mainApp.unregister()
            }
        } catch {
            // Silently ignore in unsigned dev builds where login item registration may require /Applications install
        }
        refreshStatus()
    }
}
