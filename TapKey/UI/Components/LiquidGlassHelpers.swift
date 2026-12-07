import SwiftUI

// MARK: - Native Liquid Glass Helpers (macOS 26+ with macOS 14–15 fallback)

extension View {
    /// Applies native Liquid Glass on macOS 26+ and `.ultraThinMaterial` fallback on macOS 14–15.
    /// Never apply inside `List` or `ScrollView` rows — use only on fixed chrome, pills, HUDs, and status surfaces.
    @ViewBuilder
    func tapKeyGlassSurface(cornerRadius: CGFloat = 14, interactive: Bool = false) -> some View {
        if #available(macOS 26, *) {
            if interactive {
                self.glassEffect(.regular.interactive(), in: .rect(cornerRadius: cornerRadius))
            } else {
                self.glassEffect(.regular, in: .rect(cornerRadius: cornerRadius))
            }
        } else {
            self.background(.ultraThinMaterial, in: RoundedRectangle(cornerRadius: cornerRadius, style: .continuous))
        }
    }

    @ViewBuilder
    func tapKeyGlassCapsule(tint: Color? = nil, interactive: Bool = false) -> some View {
        if #available(macOS 26, *) {
            if let tint {
                if interactive {
                    self.glassEffect(.regular.tint(tint).interactive(), in: .capsule)
                } else {
                    self.glassEffect(.regular.tint(tint), in: .capsule)
                }
            } else if interactive {
                self.glassEffect(.regular.interactive(), in: .capsule)
            } else {
                self.glassEffect(.regular, in: .capsule)
            }
        } else {
            if let tint {
                self.background(tint.opacity(0.18), in: Capsule())
            } else {
                self.background(.ultraThinMaterial, in: Capsule())
            }
        }
    }

    /// Secondary neutral glass button (uses `.buttonStyle(.glass)` on macOS 26+).
    @ViewBuilder
    func tapKeyGlassButton(shape: ButtonBorderShape = .capsule) -> some View {
        if #available(macOS 26, *) {
            self
                .buttonStyle(.glass)
                .buttonBorderShape(shape)
        } else {
            self
                .buttonStyle(.bordered)
                .buttonBorderShape(shape)
        }
    }

    /// Primary tinted glass button (solid `Color` tint only, never gradient).
    @ViewBuilder
    func tapKeyProminentGlassButton(tint: Color = .accentColor, shape: ButtonBorderShape = .capsule) -> some View {
        if #available(macOS 26, *) {
            self
                .buttonStyle(.glassProminent)
                .tint(tint)
                .buttonBorderShape(shape)
        } else {
            self
                .buttonStyle(.borderedProminent)
                .tint(tint)
                .buttonBorderShape(shape)
        }
    }

    /// Bottom fixed action bar using `.safeAreaBar(edge: .bottom)` on macOS 26+ and `.safeAreaInset` fallback on macOS 14–15.
    @ViewBuilder
    func tapKeyBottomBar<BarContent: View>(@ViewBuilder content: () -> BarContent) -> some View {
        if #available(macOS 26, *) {
            self.safeAreaBar(edge: .bottom) {
                content()
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
            }
        } else {
            self.safeAreaInset(edge: .bottom, spacing: 0) {
                content()
                    .padding(.horizontal, 16)
                    .padding(.vertical, 10)
                    .background(.bar)
            }
        }
    }
}

/// Groups adjacent Liquid Glass elements into a `GlassEffectContainer` on macOS 26+ for native liquid merge transitions.
struct TapKeyGlassGroup<Content: View>: View {
    let spacing: CGFloat
    @ViewBuilder let content: () -> Content

    init(spacing: CGFloat = 12, @ViewBuilder content: @escaping () -> Content) {
        self.spacing = spacing
        self.content = content
    }

    var body: some View {
        if #available(macOS 26, *) {
            GlassEffectContainer(spacing: spacing) {
                content()
            }
        } else {
            content()
        }
    }
}

extension ToolbarContent {
    /// Hides the default shared Liquid Glass toolbar background on macOS 26+ for custom status chips/labels.
    @ToolbarContentBuilder
    func tapKeyHideSharedBackground() -> some ToolbarContent {
        if #available(macOS 26, *) {
            self.sharedBackgroundVisibility(.hidden)
        } else {
            self
        }
    }
}

// MARK: - Brand Palette & Shared Components

enum TapKeyTheme {
    static let emerald = Color(red: 0.063, green: 0.725, blue: 0.506)
    static let cyan = Color(red: 0.145, green: 0.675, blue: 0.867)
    static let amber = Color(red: 0.961, green: 0.620, blue: 0.043)
    static let coral = Color(red: 0.937, green: 0.267, blue: 0.267)

    static func avatarColor(for name: String) -> Color {
        let palette: [Color] = [
            emerald,
            cyan,
            Color(red: 0.388, green: 0.400, blue: 0.945),
            Color(red: 0.545, green: 0.361, blue: 0.965),
            Color(red: 0.925, green: 0.286, blue: 0.600),
            Color(red: 0.961, green: 0.620, blue: 0.043),
            Color(red: 0.055, green: 0.647, blue: 0.914)
        ]
        var hash = 5381
        for byte in name.lowercased().utf8 {
            hash = ((hash << 5) &+ hash) &+ Int(byte)
        }
        return palette[abs(hash) % palette.count]
    }
}

struct ServiceAvatarBadge: View {
    let title: String
    var size: CGFloat = 34

    private var initials: String {
        let trimmed = title.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "?" }
        let parts = trimmed.split(separator: " ")
        if parts.count >= 2 {
            return String(parts[0].prefix(1) + parts[1].prefix(1)).uppercased()
        }
        return String(trimmed.prefix(2)).uppercased()
    }

    var body: some View {
        let tint = TapKeyTheme.avatarColor(for: title)
        ZStack {
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .fill(tint.opacity(0.16))
            RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                .strokeBorder(tint.opacity(0.32), lineWidth: 0.75)
            Text(initials)
                .font(.system(size: size * 0.36, weight: .semibold, design: .rounded))
                .foregroundStyle(tint)
        }
        .frame(width: size, height: size)
    }
}

/// Smooth radial countdown timer ring for 30s TOTP windows.
struct CircularCountdownRing: View {
    let progress: Double
    let remainingSeconds: Int
    var size: CGFloat = 26
    var showSecondsText: Bool = true

    private var ringColor: Color {
        if remainingSeconds <= 5 { return TapKeyTheme.coral }
        if remainingSeconds <= 10 { return TapKeyTheme.amber }
        return TapKeyTheme.emerald
    }

    var body: some View {
        ZStack {
            Circle()
                .stroke(Color.primary.opacity(0.10), lineWidth: 2.5)
            Circle()
                .trim(from: 0, to: CGFloat(min(1, max(0, progress))))
                .stroke(ringColor, style: StrokeStyle(lineWidth: 2.5, lineCap: .round))
                .rotationEffect(.degrees(-90))
                .animation(.linear(duration: 0.25), value: progress)

            if showSecondsText {
                Text("\(remainingSeconds)")
                    .font(.system(size: size * 0.36, weight: .semibold, design: .rounded))
                    .monospacedDigit()
                    .foregroundStyle(remainingSeconds <= 5 ? TapKeyTheme.coral : .secondary)
            }
        }
        .frame(width: size, height: size)
    }
}

/// Floating Liquid Glass toast notification overlay.
struct ToastOverlayView: View {
    let message: String?
    var isError: Bool = false

    var body: some View {
        if let message {
            HStack(spacing: 8) {
                Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                    .foregroundStyle(isError ? TapKeyTheme.coral : TapKeyTheme.emerald)
                Text(message)
                    .font(.callout.weight(.medium))
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 10)
            .tapKeyGlassCapsule()
            .transition(.move(edge: .top).combined(with: .opacity))
            .padding(.top, 14)
        }
    }
}
