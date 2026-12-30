import SwiftUI

enum SignflowPalette {
    static let skyTop = Color(rgb: 0x214468)
    static let skyUpperMid = Color(rgb: 0x93B3CC)
    static let skyWarm = Color(rgb: 0xFFDFC2)
    static let skyDeep = Color(rgb: 0x0D1E38)
    static let mountainBase = Color(rgb: 0x0B1C34)
    static let sunCore = Color(rgb: 0xFFF6E3)

    static let ridgeHexes: [UInt32] = [
        0xA8A6B0,
        0x8C94AB,
        0x707F9C,
        0x4F6788,
        0x395475,
        0x243F60,
        0x132C49,
        0x0B1C34,
    ]

    static let wordmark = Color(rgb: 0xF9FBFF)
    static let feedbackNeutral = Color(rgb: 0xD5E6F4)
    static let feedbackOk = Color(rgb: 0xA8ECD8)
    static let feedbackError = Color(rgb: 0xFFD0BB)

    static let glassCardFill = Color(rgb: 0x172D44)
    static let glassCardBorder = Color(rgb: 0x45627E)
    static let glassCardText = Color(rgb: 0xF0F6FC)
    static let glassCardSubtext = Color(rgb: 0xC3D6E7)

    static let chipFill = Color(rgb: 0x284157)
    static let chipBorder = Color(rgb: 0x536E84)
    static let chipText = Color(rgb: 0xE8F0F8)
    static let chipReadyFill = Color(rgb: 0x244763)
    static let chipReadyBorder = Color(rgb: 0x517DA0)
    static let chipReadyText = Color(rgb: 0xD9EDFF)

    static let lightBg = Color(rgb: 0xF6F7FA)
    static let lightPaper = Color.white
    static let lightPaperBorder = Color(rgb: 0xDFE7EF)
    static let lightHeading = Color(rgb: 0x182B3F)
    static let lightText = Color(rgb: 0x23384C)
    static let lightMuted = Color(rgb: 0x53687E)
    static let lightRule = Color(rgb: 0xDCE5EE)
    static let lightHelp = Color(rgb: 0xEDF2F7)
    static let lightFieldBorder = Color(rgb: 0xD5DFE9)
    static let lightFocus = Color(rgb: 0x5B96CB)
}

extension Color {
    init(rgb: UInt32, opacity: Double = 1.0) {
        self.init(
            .sRGB,
            red: Double((rgb >> 16) & 0xFF) / 255.0,
            green: Double((rgb >> 8) & 0xFF) / 255.0,
            blue: Double(rgb & 0xFF) / 255.0,
            opacity: opacity
        )
    }

    init(argb: UInt32) {
        self.init(
            .sRGB,
            red: Double((argb >> 16) & 0xFF) / 255.0,
            green: Double((argb >> 8) & 0xFF) / 255.0,
            blue: Double(argb & 0xFF) / 255.0,
            opacity: Double((argb >> 24) & 0xFF) / 255.0
        )
    }
}

struct HorizonBackgroundView: View {
    let isReady: Bool
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var sunrise: Double = 0

    var body: some View {
        Canvas { context, size in
            let w = size.width
            let h = size.height
            guard w > 0, h > 0 else { return }

            let skyRect = CGRect(origin: .zero, size: size)
            let skyGradient = Gradient(stops: [
                .init(color: SignflowPalette.skyTop, location: 0.0),
                .init(color: SignflowPalette.skyUpperMid, location: 0.24),
                .init(color: SignflowPalette.skyWarm, location: 0.42),
                .init(color: SignflowPalette.skyDeep, location: 1.0),
            ])
            context.fill(
                Path(skyRect),
                with: .linearGradient(
                    skyGradient,
                    startPoint: .zero,
                    endPoint: CGPoint(x: 0, y: h)
                )
            )

            // Sun halo matching desktop Horizon::_draw_sun
            let skyY = h * (0.37 - sunrise * 0.075)
            let skyX = w * 0.67
            let sunR = max(24.0, 44.0 * min(w / 460.0, h / 740.0))
            let sunCenter = CGPoint(x: skyX, y: skyY)
            let haloRadius = sunR * 2.45
            let haloGradient = Gradient(stops: [
                .init(color: Color(argb: 0xAAFFEDC8), location: 0.0),
                .init(color: Color(argb: 0x83FFF1CE), location: 0.36),
                .init(color: Color(argb: 0x28FFF1DA), location: 0.65),
                .init(color: Color(argb: 0x00FFF1DA), location: 1.0),
            ])
            let haloRect = CGRect(
                x: skyX - haloRadius,
                y: skyY - haloRadius,
                width: haloRadius * 2,
                height: haloRadius * 2
            )
            context.fill(
                Path(ellipseIn: haloRect),
                with: .radialGradient(
                    haloGradient,
                    center: sunCenter,
                    startRadius: 0,
                    endRadius: haloRadius
                )
            )
            let coreRect = CGRect(
                x: skyX - sunR,
                y: skyY - sunR,
                width: sunR * 2,
                height: sunR * 2
            )
            context.fill(Path(ellipseIn: coreRect), with: .color(SignflowPalette.sunCore))

            // 8 mountain ridge layers matching desktop Horizon::_rebuild_layers
            for (j, hex) in SignflowPalette.ridgeHexes.enumerated() {
                let jd = Double(j)
                var contour = Path()
                contour.move(to: CGPoint(x: 0, y: h + 2))
                var stepX = -10.0
                while stepX <= 1010.0 {
                    let y =
                        291.0
                        + jd * 37.0
                        + sin(stepX * 0.008 + jd * 2.0) * 44.0
                        + cos(stepX * 0.019 + jd) * 16.0
                        + sin(stepX * 0.044 + jd) * 5.0
                        + sin(stepX * 0.069) * 3.0
                        + sin(stepX * 95.0 + jd) * 1.25
                        + cos(stepX * 0.006 - 3.0) * 34.0
                    contour.addLine(to: CGPoint(x: stepX * w / 1000.0, y: y * h / 740.0))
                    stepX += 6.0
                }
                contour.addLine(to: CGPoint(x: w + 2, y: h + 2))
                contour.closeSubpath()
                context.fill(contour, with: .color(Color(rgb: hex)))
            }

            // Atmospheric veil over ridges for legibility
            let veil = Gradient(stops: [
                .init(color: Color(argb: 0x46041631), location: 0.0),
                .init(color: Color(argb: 0x00041631), location: 0.31),
                .init(color: Color(argb: 0x24FFDFCC), location: 0.48),
                .init(color: Color(argb: 0x28061329), location: 0.59),
                .init(color: Color(argb: 0x9D071A2D), location: 0.73),
                .init(color: Color(argb: 0xF1031021), location: 1.0),
            ])
            context.fill(
                Path(skyRect),
                with: .linearGradient(veil, startPoint: .zero, endPoint: CGPoint(x: 0, y: h))
            )
        }
        .ignoresSafeArea()
        .onAppear {
            sunrise = isReady ? 1.0 : 0.0
        }
        .onChange(of: isReady) { ready in
            let target = ready ? 1.0 : 0.0
            if reduceMotion {
                sunrise = target
            } else {
                withAnimation(.easeOut(duration: 1.35)) {
                    sunrise = target
                }
            }
        }
    }
}

struct SignflowWordmark: View {
    var size: CGFloat = 30

    var body: some View {
        HStack(spacing: 0) {
            Text("Sign")
                .font(.system(size: size, weight: .semibold, design: .default))
            Text("flow")
                .font(.custom("Georgia-Italic", size: size * 1.09))
        }
        .foregroundColor(SignflowPalette.wordmark)
        .accessibilityLabel("Signflow")
    }
}

struct ConstellationBackground: View {
    let active: Bool
    let softness: Double
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    private static let layer0: [(Double, Double)] = [(13, 8), (25, 24), (41, 8), (56, 21), (69, 9)]
    private static let layer1: [(Double, Double)] = [(16, 21), (31, 8), (49, 25), (63, 14)]

    var body: some View {
        TimelineView(.animation(minimumInterval: 1.0 / 24.0, paused: !active || reduceMotion)) { timeline in
            let phase: Double = (active && !reduceMotion)
                ? (timeline.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 4.2) / 4.2) * (2.0 * .pi)
                : 0.0
            Canvas { context, size in
                let sx = size.width / 80.0
                let sy = size.height / 34.0
                let glowCenter = CGPoint(x: (40.0 + 12.0 * sin(phase)) * sx, y: (15.0 + 2.0 * cos(phase)) * sy)
                let glow = Gradient(stops: [
                    .init(color: Color(rgb: 0x448BC9, opacity: 0.40 * softness), location: 0.0),
                    .init(color: Color(rgb: 0x2A6DAF, opacity: 0.22 * softness), location: 0.62),
                    .init(color: Color(rgb: 0x14325B, opacity: 0.0), location: 1.0),
                ])
                context.fill(
                    Path(CGRect(origin: .zero, size: size)),
                    with: .radialGradient(glow, center: glowCenter, startRadius: 0, endRadius: 43.0 * max(sx, sy))
                )

                for (layerIdx, points, radius, alpha) in [
                    (0, Self.layer0, 0.75, 0.48),
                    (1, Self.layer1, 1.15, 0.76),
                ] {
                    for (idx, pt) in points.enumerated() {
                        let phi = phase + Double(idx) * 0.61 + Double(layerIdx) * 1.3
                        let px = (pt.0 + (3.2 + Double(layerIdx) * 2.7) * sin(phi)) * sx
                        let py = (pt.1 + (1.25 + Double(layerIdx) * 1.15) * cos(phi + 0.4)) * sy
                        if layerIdx == 1 {
                            let halo = CGRect(x: px - 2.3, y: py - 2.3, width: 4.6, height: 4.6)
                            context.fill(
                                Path(ellipseIn: halo),
                                with: .color(Color(rgb: 0x77C5F5, opacity: 0.14 * softness))
                            )
                        }
                        let dot = CGRect(x: px - radius, y: py - radius, width: radius * 2, height: radius * 2)
                        context.fill(
                            Path(ellipseIn: dot),
                            with: .color(Color(rgb: 0xB8D8F8, opacity: alpha * softness))
                        )
                    }
                }
            }
        }
    }
}

struct IpaParcelIcon: View {
    var size: CGFloat = 34

    var body: some View {
        Canvas { context, canvasSize in
            let scaleX = canvasSize.width / 76.0
            let scaleY = canvasSize.height / 94.0

            // Body sheet
            var doc = Path()
            doc.move(to: CGPoint(x: 10 * scaleX, y: 2 * scaleY))
            doc.addLine(to: CGPoint(x: 50 * scaleX, y: 2 * scaleY))
            doc.addLine(to: CGPoint(x: 74 * scaleX, y: 26 * scaleY))
            doc.addLine(to: CGPoint(x: 74 * scaleX, y: 84 * scaleY))
            doc.addQuadCurve(
                to: CGPoint(x: 65 * scaleX, y: 92 * scaleY),
                control: CGPoint(x: 74 * scaleX, y: 92 * scaleY)
            )
            doc.addLine(to: CGPoint(x: 11 * scaleX, y: 92 * scaleY))
            doc.addQuadCurve(
                to: CGPoint(x: 2 * scaleX, y: 84 * scaleY),
                control: CGPoint(x: 2 * scaleX, y: 92 * scaleY)
            )
            doc.addLine(to: CGPoint(x: 2 * scaleX, y: 10 * scaleY))
            doc.addQuadCurve(
                to: CGPoint(x: 10 * scaleX, y: 2 * scaleY),
                control: CGPoint(x: 2 * scaleX, y: 2 * scaleY)
            )
            doc.closeSubpath()

            context.fill(doc, with: .color(Color(rgb: 0xF3F8FF)))
            context.stroke(doc, with: .color(Color(rgb: 0x90ACD0)), lineWidth: 1.4 * scaleX)

            // Corner fold
            var fold = Path()
            fold.move(to: CGPoint(x: 50 * scaleX, y: 2 * scaleY))
            fold.addLine(to: CGPoint(x: 50 * scaleX, y: 20 * scaleY))
            fold.addQuadCurve(
                to: CGPoint(x: 58 * scaleX, y: 26 * scaleY),
                control: CGPoint(x: 50 * scaleX, y: 26 * scaleY)
            )
            fold.addLine(to: CGPoint(x: 74 * scaleX, y: 26 * scaleY))
            fold.closeSubpath()
            context.fill(fold, with: .color(Color(rgb: 0xBFDFFA)))

            // Zipper band
            let band = CGRect(x: 31 * scaleX, y: 2 * scaleY, width: 13 * scaleX, height: 34 * scaleY)
            context.fill(Path(band), with: .color(Color(rgb: 0xD0DFF2)))

            var teeth = Path()
            teeth.move(to: CGPoint(x: 34 * scaleX, y: 3 * scaleY))
            teeth.addLine(to: CGPoint(x: 34 * scaleX, y: 35 * scaleY))
            teeth.move(to: CGPoint(x: 40 * scaleX, y: 5 * scaleY))
            teeth.addLine(to: CGPoint(x: 40 * scaleX, y: 35 * scaleY))
            context.stroke(
                teeth,
                with: .color(Color(rgb: 0x6B90BF)),
                style: StrokeStyle(lineWidth: 3.4 * scaleX, dash: [3.2 * scaleY, 3.2 * scaleY])
            )

            let pull = RoundedRectangle(cornerRadius: 3 * scaleX)
                .path(in: CGRect(x: 31 * scaleX, y: 35 * scaleY, width: 13 * scaleX, height: 12 * scaleY))
            context.stroke(pull, with: .color(Color(rgb: 0x7193BB)), lineWidth: 2.6 * scaleX)
        }
        .overlay(alignment: .bottom) {
            Text("IPA")
                .font(.system(size: max(8, size * 0.27), weight: .heavy, design: .rounded))
                .foregroundColor(Color(rgb: 0x255688))
                .padding(.bottom, size * 0.14)
        }
        .frame(width: size * (76.0 / 94.0), height: size)
    }
}

enum FlowTone {
    case primary
    case outline
    case ink
    case nav
    case quiet

    var bg: Color {
        switch self {
        case .primary: return Color(rgb: 0xF8FBFF)
        case .outline: return .white
        case .ink: return Color(rgb: 0x213C58)
        case .nav: return Color(rgb: 0x163552)
        case .quiet: return Color(rgb: 0x142E49)
        }
    }

    var fg: Color {
        switch self {
        case .primary: return Color(rgb: 0x142F4E)
        case .outline: return Color(rgb: 0x314961)
        case .ink: return .white
        case .nav: return Color(rgb: 0xF7FBFF)
        case .quiet: return Color(rgb: 0xDCEAF8)
        }
    }

    var border: Color {
        switch self {
        case .primary: return Color(rgb: 0xDCE9F5)
        case .outline: return Color(rgb: 0xD7E1EB)
        case .ink: return Color(rgb: 0x213C58)
        case .nav: return Color(rgb: 0x66829E)
        case .quiet: return Color(rgb: 0x36536E)
        }
    }
}

struct FlowButtonStyle: ButtonStyle {
    let tone: FlowTone
    var roundness: CGFloat = 12
    var minHeight: CGFloat = 40
    @Environment(\.isEnabled) private var isEnabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 15, weight: tone == .primary ? .semibold : .medium))
            .foregroundColor(tone.fg.opacity(isEnabled ? 1.0 : 0.45))
            .frame(minHeight: minHeight)
            .padding(.horizontal, 14)
            .background(
                RoundedRectangle(cornerRadius: roundness, style: .continuous)
                    .fill(tone.bg.opacity(isEnabled ? (configuration.isPressed ? 0.86 : 1.0) : 0.50))
            )
            .overlay(
                RoundedRectangle(cornerRadius: roundness, style: .continuous)
                    .stroke(tone.border.opacity(isEnabled ? 1.0 : 0.40), lineWidth: 1)
            )
            .scaleEffect(configuration.isPressed ? 0.985 : 1.0)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

struct SignflowLightCard<Content: View>: View {
    let content: Content

    init(@ViewBuilder content: () -> Content) {
        self.content = content()
    }

    var body: some View {
        content
            .padding(16)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(
                RoundedRectangle(cornerRadius: 17, style: .continuous)
                    .fill(SignflowPalette.lightPaper)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 17, style: .continuous)
                    .stroke(SignflowPalette.lightPaperBorder, lineWidth: 1)
            )
    }
}

struct SignflowLightFieldModifier: ViewModifier {
    func body(content: Content) -> some View {
        content
            .padding(.horizontal, 12)
            .padding(.vertical, 10)
            .background(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .fill(Color.white)
            )
            .overlay(
                RoundedRectangle(cornerRadius: 11, style: .continuous)
                    .stroke(SignflowPalette.lightFieldBorder, lineWidth: 1)
            )
            .foregroundColor(SignflowPalette.lightHeading)
    }
}

extension View {
    func signflowLightField() -> some View {
        modifier(SignflowLightFieldModifier())
    }
}
