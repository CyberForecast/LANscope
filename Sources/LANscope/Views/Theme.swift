import SwiftUI
import UIKit
import LANscopeCore

enum Theme {
    static let background = Color(red: 0.016, green: 0.024, blue: 0.047)
    static let card = Color(red: 0.047, green: 0.075, blue: 0.133)
    static let raised = Color(red: 0.078, green: 0.122, blue: 0.208)
    static let line = Color(red: 0.118, green: 0.180, blue: 0.290)
    static let accent = Color(red: 0.231, green: 0.557, blue: 1.0)
    static let bright = Color(red: 0.420, green: 0.780, blue: 1.0)
    static let secondary = Color(red: 0.580, green: 0.655, blue: 0.769)
    static let good = Color(red: 0.239, green: 0.839, blue: 0.596)
    static let warn = Color(red: 1.0, green: 0.745, blue: 0.302)
    static let bad = Color(red: 1.0, green: 0.420, blue: 0.451)

    static func latency(_ ms: Double?) -> Color {
        guard let ms else { return secondary }
        return ms < 30 ? good : ms < 120 ? warn : bad
    }

    static func status(_ s: MonitorCheck.Status?) -> Color {
        switch s {
        case .up?: return good
        case .slow?: return warn
        case .down?: return bad
        case nil: return secondary
        }
    }
}

enum Fmt {
    static func ms(_ v: Double?) -> String {
        guard let v else { return "—" }
        return v < 10 ? String(format: "%.1f ms", locale: .current, v) : "\(Int(v.rounded())) ms"
    }
    static func mbps(_ v: Double?) -> String {
        guard let v else { return "—" }
        return v < 10 ? String(format: "%.1f", locale: .current, v) : "\(Int(v.rounded()))"
    }
    static func percent(_ v: Double) -> String { v == 100 || v == 0 ? "\(Int(v)) %" : String(format: "%.1f %%", locale: .current, v) }
    static func ago(_ d: Date) -> String {
        if Date().timeIntervalSince(d) < 60 { return "ahora mismo" }
        let f = RelativeDateTimeFormatter()
        f.locale = Locale(identifier: "es")
        return f.localizedString(for: d, relativeTo: Date())
    }
    static func date(_ d: Date) -> String {
        let f = DateFormatter()
        f.locale = Locale(identifier: "es")
        f.dateStyle = .medium
        f.timeStyle = .short
        return f.string(from: d)
    }
}

/// Pantalla con desplazamiento y fondo de la app.
struct Screen<Content: View>: View {
    let title: String
    var large = false
    @ViewBuilder var content: Content

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) { content }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
                .frame(maxWidth: 720)
                .frame(maxWidth: .infinity)
        }
        .scrollDismissesKeyboard(.interactively)
        .background(Theme.background.ignoresSafeArea())
        .navigationTitle(title)
        .navigationBarTitleDisplayMode(large ? .large : .inline)
    }
}

struct Card<Content: View>: View {
    var title: String?
    @ViewBuilder var content: Content

    init(_ title: String? = nil, @ViewBuilder content: () -> Content) {
        self.title = title
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let title { Text(title).font(.headline) }
            content
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 18, style: .continuous))
    }
}

struct Row: View {
    let label: String
    let value: String
    var color: Color = .primary
    var mono = false

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 12) {
            Text(label).foregroundStyle(Theme.secondary)
            Spacer(minLength: 8)
            Text(value)
                .font(mono ? .system(.subheadline, design: .monospaced) : .subheadline)
                .foregroundStyle(color)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .font(.subheadline)
        .accessibilityElement(children: .combine)
    }
}

struct Stat: View {
    let label: String
    let value: String
    var color: Color = .primary

    var body: some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(value).font(.title3.weight(.semibold)).monospacedDigit().foregroundStyle(color).lineLimit(1).minimumScaleFactor(0.6)
            Text(label).font(.caption).foregroundStyle(Theme.secondary).lineLimit(1).minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
    }
}

struct ActionButton: View {
    let title: String
    let symbol: String
    var running = false
    var disabled = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Label(running ? "Detener" : title, systemImage: running ? "stop.fill" : symbol)
                .font(.headline)
                .frame(maxWidth: .infinity, minHeight: 50)
                .foregroundStyle(running ? Theme.bright : Theme.background)
                .background(running ? Theme.raised : Theme.accent, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        }
        .buttonStyle(.plain)
        .disabled(disabled && !running)
        .opacity(disabled && !running ? 0.45 : 1)
    }
}

struct Tag: View {
    let text: String
    var color: Color = Theme.accent
    init(_ text: String, color: Color = Theme.accent) { self.text = text; self.color = color }

    var body: some View {
        Text(text)
            .font(.caption.weight(.semibold))
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .foregroundStyle(color)
            .background(color.opacity(0.16), in: Capsule())
    }
}

struct Notice: View {
    let text: String
    var symbol = "info.circle"
    var color: Color = Theme.bright

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: symbol).foregroundStyle(color)
            Text(text).font(.subheadline).fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(color.opacity(0.10), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
    }
}

struct EmptyState: View {
    let symbol: String
    let title: String
    let text: String

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: symbol).font(.system(size: 38)).foregroundStyle(Theme.accent)
            Text(title).font(.headline)
            Text(text).font(.subheadline).foregroundStyle(Theme.secondary).multilineTextAlignment(.center)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 36)
        .padding(.horizontal, 20)
    }
}

/// Línea de evolución. Los huecos (`nil`) son fallos.
struct Sparkline: View {
    let values: [Double?]
    var color: Color = Theme.accent
    var floor: Double = 5

    var body: some View {
        GeometryReader { geo in
            let top = max(floor, values.compactMap { $0 }.max() ?? floor) * 1.1
            let step = values.count > 1 ? geo.size.width / CGFloat(values.count - 1) : 0
            ZStack {
                Path { p in
                    var drawing = false
                    for (i, v) in values.enumerated() {
                        guard let v else { drawing = false; continue }
                        let point = CGPoint(x: CGFloat(i) * step, y: geo.size.height * (1 - CGFloat(v / top)))
                        if drawing { p.addLine(to: point) } else { p.move(to: point); drawing = true }
                    }
                }
                .stroke(color, style: StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                Path { p in
                    for (i, v) in values.enumerated() where v == nil {
                        let x = CGFloat(i) * step
                        p.move(to: CGPoint(x: x, y: geo.size.height - 6))
                        p.addLine(to: CGPoint(x: x, y: geo.size.height))
                    }
                }
                .stroke(Theme.bad, lineWidth: 2)
            }
        }
        .accessibilityHidden(true)
    }
}

/// Barritas de los últimos resultados, la más reciente a la derecha.
struct HistoryBars: View {
    let colors: [Color]
    var slots = 30

    var body: some View {
        let recent = Array(colors.suffix(slots))
        HStack(spacing: 2) {
            ForEach(0..<slots, id: \.self) { i in
                let index = i - (slots - recent.count)
                RoundedRectangle(cornerRadius: 1.5)
                    .fill(index >= 0 ? recent[index] : Theme.raised)
                    .frame(maxWidth: .infinity)
            }
        }
        .frame(height: 20)
        .accessibilityHidden(true)
    }
}

/// Campo para escribir un equipo, con atajos a los ya conocidos.
struct HostField: View {
    @Binding var text: String
    var placeholder = "IP o dominio"
    var onSubmit: () -> Void = {}
    @EnvironmentObject private var store: AppStore
    @EnvironmentObject private var network: NetworkStatus

    var body: some View {
        HStack(spacing: 8) {
            Field(placeholder, text: $text, keyboard: .URL)
                .submitLabel(.go)
                .onSubmit(onSubmit)
            Menu {
                if let g = network.gateway { Button("Router (\(g.description))") { text = g.description } }
                Button("Cloudflare (1.1.1.1)") { text = "1.1.1.1" }
                Button("Google (google.com)") { text = "google.com" }
                Section("Equipos conectados") {
                    ForEach(store.devices.filter { $0.online && !$0.isGateway && !$0.isSelf }.sorted { $0.ip < $1.ip }.prefix(25)) { d in
                        Button("\(d.title) (\(d.ip.description))") { text = d.ip.description }
                    }
                }
            } label: {
                Image(systemName: "list.bullet")
                    .frame(width: 48, height: 48)
                    .background(Theme.raised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            }
            .accessibilityLabel("Elegir un equipo")
        }
    }
}

struct Field: View {
    let placeholder: String
    @Binding var text: String
    var keyboard: UIKeyboardType

    init(_ placeholder: String, text: Binding<String>, keyboard: UIKeyboardType = .default) {
        self.placeholder = placeholder
        _text = text
        self.keyboard = keyboard
    }

    var body: some View {
        TextField(placeholder, text: $text)
            .keyboardType(keyboard)
            .textInputAutocapitalization(.never)
            .autocorrectionDisabled()
            .padding(.horizontal, 14)
            .frame(minHeight: 48)
            .background(Theme.raised, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
    }
}

extension View {
    /// Formularios con los mismos azules que el resto de la app.
    func formStyle() -> some View {
        scrollContentBackground(.hidden).background(Theme.background.ignoresSafeArea())
    }
}

struct CopyButton: View {
    let text: String
    @State private var copied = false

    var body: some View {
        Button {
            UIPasteboard.general.string = text
            copied = true
            Task {
                try? await Task.sleep(nanoseconds: 1_500_000_000)
                copied = false
            }
        } label: {
            Label(copied ? "Copiado" : "Copiar", systemImage: copied ? "checkmark" : "doc.on.doc")
        }
    }
}
