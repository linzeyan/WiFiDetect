import Charts
import SwiftUI

extension Color {
    static let rsrp = rssi
    static let sinr = snr
}

/// Not reading on another network is the app doing its job, not a failure, so it isn't red.
struct CellularErrorIcon: View {
    let error: CellularError

    var body: some View {
        if error.signInHereAdvice == nil {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.statusCritical)
        } else {
            Image(systemName: "wifi.exclamationmark").foregroundStyle(.secondary)
        }
    }
}

/// What is limiting the router's mobile link, in a sentence, then the three measures.
struct CellularHeader: View {
    let reading: CellularReading?
    let throughput: CellularThroughput?

    var body: some View {
        VStack(alignment: .leading, spacing: 20) {
            verdict
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .top, spacing: 20) { figures }
                VStack(alignment: .leading, spacing: 16) {
                    HStack(alignment: .top, spacing: 20) { figure(.rsrp); figure(.sinr) }
                    HStack(alignment: .top, spacing: 20) { figure(.rsrq); speed }
                }
            }
        }
    }

    @ViewBuilder
    private var figures: some View {
        figure(.rsrp)
        figure(.sinr)
        figure(.rsrq)
        speed
    }

    @ViewBuilder
    private var verdict: some View {
        if let weakest = reading?.weakest {
            VStack(alignment: .leading, spacing: 6) {
                Label {
                    Text(Self.headline(weakest.metric, weakest.grade))
                } icon: {
                    Image(systemName: icon(weakest.grade)).foregroundStyle(weakest.grade.color)
                }
                .font(.title2.weight(.semibold))
                Text(Self.advice(weakest.metric, weakest.grade))
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
        } else {
            Label("No signal reading from the router yet", systemImage: "antenna.radiowaves.left.and.right.slash")
                .font(.title2.weight(.semibold))
                .foregroundStyle(.secondary)
        }
    }

    private func icon(_ grade: SignalGrade) -> String {
        switch grade {
        case .excellent, .good: "checkmark.circle.fill"
        case .fair: "exclamationmark.circle.fill"
        case .poor, .veryPoor: "exclamationmark.triangle.fill"
        }
    }

    static func headline(_ metric: CellularMetric, _ grade: SignalGrade) -> LocalizedStringKey {
        switch (metric, grade) {
        case (_, .excellent), (_, .good): "The router's 4G signal is good"
        case (.sinr, _): "Interference is holding the router's 4G back"
        case (.rsrp, _): "The router's 4G signal is weak"
        case (.rsrq, _): "The router's cell is busy or far away"
        }
    }

    static func advice(_ metric: CellularMetric, _ grade: SignalGrade) -> LocalizedStringKey {
        switch (metric, grade) {
        case (_, .excellent), (_, .good): "If the internet is still slow, look at Wi-Fi or at the carrier's network."
        case (.sinr, _): "Other signals drown out the cell's. Try the router at a window or higher up, away from other electronics, and watch SINR as you move it."
        case (.rsrp, _): "Little of the cell's signal reaches the router. Move it toward a window, or up a floor, and watch RSRP as you move it."
        case (.rsrq, _): "The signal arrives but carries little: the cell is crowded or distant. A different spot can pick up a better cell."
        }
    }

    private func figure(_ metric: CellularMetric) -> some View {
        let value = reading.flatMap(metric.value(in:))
        return VStack(alignment: .leading, spacing: 4) {
            Text(metric.name).foregroundStyle(.secondary)
            Text(value.map(metric.formatted) ?? "—")
                .font(.title.weight(.semibold))
                .monospacedDigit()
            if let value {
                SignalGradeLabel(grade: metric.grade(value)).font(.callout)
            }
        }
        .frame(minWidth: 120, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    private var speed: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("Through the router").foregroundStyle(.secondary)
            Text(verbatim: throughput.map { "↓ \(Self.bits($0.received))" } ?? "—")
                .font(.title.weight(.semibold))
                .monospacedDigit()
            if let throughput {
                Text(verbatim: "↑ \(Self.bits(throughput.sent))").font(.callout).monospacedDigit().foregroundStyle(.secondary)
            }
        }
        .frame(minWidth: 120, alignment: .leading)
        .accessibilityElement(children: .combine)
    }

    static func bits(_ perSecond: Double) -> String {
        perSecond >= 1_000_000
            ? "\((perSecond / 1_000_000).formatted(.number.precision(.fractionLength(1)))) Mbps"
            : "\(Int((perSecond / 1000).rounded())) kbps"
    }
}

/// RSRP and SINR over the last `window` seconds, with the line where each turns poor.
struct CellularChart: View {
    let readings: [CellularReading]
    let window: TimeInterval
    @State private var selectedDate: Date?

    var body: some View {
        let end = readings.last?.date ?? .now
        let domain = end.addingTimeInterval(-window) ... end
        let shown = readings.filter { domain.contains($0.date) }
        let selected = selectedDate.flatMap { date in
            shown.min { abs($0.date.timeIntervalSince(date)) < abs($1.date.timeIntervalSince(date)) }
        }
        VStack(alignment: .leading, spacing: 24) {
            chart(.rsrp, shown, domain: domain, selected: selected, labels: nil)
            chart(.sinr, shown, domain: domain, selected: selected, labels: .dateTime.hour().minute())
        }
    }

    private func chart(_ metric: CellularMetric, _ readings: [CellularReading], domain: ClosedRange<Date>, selected: CellularReading?, labels: Date.FormatStyle?) -> some View {
        let color: Color = metric == .rsrp ? .rsrp : .sinr
        let points = readings.compactMap { r in metric.value(in: r).map { (date: r.date, value: Double($0)) } }
        let values = points.map(\.value) + [Double(metric.floors.fair)]
        let pad = metric == .rsrp ? 10.0 : 5.0
        let y = ((values.min() ?? 0) - pad) ... ((values.max() ?? 0) + pad)
        return VStack(alignment: .leading, spacing: 8) {
            Group {
                if metric == .rsrp {
                    Text("RSRP: how much of the cell's signal reaches the router (dBm)")
                } else {
                    Text("SINR: the cell's signal over interference (dB)")
                }
            }
            .font(.headline)
            Chart {
                ForEach(points, id: \.date) { point in
                    LineMark(x: .value("Time", point.date), y: .value(metric.name, point.value))
                        .foregroundStyle(color)
                        .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
                }
                RuleMark(y: .value("Poor below", Double(metric.floors.fair)))
                    .foregroundStyle(Color.reference)
                    .lineStyle(StrokeStyle(lineWidth: 1))
                    .annotation(position: .top, alignment: .leading, spacing: 2) {
                        Text("Poor below \(metric.formatted(metric.floors.fair))")
                            .font(.caption).foregroundStyle(.secondary)
                            .padding(.horizontal, 3)
                            .background(.background, in: .rect(cornerRadius: 3))
                            .padding(.leading, 3)
                    }
                if let selected, let value = metric.value(in: selected) {
                    RuleMark(x: .value("Time", selected.date))
                        .foregroundStyle(Color.cursor)
                        .annotation(position: .top, spacing: 0, overflowResolution: .init(x: .fit(to: .chart), y: .fit(to: .plot))) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text(selected.date, format: .dateTime.hour().minute().second()).foregroundStyle(.secondary)
                                Text(metric.formatted(value)).monospacedDigit()
                            }
                            .font(.caption)
                            .padding(6)
                            .background(.regularMaterial, in: .rect(cornerRadius: 6))
                        }
                }
            }
            .chartXScale(domain: domain)
            .chartYScale(domain: y)
            .chartXAxis { timeAxis(domain, labels: labels, quarters: false) }
            .chartYAxis {
                AxisMarks(position: .leading) { value in
                    AxisGridLine(stroke: .hairline)
                    AxisValueLabel {
                        if let v = value.as(Double.self) { Text(signed(Int(v))).frame(width: 32, alignment: .trailing) }
                    }
                }
            }
            .chartXSelection(value: $selectedDate)
            .frame(height: 160)
            .accessibilityLabel(metric.name)
            .accessibilityValue(points.last.map { metric.formatted(Int($0.value)) } ?? "")
        }
    }
}

/// One device's RSSI over the last minute.
struct BluetoothRSSIChart: View {
    let device: BluetoothDevice

    var body: some View {
        let end = Date.now
        let domain = end.addingTimeInterval(-BluetoothDeviceList.keptFor) ... end
        let values = device.readings.map { Double($0.rssi) }
        let y = min(-100, (values.min() ?? -100) - 5) ... max(-30, (values.max() ?? -30) + 5)
        Chart(device.readings, id: \.date) { reading in
            LineMark(x: .value("Time", reading.date), y: .value("RSSI", reading.rssi))
                .foregroundStyle(Color.rssi)
                .lineStyle(StrokeStyle(lineWidth: 2, lineCap: .round, lineJoin: .round))
        }
        .chartXScale(domain: domain)
        .chartYScale(domain: y)
        .chartXAxis { timeAxis(domain, labels: .dateTime.hour().minute().second(), quarters: true) }
        .chartYAxis {
            AxisMarks(position: .leading) { value in
                AxisGridLine(stroke: .hairline)
                AxisValueLabel { if let v = value.as(Double.self) { Text(signed(Int(v))) } }
            }
        }
        .accessibilityLabel("Signal of \(device.name ?? String(localized: "Unnamed device"))")
        .accessibilityValue(device.rssi.map(dBm) ?? "")
    }
}

extension BluetoothDevice {
    /// BLE RSSI runs weaker than Wi-Fi's at the same distance, so these sit lower than the
    /// Wi-Fi grades: about arm's length, the same room, nearby, and at the edge.
    static func grade(_ rssi: Int) -> SignalGrade {
        rssi >= -60 ? .excellent : rssi >= -70 ? .good : rssi >= -80 ? .fair : rssi >= -90 ? .poor : .veryPoor
    }

    var displayName: String {
        name ?? String(localized: "Unnamed device")
    }

    var kindLabel: String {
        switch kind {
        case .lowEnergy: String(localized: "Bluetooth LE")
        case .classic: String(localized: "Classic, connected")
        }
    }
}
