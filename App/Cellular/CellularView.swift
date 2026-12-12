import SwiftUI

struct CellularView: View {
    @Environment(CellularMonitor.self) private var monitor
    @Environment(\.openSettings) private var openSettings
    @AppStorage(SettingsKey.settingsTab) private var settingsTab = SettingsTab.wifi
    @State private var window = CellularWindow.fiveMinutes
    @State private var showsDetails = true

    var body: some View {
        Group {
            if !monitor.isEnabled {
                ContentUnavailableView {
                    Label("Router 4G Signal", systemImage: "antenna.radiowaves.left.and.right")
                } description: {
                    Text("Your router's own 4G link, as the router reports it: not this Mac's, and not your phone's. WiFiDetect signs in to the router to read it. Only Alcatel and TCL LINKHUB routers are supported for now.")
                } actions: {
                    Button("Set Up Router…") { showSettings() }
                }
            } else {
                ScrollView { content }
            }
        }
        .navigationTitle("Router 4G Signal")
        .navigationSubtitle(monitor.isEnabled ? String("\(monitor.model.name) · \(monitor.host)") : String())
        .toolbar {
            if monitor.isEnabled {
                Button { showsDetails.toggle() } label: {
                    Label("Cell Details", systemImage: "info.circle")
                }
            }
        }
        .inspector(isPresented: Binding { showsDetails && monitor.isEnabled } set: { showsDetails = $0 }) {
            CellularDetails()
                .inspectorColumnWidth(min: 240, ideal: 260)
        }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 24) {
            if let error = monitor.error {
                ErrorBanner(error: error, settings: showSettings)
            }
            if monitor.isConnecting, monitor.latest == nil {
                ProgressView("Signing in to the router…")
            }
            CellularHeader(reading: monitor.latest, throughput: monitor.throughput)
            Picker("Time window", selection: $window) {
                ForEach(CellularWindow.allCases) { Text($0.label).tag($0) }
            }
            .pickerStyle(.segmented)
            .labelsHidden()
            .fixedSize()
            CellularChart(readings: monitor.readings, window: window.rawValue)
            Text("Read from the router every 5 seconds while WiFiDetect runs. Kept for an hour, on this Mac only.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
        .padding(20)
    }

    private func showSettings() {
        settingsTab = .cellular
        openSettings()
    }
}

enum CellularWindow: TimeInterval, CaseIterable, Identifiable {
    case fiveMinutes = 300, thirtyMinutes = 1800, oneHour = 3600

    var id: Self { self }

    var label: String {
        switch self {
        case .fiveMinutes: String(localized: "5 min")
        case .thirtyMinutes: String(localized: "30 min")
        case .oneHour: String(localized: "1 hour")
        }
    }
}

private struct ErrorBanner: View {
    let error: CellularError
    let settings: () -> Void

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.statusCritical)
            VStack(alignment: .leading, spacing: 6) {
                Text(error.localizedDescription).textSelection(.enabled)
                if error.guardsLockout {
                    Text("WiFiDetect stopped signing in so the router doesn't lock you out. Enter the right password to go on.")
                        .font(.callout)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if error.stopsPolling {
                if case .noPassword = error {
                    Button("Enter Password…", action: settings)
                } else {
                    Button("Change Password…", action: settings)
                }
            }
        }
        .padding(12)
        .background(.quaternary.opacity(0.5), in: .rect(cornerRadius: 8))
    }
}

private struct CellularDetails: View {
    @Environment(CellularMonitor.self) private var monitor

    var body: some View {
        let reading = monitor.latest
        Form {
            Section("Router") {
                LabeledContent("Model", value: monitor.model.name)
                LabeledContent("Address", value: monitor.host)
            }
            Section("Mobile network") {
                LabeledContent("Carrier", value: reading?.carrier ?? "—")
                LabeledContent("Technology", value: reading?.technology ?? "—")
                LabeledContent("Cell ID", value: reading?.cellID ?? "—")
                LabeledContent("Bars on the router", value: reading?.bars.map { "\($0)" } ?? "—")
                LabeledContent("RSSI", value: reading?.rssi.map(dBm) ?? "—")
            }
            Section {
                ForEach(CellularMetric.allCases, id: \.self) { metric in
                    LabeledContent(metric.name) {
                        Text(verbatim: "\(signed(metric.floors.excellent)) · \(signed(metric.floors.good)) · \(signed(metric.floors.fair)) \(metric.unit)")
                            .monospacedDigit()
                            .lineLimit(1)
                    }
                }
            } header: {
                Text("Grades")
            } footer: {
                Text("Excellent, good and fair from these values; below fair is poor. Common LTE guidance, not a carrier's promise.")
            }
        }
        .formStyle(.grouped)
    }
}
