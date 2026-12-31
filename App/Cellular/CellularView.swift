import SwiftUI

struct CellularView: View {
    @Environment(CellularMonitor.self) private var monitor
    @State private var window = CellularWindow.fiveMinutes
    @State private var showsDetails = true
    @State private var confirmsSignOut = false

    var body: some View {
        let signedIn = !monitor.needsSignIn
        Group {
            if signedIn {
                ScrollView { content }
            } else {
                ScrollView { RouterSignIn().padding(20) }
            }
        }
        .navigationTitle("Router 4G Signal")
        .navigationSubtitle(signedIn ? String("\(monitor.model.name) · \(monitor.host)") : String())
        .toolbar {
            if signedIn {
                Button { confirmsSignOut = true } label: {
                    Label("Sign Out", systemImage: "rectangle.portrait.and.arrow.right")
                }
                .help("Sign out of the router and forget its password")
                .confirmationDialog("Sign out of the router?", isPresented: $confirmsSignOut) {
                    Button("Sign Out") { monitor.signOut() }
                } message: {
                    Text("WiFiDetect stops reading the router's 4G and forgets its password. You can sign in to another router afterwards.")
                }
                Button { showsDetails.toggle() } label: {
                    Label("Cell Details", systemImage: "info.circle")
                }
            }
        }
        .inspector(isPresented: Binding { showsDetails && signedIn } set: { showsDetails = $0 }) {
            CellularDetails()
                .inspectorColumnWidth(min: 240, ideal: 260)
        }
    }

    private var content: some View {
        VStack(alignment: .leading, spacing: 24) {
            if let error = monitor.error {
                ErrorBanner(error: error)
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
}

/// Which router, where, and its password, on the page itself.
private struct RouterSignIn: View {
    @Environment(CellularMonitor.self) private var monitor
    @State private var password = ""

    var body: some View {
        @Bindable var monitor = monitor
        VStack(spacing: 20) {
            VStack(spacing: 8) {
                Image(systemName: "antenna.radiowaves.left.and.right")
                    .font(.system(size: 36))
                    .foregroundStyle(.secondary)
                Text("Sign In to Your Router")
                    .font(.title2.weight(.semibold))
                Text("See the 4G signal the router itself gets from the carrier, not this Mac's or your phone's. WiFiDetect signs in to the router's web page to read it.")
                    .multilineTextAlignment(.center)
                    .foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Form {
                Section {
                    Picker("Router", selection: $monitor.model) {
                        ForEach(RouterModel.allCases) { Text($0.name).tag($0) }
                    }
                    TextField("Address", text: $monitor.host, prompt: Text(monitor.model.defaultHost))
                    SecureField("Admin password", text: $password, prompt: Text("The password of the router's web page"))
                        .onSubmit(signIn)
                } footer: {
                    VStack(alignment: .leading, spacing: 8) {
                    if !monitor.model.isTriedOnRouter {
                        Text("WiFiDetect hasn't been tried on a \(monitor.model.name) router yet; it follows the router's published web API. If signing in fails, the message shows what the router answered.")
                            .foregroundStyle(.secondary)
                    }
                    if let error = monitor.error {
                        Label {
                            VStack(alignment: .leading, spacing: 4) {
                                Text(error.localizedDescription)
                                if error.guardsLockout {
                                    Text("WiFiDetect stopped signing in so the router doesn't lock you out.")
                                        .foregroundStyle(.secondary)
                                }
                            }
                        } icon: {
                            Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.statusCritical)
                        }
                        .textSelection(.enabled)
                    }
                    }
                }
            }
            .formStyle(.grouped)
            .scrollDisabled(true)
            .fixedSize(horizontal: false, vertical: true)
            Button("Sign In", action: signIn)
                .buttonStyle(.borderedProminent)
                .controlSize(.large)
                .keyboardShortcut(.defaultAction)
                .disabled(password.isEmpty || monitor.host.trimmingCharacters(in: .whitespaces).isEmpty)
            Text("Supported for now: \(RouterModel.allCases.map(\.name).formatted(.list(type: .or))). The password stays in your keychain. A wrong password stops the sign-ins, so the router doesn't lock you out.")
                .font(.callout)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: 460)
        .frame(maxWidth: .infinity)
    }

    private func signIn() {
        guard !password.isEmpty else { return }
        monitor.signIn(password: password)
        password = ""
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
    @Environment(CellularMonitor.self) private var monitor
    let error: CellularError

    var body: some View {
        Label {
            VStack(alignment: .leading, spacing: 4) {
                Text(error.localizedDescription).textSelection(.enabled)
                if let advice = error.signInHereAdvice {
                    Text(advice).foregroundStyle(.secondary)
                    Button("Sign In Here") { monitor.signInHere() }.padding(.top, 4)
                }
            }
            .fixedSize(horizontal: false, vertical: true)
        } icon: {
            CellularErrorIcon(error: error)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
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
