import SwiftUI

/// The 4G link of the router this device's Wi-Fi goes through, as the router reports it.
/// Not this device's own cellular signal, which iOS doesn't give apps.
struct RouterView: View {
    @Environment(CellularMonitor.self) private var monitor
    @State private var isEditing = false

    var body: some View {
        NavigationStack {
            Group {
                if monitor.isEnabled {
                    reading
                } else {
                    RouterSetup(done: {})
                }
            }
            .navigationTitle("Router 4G")
            .toolbar {
                if monitor.isEnabled {
                    Button("Router") { isEditing = true }
                }
            }
            .sheet(isPresented: $isEditing) {
                NavigationStack {
                    RouterSetup(done: { isEditing = false })
                        .navigationTitle("Router")
                        .navigationBarTitleDisplayMode(.inline)
                        .toolbar { Button("Done") { isEditing = false } }
                }
            }
        }
    }

    private var reading: some View {
        List {
            Section {
                if let error = monitor.error {
                    Label {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(error.localizedDescription)
                            if error.guardsLockout {
                                Text("WiFiDetect stopped signing in so the router doesn't lock you out. Enter the right password under Router.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.statusCritical)
                    }
                }
                if monitor.isConnecting, monitor.latest == nil {
                    ProgressView("Signing in to the router…")
                }
                CellularHeader(reading: monitor.latest, throughput: monitor.throughput)
                    .padding(.vertical, 8)
            } footer: {
                Text("This is your router's 4G, not this iPhone's: \(monitor.model.name) at \(monitor.host), read every 5 seconds while WiFiDetect is open.")
            }
            Section("Last 5 minutes") {
                CellularChart(readings: monitor.readings, window: 300)
                    .padding(.vertical, 8)
            }
            Section("Mobile network") {
                LabeledContent("Carrier", value: monitor.latest?.carrier ?? "—")
                LabeledContent("Technology", value: monitor.latest?.technology ?? "—")
                LabeledContent("Cell ID", value: monitor.latest?.cellID ?? "—")
            }
        }
    }
}

private struct RouterSetup: View {
    @Environment(CellularMonitor.self) private var monitor
    let done: () -> Void
    @State private var password = ""

    var body: some View {
        @Bindable var monitor = monitor
        Form {
            Section {
                Picker("Router", selection: $monitor.model) {
                    ForEach(RouterModel.allCases) { Text($0.name).tag($0) }
                }
                TextField("Address", text: $monitor.host, prompt: Text(monitor.model.defaultHost))
                    .keyboardType(.numbersAndPunctuation)
                    .textInputAutocapitalization(.never)
                    .autocorrectionDisabled()
                SecureField("Admin password", text: $password, prompt: Text(monitor.hasPassword ? "Saved in your keychain" : "Router web page password"))
                    .onSubmit(connect)
            } header: {
                Text("Router 4G signal")
            } footer: {
                Text("Shows the 4G link of the router your Wi-Fi goes through, not this iPhone's: WiFiDetect signs in to the router's web page and reads what the router reports. Only Alcatel and TCL LINKHUB routers (such as the HH71) are supported for now. A wrong password stops the sign-ins, so the router doesn't lock you out.")
            }
            Section {
                Button(monitor.isEnabled ? "Sign In Again" : "Start Reading", action: connect)
                    .disabled(password.isEmpty && !monitor.hasPassword)
                if monitor.isEnabled {
                    Button("Stop Reading", role: .destructive) {
                        monitor.disconnect()
                        done()
                    }
                }
            }
        }
    }

    private func connect() {
        if password.isEmpty {
            monitor.isEnabled = true
        } else {
            monitor.connect(password: password)
            password = ""
        }
        done()
    }
}
