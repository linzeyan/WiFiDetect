import SwiftUI

/// The 4G link of the router this device's Wi-Fi goes through, as the router reports it.
/// Not this device's own cellular signal, which iOS doesn't give apps.
struct RouterView: View {
    @Environment(CellularMonitor.self) private var monitor
    @State private var confirmsSignOut = false

    var body: some View {
        NavigationStack {
            Group {
                if monitor.needsSignIn {
                    RouterSignIn()
                } else {
                    reading
                }
            }
            .navigationTitle("Router 4G")
            .toolbar {
                if !monitor.needsSignIn {
                    Button("Sign Out") { confirmsSignOut = true }
                        .confirmationDialog("Sign out of the router?", isPresented: $confirmsSignOut, titleVisibility: .visible) {
                            Button("Sign Out", role: .destructive) { monitor.signOut() }
                        } message: {
                            Text("WiFiDetect stops reading the router's 4G and forgets its password. You can sign in to another router afterwards.")
                        }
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
                            if let advice = error.signInHereAdvice {
                                Text(advice).font(.subheadline).foregroundStyle(.secondary)
                            }
                        }
                    } icon: {
                        CellularErrorIcon(error: error)
                    }
                    if error.signInHereAdvice != nil {
                        Button("Sign In Here") { monitor.signInHere() }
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

private struct RouterSignIn: View {
    @Environment(CellularMonitor.self) private var monitor
    @State private var password = ""

    var body: some View {
        @Bindable var monitor = monitor
        Form {
            Section {
                Picker("Router", selection: $monitor.model) {
                    ForEach(RouterModel.allCases) { Text($0.name).tag($0) }
                }
                LabeledContent("Address") {
                    TextField("Address", text: $monitor.host, prompt: Text(monitor.model.defaultHost))
                        .keyboardType(.numbersAndPunctuation)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .multilineTextAlignment(.trailing)
                }
                LabeledContent("Admin password") {
                    SecureField("Admin password", text: $password, prompt: Text("Required"))
                        .multilineTextAlignment(.trailing)
                        .onSubmit(signIn)
                }
            } header: {
                Text("Sign in to your router")
            } footer: {
                Text("Shows the 4G signal the router your Wi-Fi goes through gets from the carrier, not this iPhone's. Supported for now: \(RouterModel.allCases.map(\.name).formatted(.list(type: .or))).")
            }
            if !monitor.model.isTriedOnRouter {
                Section {
                    Text("WiFiDetect hasn't been tried on a \(monitor.model.name) router yet; it follows the router's published web API. If signing in fails, the message shows what the router answered.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            if let error = monitor.error {
                Section {
                    Label {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(error.localizedDescription)
                            if error.guardsLockout {
                                Text("WiFiDetect stopped signing in so the router doesn't lock you out.")
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    } icon: {
                        Image(systemName: "exclamationmark.triangle.fill").foregroundStyle(Color.statusCritical)
                    }
                }
            }
            Section {
                Button("Sign In", action: signIn)
                    .disabled(password.isEmpty || monitor.host.trimmingCharacters(in: .whitespaces).isEmpty)
            } footer: {
                Text("The password stays in your keychain. A wrong password stops the sign-ins, so the router doesn't lock you out.")
            }
        }
    }

    private func signIn() {
        guard !password.isEmpty else { return }
        monitor.signIn(password: password)
        password = ""
    }
}
