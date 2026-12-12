import SwiftUI
import UIKit

struct BluetoothListView: View {
    @Environment(BluetoothScanner.self) private var scanner
    @Environment(\.openURL) private var openURL

    var body: some View {
        NavigationStack {
            Group {
                switch scanner.availability {
                case .poweredOff:
                    ContentUnavailableView("Bluetooth Is Off", systemImage: "antenna.radiowaves.left.and.right.slash", description: Text("Turn on Bluetooth in Control Center to see the devices around you."))
                case .unauthorized:
                    ContentUnavailableView {
                        Label("Bluetooth Access Is Off", systemImage: "hand.raised")
                    } description: {
                        Text("WiFiDetect needs Bluetooth access to hear nearby devices. It never connects to them.")
                    } actions: {
                        Button("Allow in Settings") { openURL(URL(string: UIApplication.openSettingsURLString)!) }
                    }
                case .unsupported:
                    ContentUnavailableView("No Bluetooth", systemImage: "antenna.radiowaves.left.and.right.slash", description: Text("This device can't listen for Bluetooth Low Energy devices."))
                case .unknown, .ready:
                    list
                }
            }
            .navigationTitle("Bluetooth")
        }
        .onAppear { scanner.isScanning = true }
        .onDisappear { scanner.isScanning = false }
    }

    private var list: some View {
        let devices = scanner.devices.sorted { $0.rssiKey > $1.rssiKey }
        return List {
            Section {
                ForEach(devices) { device in
                    NavigationLink {
                        BluetoothDeviceDetail(id: device.id)
                    } label: {
                        row(device)
                    }
                }
            } footer: {
                Text("Strongest first. Each signal is the median of the device's last \(BluetoothDeviceList.smoothing) readings. Devices not heard for two minutes drop off the list.")
            }
        }
        .overlay {
            if devices.isEmpty {
                ProgressView("Listening for devices…")
            }
        }
    }

    private func row(_ device: BluetoothDevice) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 2) {
                Text(device.displayName).foregroundStyle(device.name == nil ? .secondary : .primary)
                if let maker = device.manufacturer {
                    Text(maker).font(.caption).foregroundStyle(.secondary)
                }
            }
            Spacer()
            if let rssi = device.rssi {
                let grade = BluetoothDevice.grade(rssi)
                HStack(spacing: 6) {
                    Image(systemName: "wifi", variableValue: grade.bars).foregroundStyle(grade.color)
                    Text(dBm(rssi)).monospacedDigit()
                }
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(String("\(dBm(rssi)), \(grade.label)"))
            }
        }
    }
}

private struct BluetoothDeviceDetail: View {
    let id: BluetoothDevice.ID
    @Environment(BluetoothScanner.self) private var scanner

    var body: some View {
        let device = scanner.list.devices[id]
        List {
            if let device {
                Section {
                    VStack(alignment: .leading, spacing: 4) {
                        Text(device.rssi.map(dBm) ?? "—")
                            .font(.system(size: 44, weight: .semibold))
                            .monospacedDigit()
                        if let rssi = device.rssi {
                            SignalGradeLabel(grade: BluetoothDevice.grade(rssi))
                        }
                    }
                    BluetoothRSSIChart(device: device)
                        .frame(height: 180)
                        .padding(.vertical, 8)
                } footer: {
                    Text("Last minute. Walk toward the device and the line climbs.")
                }
                Section {
                    LabeledContent("Maker", value: device.manufacturer ?? "—")
                    LabeledContent("Connectable", value: device.isConnectable ? String(localized: "Yes") : String(localized: "No"))
                    LabeledContent("Last heard") {
                        Text(device.lastSeen, format: .dateTime.hour().minute().second()).monospacedDigit()
                    }
                }
            } else {
                Text("No longer in range").foregroundStyle(.secondary)
            }
        }
        .navigationTitle(device?.displayName ?? "")
        .navigationBarTitleDisplayMode(.inline)
    }
}
