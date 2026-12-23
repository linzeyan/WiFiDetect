import IOBluetooth
import SwiftUI

struct BluetoothView: View {
    let scanner: BluetoothScanner
    @State private var selection: BluetoothDevice.ID?
    @State private var sortOrder = [KeyPathComparator(\BluetoothDevice.rssiKey, order: .reverse)]
    @State private var isPaused = false

    var body: some View {
        let devices = scanner.devices.sorted(using: sortOrder)
        let selected = devices.first { $0.id == selection } ?? devices.first { $0.rssi != nil && $0.name != nil }
        VStack(alignment: .leading, spacing: 0) {
            if hasNotice {
                notice.padding(20)
            } else {
                header(selected).padding(20)
            }
            table(devices)
        }
        .navigationTitle("Bluetooth Devices")
        .navigationSubtitle(isPaused ? String(localized: "Paused") : String(localized: "\(devices.count) devices in range"))
        .toolbar {
            Button {
                isPaused.toggle()
            } label: {
                Label(isPaused ? "Resume" : "Pause", systemImage: isPaused ? "play.fill" : "pause.fill")
            }
            .help(isPaused ? "Listen for devices again" : "Stop listening and hold the list as it is")
        }
        .task(id: isPaused) {
            scanner.isScanning = !isPaused
            guard !isPaused else { return }
            while !Task.isCancelled {
                if scanner.availability == .ready { Self.recordConnectedClassicDevices(into: scanner) }
                try? await Task.sleep(for: .seconds(2))
            }
        }
        .onDisappear { scanner.isScanning = false }
    }

    private static func recordConnectedClassicDevices(into scanner: BluetoothScanner) {
        let paired = IOBluetoothDevice.pairedDevices() as? [IOBluetoothDevice] ?? []
        for device in paired where device.isConnected() {
            let raw = Int(device.rawRSSI())
            scanner.record(id: "classic:\(device.addressString ?? device.name ?? "?")", kind: .classic, name: device.name, rssi: raw == 127 || raw == 0 ? nil : raw)
        }
    }

    private var hasNotice: Bool {
        [.poweredOff, .unauthorized, .unsupported].contains(scanner.availability)
    }

    @ViewBuilder
    private var notice: some View {
        switch scanner.availability {
        case .poweredOff:
            ContentUnavailableView("Bluetooth Is Off", systemImage: "bluetooth", description: Text("Turn on Bluetooth in Control Center to see the devices around this Mac."))
                .frame(maxWidth: .infinity)
        case .unauthorized:
            ContentUnavailableView {
                Label("Bluetooth Access Is Off", systemImage: "hand.raised")
            } description: {
                Text("WiFiDetect needs Bluetooth access to hear nearby devices. It never connects to them.")
            } actions: {
                Button("Open Bluetooth Privacy Settings…") {
                    NSWorkspace.shared.open(URL(string: "x-apple.systempreferences:com.apple.preference.security?Privacy_Bluetooth")!)
                }
            }
            .frame(maxWidth: .infinity)
        case .unsupported:
            ContentUnavailableView("No Bluetooth", systemImage: "bluetooth", description: Text("This Mac has no Bluetooth Low Energy radio."))
                .frame(maxWidth: .infinity)
        case .unknown, .ready:
            EmptyView()
        }
    }

    private func header(_ device: BluetoothDevice?) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            HStack(alignment: .firstTextBaseline) {
                VStack(alignment: .leading, spacing: 4) {
                    Text(device?.displayName ?? String(localized: "Listening for devices…"))
                        .foregroundStyle(.secondary)
                    Text(device?.rssi.map(dBm) ?? "—")
                        .font(.system(size: 48, weight: .semibold))
                        .monospacedDigit()
                }
                Spacer()
                if let rssi = device?.rssi {
                    SignalGradeLabel(grade: BluetoothDevice.grade(rssi))
                }
            }
            if let device {
                BluetoothRSSIChart(device: device).frame(height: 180)
            }
            Text("Signal of the selected device over the last minute, the median of its last \(BluetoothDeviceList.smoothing) readings. Select a row to follow another device.")
                .font(.callout)
                .foregroundStyle(.secondary)
        }
    }

    private func table(_ devices: [BluetoothDevice]) -> some View {
        Table(devices, selection: $selection, sortOrder: $sortOrder) {
            TableColumn("Device", value: \.nameKey) { device in
                Text(device.displayName).foregroundStyle(device.name == nil ? .secondary : .primary)
            }
            .width(min: 140, ideal: 220)
            TableColumn("Signal", value: \.rssiKey) { device in
                if let rssi = device.rssi {
                    let grade = BluetoothDevice.grade(rssi)
                    Label {
                        Text(dBm(rssi)).monospacedDigit()
                    } icon: {
                        Image(systemName: "wifi", variableValue: grade.bars).foregroundStyle(grade.color)
                    }
                    .help(grade.label)
                } else {
                    Text("—").foregroundStyle(.secondary)
                }
            }
            .width(min: 90, ideal: 100)
            TableColumn("Maker", value: \.manufacturerKey) { Text($0.manufacturer ?? "—").foregroundStyle($0.manufacturer == nil ? .secondary : .primary) }
                .width(min: 90, ideal: 140)
            TableColumn("Type") { Text($0.kindLabel) }
                .width(min: 90, ideal: 120)
            TableColumn("Last heard") { device in
                Text(device.lastSeen, format: .dateTime.hour().minute().second()).monospacedDigit()
            }
            .width(min: 80, ideal: 90)
        }
        .overlay {
            if devices.isEmpty, !hasNotice {
                ProgressView("Listening for devices…")
            }
        }
    }
}
