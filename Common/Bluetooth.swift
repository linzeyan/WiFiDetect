import CoreBluetooth
import Foundation
import Observation

struct RSSIReading: Equatable, Sendable {
    let date: Date
    /// dBm
    let rssi: Int
}

struct BluetoothDevice: Identifiable, Equatable, Sendable {
    enum Kind: Sendable {
        case lowEnergy, classic
    }

    let id: String
    let kind: Kind
    var name: String?
    var manufacturer: String?
    var isConnectable: Bool
    var readings: [RSSIReading]

    var lastSeen: Date { readings.last?.date ?? .distantPast }

    /// The median of the last few readings: one advertisement's RSSI swings by 10 dB or more.
    var rssi: Int? {
        let recent = readings.suffix(BluetoothDeviceList.smoothing).map(\.rssi).sorted()
        return recent.isEmpty ? nil : recent[recent.count / 2]
    }

    var nameKey: String { name ?? "\u{10FFFF}" }
    var rssiKey: Int { rssi ?? Int.min }
    var manufacturerKey: String { manufacturer ?? "\u{10FFFF}" }
}

struct BluetoothDeviceList: Sendable {
    static let smoothing = 5
    static let keptFor: TimeInterval = 60
    static let forgottenAfter: TimeInterval = 120

    private(set) var devices: [String: BluetoothDevice] = [:]

    /// `rssi` nil keeps the device listed without adding a reading (CoreBluetooth sends 127
    /// when it has none).
    mutating func record(id: String, kind: BluetoothDevice.Kind, name: String?, manufacturer: String?, isConnectable: Bool, rssi: Int?, at date: Date) {
        var device = devices[id] ?? BluetoothDevice(id: id, kind: kind, name: nil, manufacturer: nil, isConnectable: false, readings: [])
        if let name, !name.isEmpty { device.name = name }
        if let manufacturer { device.manufacturer = manufacturer }
        device.isConnectable = device.isConnectable || isConnectable
        if let rssi, rssi < 0 {
            device.readings.append(RSSIReading(date: date, rssi: rssi))
            let cutoff = date.addingTimeInterval(-Self.keptFor)
            if let first = device.readings.firstIndex(where: { $0.date >= cutoff }), first > 0 {
                device.readings.removeFirst(first)
            }
        }
        devices[id] = device
    }

    mutating func prune(now: Date) {
        devices = devices.filter { now.timeIntervalSince($0.value.lastSeen) < Self.forgottenAfter }
    }

    mutating func removeAll() {
        devices = [:]
    }
}

enum BluetoothCompany {
    /// Bluetooth SIG company identifiers of common makers; others show as their number.
    static let names: [UInt16: String] = [
        0x0006: "Microsoft",
        0x000D: "Texas Instruments",
        0x004C: "Apple",
        0x0059: "Nordic Semiconductor",
        0x0075: "Samsung",
        0x0087: "Garmin",
        0x00E0: "Google",
        0x0171: "Amazon",
        0x027D: "Huawei",
        0x038F: "Xiaomi",
    ]

    /// The first two bytes of manufacturer data are the company identifier, little-endian.
    static func name(manufacturerData data: Data?) -> String? {
        guard let data, data.count >= 2 else { return nil }
        let id = UInt16(data[data.startIndex]) | UInt16(data[data.startIndex + 1]) << 8
        return names[id] ?? String(format: "0x%04X", id)
    }
}

enum BluetoothAvailability: Equatable {
    case unknown, poweredOff, unauthorized, unsupported, ready
}

/// Nearby Bluetooth Low Energy devices from their advertisements. Scans only while a page
/// that shows them is open.
@MainActor @Observable
final class BluetoothScanner: NSObject, CBCentralManagerDelegate {
    private(set) var list = BluetoothDeviceList()
    private(set) var availability = BluetoothAvailability.unknown
    var isScanning = false {
        didSet { if isScanning != oldValue { update() } }
    }

    @ObservationIgnored private var central: CBCentralManager?
    @ObservationIgnored private var pruning: Task<Void, Never>?
    /// Ahead of `list` by up to a quarter second: hundreds of advertisements a second
    /// would each redraw the page.
    @ObservationIgnored private var heard = BluetoothDeviceList()
    @ObservationIgnored private var publishing: Task<Void, Never>?

    var devices: [BluetoothDevice] { Array(list.devices.values) }

    /// Merges in devices from elsewhere, such as the Mac's classic Bluetooth.
    func record(id: String, kind: BluetoothDevice.Kind, name: String?, rssi: Int?, at date: Date = .now) {
        heard.record(id: id, kind: kind, name: name, manufacturer: nil, isConnectable: true, rssi: rssi, at: date)
        publish()
    }

    func clear() {
        heard.removeAll()
        list.removeAll()
    }

    private func publish() {
        publishing = publishing ?? Task { [weak self] in
            try? await Task.sleep(for: .milliseconds(250))
            guard let self else { return }
            publishing = nil
            list = heard
        }
    }

    private func update() {
        if isScanning, central == nil {
            // Creating the manager is what asks for Bluetooth permission.
            central = CBCentralManager(delegate: self, queue: .main)
        }
        guard let central else { return }
        if isScanning, central.state == .poweredOn {
            central.scanForPeripherals(withServices: nil, options: [CBCentralManagerScanOptionAllowDuplicatesKey: true])
            pruning = pruning ?? Task { [weak self] in
                while !Task.isCancelled {
                    try? await Task.sleep(for: .seconds(5))
                    self?.heard.prune(now: .now)
                    self?.publish()
                }
            }
        } else {
            if central.isScanning { central.stopScan() }
            pruning?.cancel()
            pruning = nil
        }
    }

    nonisolated func centralManagerDidUpdateState(_ central: CBCentralManager) {
        let state = central.state
        MainActor.assumeIsolated {
            availability = switch state {
            case .poweredOn: .ready
            case .poweredOff: .poweredOff
            case .unauthorized: .unauthorized
            case .unsupported: .unsupported
            default: .unknown
            }
            update()
        }
    }

    nonisolated func centralManager(_ central: CBCentralManager, didDiscover peripheral: CBPeripheral, advertisementData: [String: Any], rssi RSSI: NSNumber) {
        let id = peripheral.identifier.uuidString
        let name = advertisementData[CBAdvertisementDataLocalNameKey] as? String ?? peripheral.name
        let manufacturer = BluetoothCompany.name(manufacturerData: advertisementData[CBAdvertisementDataManufacturerDataKey] as? Data)
        let connectable = (advertisementData[CBAdvertisementDataIsConnectable] as? NSNumber)?.boolValue ?? false
        let rssi = RSSI.intValue
        MainActor.assumeIsolated {
            heard.record(id: id, kind: .lowEnergy, name: name, manufacturer: manufacturer, isConnectable: connectable, rssi: rssi == 127 ? nil : rssi, at: .now)
            publish()
        }
    }
}
