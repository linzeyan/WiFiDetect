import Foundation
import Observation
import Security
import os

private let log = Logger(subsystem: "com.zeyanlin.wifidetect", category: "cellular")

struct CellularReading: Equatable, Sendable {
    var date: Date
    /// dBm
    var rsrp: Int?
    /// dB
    var rsrq: Int?
    /// dB
    var sinr: Int?
    /// dBm
    var rssi: Int?
    var technology: String?
    var carrier: String?
    var cellID: String?
    var bars: Int?
    var receivedBytes: Int64?
    var sentBytes: Int64?
}

enum CellularError: Error, Equatable, LocalizedError {
    case noPassword
    case wrongPassword(attemptsLeft: Int?)
    case locked(minutes: Int?)
    case signInRejected(String)
    case unreachable(String)
    case unexpected(String)

    var errorDescription: String? {
        switch self {
        case .noPassword:
            String(localized: "No router password is saved. Enter it to start reading.")
        case .wrongPassword(let left?):
            String(localized: "The router turned down the password. \(left) attempts are left before it locks sign-in.")
        case .wrongPassword(nil):
            String(localized: "The router turned down the password.")
        case .locked(let minutes?):
            String(localized: "The router has locked sign-in after too many wrong passwords. Try again in \(minutes) minutes.")
        case .locked(nil):
            String(localized: "The router has locked sign-in after too many wrong passwords.")
        case .signInRejected(let code):
            String(localized: "The router turned down the sign-in (code \(code)).")
        case .unreachable(let detail):
            String(localized: "Can't reach the router: \(detail)")
        case .unexpected(let detail):
            String(localized: "The router answered in a way WiFiDetect doesn't understand: \(detail)")
        }
    }

    var guardsLockout: Bool {
        switch self {
        case .wrongPassword, .locked, .signInRejected: true
        default: false
        }
    }

    /// Signing in again with the same password would only spend the router's attempts.
    var stopsPolling: Bool {
        switch self {
        case .noPassword, .wrongPassword, .locked, .signInRejected: true
        case .unreachable, .unexpected: false
        }
    }
}

/// A router that reports its own cellular link. Each make speaks its own API; adding one
/// is a type conforming to this and a case in `RouterModel`.
protocol CellularRouter: Sendable {
    func reading() async throws -> CellularReading
    func signOut() async
}

enum RouterModel: String, CaseIterable, Identifiable, Sendable {
    case linkHub, huawei, zte

    var id: Self { self }

    var name: String {
        switch self {
        case .linkHub: "Alcatel / TCL LINKHUB"
        case .huawei: "Huawei HiLink"
        case .zte: "ZTE"
        }
    }

    var defaultHost: String {
        switch self {
        case .linkHub: "192.168.11.1"
        case .huawei: "192.168.8.1"
        case .zte: "192.168.0.1"
        }
    }

    var isTriedOnRouter: Bool {
        self == .linkHub
    }

    func router(host: String, password: String) -> any CellularRouter {
        switch self {
        case .linkHub: LinkHubRouter(host: host, password: password)
        case .huawei: HuaweiRouter(host: host, password: password)
        case .zte: ZTERouter(host: host, password: password)
        }
    }
}

// MARK: Alcatel / TCL LINKHUB

actor LinkHubRouter: CellularRouter {
    static let wrongPasswordCode = "010101"
    static let verificationKey = "KSDHSDFOGQ5WERYTUIQWERTYUISDFG1HJZXCVCXBN2GDSMNDHKVKFsVBNf"
    private static let encodingKey = Array("e5dl12XYVggihggafXWf0f2YSf2Xngd1".unicodeScalars.map(\.value))

    let host: String
    private let password: String
    private let session: URLSession
    private var token: String?

    init(host: String, password: String, session: URLSession = .shared) {
        self.host = host
        self.password = password
        self.session = session
    }

    static func encode(_ text: String) -> String {
        var out = String.UnicodeScalarView()
        for (i, scalar) in text.unicodeScalars.enumerated() {
            let r = scalar.value, k = encodingKey[i % encodingKey.count]
            out.append(Unicode.Scalar((0xF0 & k) | ((0x0F & r) ^ (0x0F & k)))!)
            out.append(Unicode.Scalar((0xF0 & k) | ((r >> 4) ^ (0x0F & k)))!)
        }
        return String(out)
    }

    func reading() async throws -> CellularReading {
        if token == nil { try await signIn() }
        do {
            return try await read()
        } catch LinkHubFailure.signedOut {
            token = nil
            try await signIn()
            return try await read()
        }
    }

    func signOut() async {
        guard token != nil else { return }
        _ = try? await call("Logout")
        token = nil
    }

    private func read() async throws -> CellularReading {
        let network = try await call("GetNetworkInfo")
        let connection = try await call("GetConnectionState")
        return Self.reading(network: network, connection: connection, date: .now)
    }

    private func signIn() async throws {
        let result: [String: Any]
        do {
            result = try await call("Login", ["UserName": Self.encode("admin"), "Password": Self.encode(password)])
        } catch LinkHubFailure.rejected(let code, let message) {
            let state = try? await call("GetLoginState")
            let left = state?["LoginRemainingTimes"] as? Int
            let lockedFor = state?["LockedRemainingTime"] as? Int
            if left == 0 || (lockedFor ?? 0) > 0 {
                throw CellularError.locked(minutes: lockedFor.map { max(1, Int((Double($0) / 60).rounded(.up))) })
            }
            if code == Self.wrongPasswordCode { throw CellularError.wrongPassword(attemptsLeft: left) }
            throw CellularError.unexpected("Login: \(message) (\(code))")
        }
        guard let token = result["token"].map({ "\($0)" }) else {
            throw CellularError.unexpected("Login returned no token")
        }
        self.token = token
    }

    private enum LinkHubFailure: Error {
        case signedOut
        case rejected(code: String, message: String)
    }

    private func call(_ method: String, _ params: [String: Any] = [:]) async throws -> [String: Any] {
        guard let url = URL(string: "http://\(host)/jrd/webapi?api=\(method)") else {
            throw CellularError.unreachable(String(localized: "“\(host)” isn't an address"))
        }
        var request = URLRequest(url: url, timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue(Self.verificationKey, forHTTPHeaderField: "_TclRequestVerificationKey")
        request.setValue("http://\(host)/index.html", forHTTPHeaderField: "Referer")
        if let token {
            request.setValue(Self.encode(token), forHTTPHeaderField: "_TclRequestVerificationToken")
        }
        request.httpBody = try JSONSerialization.data(withJSONObject: ["id": "12", "jsonrpc": "2.0", "method": method, "params": params])
        let data: Data
        do {
            (data, _) = try await session.data(for: request)
        } catch {
            throw CellularError.unreachable(error.localizedDescription)
        }
        let text = String(decoding: data, as: UTF8.self)
        guard let object = try? JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any] else {
            throw CellularError.unexpected(String(text.prefix(120)))
        }
        if let error = object["error"] as? [String: Any] {
            let code = "\(error["code"] ?? "")", message = "\(error["message"] ?? "")"
            if code == "-32698" || code == "-32699" { throw LinkHubFailure.signedOut }
            if method == "Login" { throw LinkHubFailure.rejected(code: code, message: message) }
            throw CellularError.unexpected("\(method): \(message) (\(code))")
        }
        return object["result"] as? [String: Any] ?? [:]
    }

    static func reading(network: [String: Any], connection: [String: Any], date: Date) -> CellularReading {
        func int(_ value: Any?) -> Int? {
            switch value {
            case let n as Int: n
            case let s as String: Int(s.trimmingCharacters(in: .whitespaces))
            default: nil
            }
        }
        func int64(_ value: Any?) -> Int64? {
            switch value {
            case let n as Int: Int64(n)
            case let n as Int64: n
            case let s as String: Int64(s)
            default: nil
            }
        }
        let technology = int(network["NetworkType"])
        let registered = technology.map { $0 != 0 } ?? false
        let sinr = int(network["SINR"])
        let carrier = (network["SpnName"] as? String)?.trimmingCharacters(in: .whitespaces)
        let cell = network["CellId"].map { "\($0)" }
        return CellularReading(
            date: date,
            rsrp: registered ? int(network["RSRP"]).flatMap { $0 < 0 ? $0 : nil } : nil,
            rsrq: registered ? int(network["RSRQ"]).flatMap { $0 < 0 ? $0 : nil } : nil,
            sinr: registered && technology.map(isLTE) == true ? sinr : nil,
            rssi: registered ? int(network["RSSI"]).flatMap { $0 < 0 ? $0 : nil } : nil,
            technology: technology.flatMap(technologyName),
            carrier: carrier?.isEmpty == false ? carrier : nil,
            cellID: cell?.isEmpty == false ? cell : nil,
            bars: int(network["SignalStrength"]),
            receivedBytes: int64(connection["DlBytes"]),
            sentBytes: int64(connection["UlBytes"])
        )
    }

    private static func isLTE(_ type: Int) -> Bool { type == 8 || type == 9 }

    private static func technologyName(_ type: Int) -> String? {
        switch type {
        case 1, 2, 11: "2G"
        case 3, 4, 5: "3G"
        case 6, 7: "3G+"
        case 8: "4G"
        case 9: "4G+"
        default: nil
        }
    }
}

// MARK: Grades

enum CellularMetric: CaseIterable, Sendable {
    case rsrp, rsrq, sinr

    var name: String {
        switch self {
        case .rsrp: "RSRP"
        case .rsrq: "RSRQ"
        case .sinr: "SINR"
        }
    }

    var unit: String {
        self == .rsrp ? "dBm" : "dB"
    }

    /// The lowest value of each grade: excellent, good, fair; anything below fair is poor.
    var floors: (excellent: Int, good: Int, fair: Int) {
        switch self {
        case .rsrp: (-80, -90, -100)
        case .rsrq: (-10, -15, -20)
        case .sinr: (20, 13, 0)
        }
    }

    func grade(_ value: Int) -> SignalGrade {
        let f = floors
        return value >= f.excellent ? .excellent : value >= f.good ? .good : value >= f.fair ? .fair : .poor
    }

    func value(in reading: CellularReading) -> Int? {
        switch self {
        case .rsrp: reading.rsrp
        case .rsrq: reading.rsrq
        case .sinr: reading.sinr
        }
    }

    func formatted(_ value: Int) -> String {
        "\(signed(value)) \(unit)"
    }
}

extension CellularReading {
    /// The measure with the worst grade, which is what limits the link. Ties go to SINR,
    /// then RSRP: interference costs speed before coverage does.
    var weakest: (metric: CellularMetric, value: Int, grade: SignalGrade)? {
        let order: [CellularMetric] = [.sinr, .rsrp, .rsrq]
        let graded = order.compactMap { metric in metric.value(in: self).map { (metric, $0, metric.grade($0)) } }
        return graded.max { rank($0.2) < rank($1.2) }
    }

    private func rank(_ grade: SignalGrade) -> Int {
        switch grade {
        case .excellent: 0
        case .good: 1
        case .fair: 2
        case .poor: 3
        case .veryPoor: 4
        }
    }
}

// MARK: Monitor

struct CellularThroughput: Equatable, Sendable {
    /// bits per second
    var received: Double
    var sent: Double
}

@MainActor @Observable
final class CellularMonitor {
    static let interval: Duration = .seconds(5)
    static let keptFor: TimeInterval = 3600

    private(set) var readings: [CellularReading] = []
    private(set) var throughput: CellularThroughput?
    private(set) var error: CellularError?
    private(set) var isConnecting = false

    var model: RouterModel {
        didSet {
            defaults.set(model.rawValue, forKey: Keys.model)
            if host == oldValue.defaultHost || host.isEmpty { host = model.defaultHost }
        }
    }
    var host: String {
        didSet { defaults.set(host, forKey: Keys.host) }
    }
    var isEnabled: Bool {
        didSet {
            defaults.set(isEnabled, forKey: Keys.enabled)
            restart()
        }
    }

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let keychain: CellularKeychain
    @ObservationIgnored private var task: Task<Void, Never>?
    @ObservationIgnored private var router: (any CellularRouter)?

    enum Keys {
        static let model = "cellularRouterModel"
        static let host = "cellularRouterHost"
        static let enabled = "cellularEnabled"
    }

    init(defaults: UserDefaults = .standard, keychain: CellularKeychain = CellularKeychain()) {
        self.defaults = defaults
        self.keychain = keychain
        let model = defaults.string(forKey: Keys.model).flatMap(RouterModel.init) ?? .linkHub
        self.model = model
        host = defaults.string(forKey: Keys.host) ?? model.defaultHost
        isEnabled = defaults.bool(forKey: Keys.enabled)
        restart()
    }

    var latest: CellularReading? { readings.last }
    private(set) var hasPassword = false

    /// Whether the page should ask for the router and its password rather than show readings.
    var needsSignIn: Bool {
        !isEnabled || error?.stopsPolling == true
    }

    /// Saves the password and starts reading with it.
    func signIn(password: String) {
        keychain.setPassword(password)
        hasPassword = true
        if isEnabled { restart() } else { isEnabled = true }
    }

    /// Stops reading, signs out of the router and forgets the password.
    func signOut() {
        keychain.deletePassword()
        isEnabled = false
    }

    private func restart() {
        task?.cancel()
        let previous = router
        router = nil
        Task { await previous?.signOut() }
        error = nil
        readings = []
        throughput = nil
        isConnecting = false
        let password = keychain.password()
        hasPassword = password != nil
        guard isEnabled else { return }
        guard let password else {
            error = .noPassword
            return
        }
        let router = model.router(host: host.trimmingCharacters(in: .whitespaces), password: password)
        self.router = router
        isConnecting = true
        task = Task { [weak self] in
            while !Task.isCancelled {
                do {
                    let reading = try await router.reading()
                    guard !Task.isCancelled else { return }
                    self?.record(reading)
                } catch let failure as CellularError {
                    guard !Task.isCancelled else { return }
                    self?.fail(failure)
                    if failure.stopsPolling { return }
                } catch {
                    guard !Task.isCancelled else { return }
                    self?.fail(.unexpected(error.localizedDescription))
                }
                try? await Task.sleep(for: Self.interval)
            }
        }
    }

    func record(_ reading: CellularReading) {
        isConnecting = false
        error = nil
        if let previous = readings.last {
            throughput = Self.throughput(from: previous, to: reading)
        }
        readings.append(reading)
        let cutoff = reading.date.addingTimeInterval(-Self.keptFor)
        if let first = readings.firstIndex(where: { $0.date >= cutoff }), first > 0 {
            readings.removeFirst(first)
        }
    }

    private func fail(_ failure: CellularError) {
        log.notice("router reading failed: \(failure.localizedDescription, privacy: .public)")
        isConnecting = false
        error = failure
    }

    nonisolated static func throughput(from a: CellularReading, to b: CellularReading) -> CellularThroughput? {
        let seconds = b.date.timeIntervalSince(a.date)
        guard seconds > 0,
              let r0 = a.receivedBytes, let r1 = b.receivedBytes, r1 >= r0,
              let s0 = a.sentBytes, let s1 = b.sentBytes, s1 >= s0 else { return nil }
        return CellularThroughput(received: Double(r1 - r0) * 8 / seconds, sent: Double(s1 - s0) * 8 / seconds)
    }
}

struct CellularKeychain: Sendable {
    var service = "com.zeyanlin.wifidetect.cellular-router"
    var account = "admin"

    private var query: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: account]
    }

    func password() -> String? {
        var result: AnyObject?
        var query = query
        query[kSecReturnData as String] = true
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess, let data = result as? Data else {
            if status != errSecItemNotFound { log.error("keychain read failed: \(status, privacy: .public)") }
            return nil
        }
        return String(data: data, encoding: .utf8)
    }

    func deletePassword() {
        SecItemDelete(query as CFDictionary)
    }

    func setPassword(_ password: String) {
        SecItemDelete(query as CFDictionary)
        var item = query
        item[kSecValueData as String] = Data(password.utf8)
        SecItemAdd(item as CFDictionary, nil)
    }
}
