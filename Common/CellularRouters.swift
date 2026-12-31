import CommonCrypto
import CryptoKit
import Foundation

// MARK: Huawei HiLink

actor HuaweiRouter: CellularRouter {
    static let wrongPasswordCodes: Set<String> = ["108001", "108002", "108006"]
    static let lockedCode = "108007"
    static let signedOutCodes: Set<String> = ["100003", "125002", "125003"]
    static let unsupportedCode = "100002"

    let host: String
    private let username = "admin"
    private let password: String
    private let session: URLSession
    private let admit: @Sendable () async throws -> Void
    private var tokens: [String] = []
    private var isSignedIn = false

    init(host: String, password: String, session: URLSession, admit: @escaping @Sendable () async throws -> Void) {
        self.host = host
        self.password = password
        self.session = session
        self.admit = admit
    }

    func reading() async throws -> CellularReading {
        do {
            return try await read()
        } catch HuaweiFailure.signedOut {
            try await signIn()
            return try await read()
        }
    }

    func signOut() async {
        guard isSignedIn else { return }
        _ = try? await post("user/logout", "<Logout>1</Logout>")
        isSignedIn = false
    }

    private func read() async throws -> CellularReading {
        let signal = try await get("device/signal")
        let status = try await get("monitoring/status")
        let plmn = try await get("net/current-plmn")
        let traffic = try await get("monitoring/traffic-statistics")
        return Self.reading(signal: signal, status: status, plmn: plmn, traffic: traffic, date: .now)
    }

    private func signIn() async throws {
        try await refreshTokens()
        let state = try await get("user/state-login")
        let type = state["password_type"].flatMap { Int($0) } ?? 0
        if type == 4, let challenge = try await scramChallenge() {
            try await scramSignIn(challenge)
        } else {
            if tokens.isEmpty { try await refreshTokens() }
            let encoded = type == 4
                ? Self.sha256Password(username: username, password: password, token: tokens.first ?? "")
                : Data(password.utf8).base64EncodedString()
            _ = try await post("user/login", "<Username>\(Self.escape(username))</Username><Password>\(encoded)</Password><password_type>\(type)</password_type>", refreshesTokens: true, signingIn: true)
        }
        isSignedIn = true
    }

    private func scramChallenge() async throws -> (first: String, salt: Data, iterations: Int, server: String)? {
        let first = Self.randomHex(32)
        let challenge: [String: String]
        do {
            challenge = try await post("user/challenge_login", "<username>\(Self.escape(username))</username><firstnonce>\(first)</firstnonce><mode>1</mode>", refreshesTokens: true, signingIn: true)
        } catch HuaweiFailure.signedOut {
            return nil
        } catch HuaweiFailure.unsupported {
            return nil
        }
        guard let saltHex = challenge["salt"], let salt = Data(hex: saltHex),
              let iterations = Self.rounds(challenge["iterations"]),
              let server = challenge["servernonce"] else { return nil }
        return (first, salt, iterations, server)
    }

    private func scramSignIn(_ challenge: (first: String, salt: Data, iterations: Int, server: String)) async throws {
        let (proof, expected) = Self.scramProof(password: password, salt: challenge.salt, iterations: challenge.iterations, firstNonce: challenge.first, serverNonce: challenge.server)
        let result = try await post("user/authentication_login", "<clientproof>\(proof)</clientproof><finalnonce>\(challenge.server)</finalnonce>", refreshesTokens: true, signingIn: true)
        guard let signature = result["serversignature"], Data(signature.utf8) == Data(expected.utf8) else {
            throw CellularError.unexpected("authentication_login: the router's signature doesn't match")
        }
    }

    private func refreshTokens() async throws {
        tokens = []
        let home = try await send(URLRequest(url: try url("")))
        let html = String(decoding: home.0, as: UTF8.self)
        tokens = Self.csrfTokens(in: html)
        if tokens.isEmpty {
            if let token = try? await get("webserver/token")["token"] {
                tokens = [token]
            } else if let token = try? await get("webserver/SesTokInfo")["TokInfo"] {
                tokens = [token]
            }
        }
    }

    private enum HuaweiFailure: Error {
        case signedOut
        case unsupported
    }

    private func url(_ endpoint: String) throws -> URL {
        guard let url = URL(string: "http://\(host)/\(endpoint.isEmpty ? "" : "api/\(endpoint)")") else {
            throw CellularError.unreachable(String(localized: "“\(host)” isn't an address"))
        }
        return url
    }

    private func get(_ endpoint: String) async throws -> [String: String] {
        var request = URLRequest(url: try url(endpoint), timeoutInterval: 8)
        if tokens.count == 1 { request.setValue(tokens[0], forHTTPHeaderField: "__RequestVerificationToken") }
        let (data, _) = try await send(request)
        return try check(endpoint, data, signingIn: false)
    }

    private func post(_ endpoint: String, _ body: String, refreshesTokens: Bool = false, signingIn: Bool = false) async throws -> [String: String] {
        var request = URLRequest(url: try url(endpoint), timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("application/xml", forHTTPHeaderField: "Content-Type")
        if !tokens.isEmpty {
            request.setValue(tokens.count > 1 ? tokens.removeFirst() : tokens[0], forHTTPHeaderField: "__RequestVerificationToken")
        }
        request.httpBody = Data("<?xml version=\"1.0\" encoding=\"UTF-8\"?><request>\(body)</request>".utf8)
        let (data, response) = try await send(request)
        if refreshesTokens { tokens = [] }
        let headers = response.allHeaderFields
        if let one = headers["__RequestVerificationTokenone"] as? String {
            tokens.append(one)
            if let two = headers["__RequestVerificationTokentwo"] as? String { tokens.append(two) }
        } else if let token = response.value(forHTTPHeaderField: "__RequestVerificationToken") {
            tokens.append(token)
        }
        return try check(endpoint, data, signingIn: signingIn)
    }

    private func send(_ request: URLRequest) async throws -> (Data, HTTPURLResponse) {
        try await admit()
        do {
            let (data, response) = try await session.data(for: request)
            guard let http = response as? HTTPURLResponse else { throw CellularError.unexpected("not HTTP") }
            return (data, http)
        } catch let error as CellularError {
            throw error
        } catch {
            throw CellularError.unreachable(error.localizedDescription)
        }
    }

    private func check(_ endpoint: String, _ data: Data, signingIn: Bool) throws -> [String: String] {
        guard let (root, fields) = HiLinkXML.parse(data) else {
            throw CellularError.unexpected("\(endpoint): \(String(decoding: data.prefix(120), as: UTF8.self))")
        }
        guard root == "error" else { return fields }
        let code = fields["code"] ?? ""
        if code == Self.unsupportedCode { throw HuaweiFailure.unsupported }
        if Self.signedOutCodes.contains(code) {
            if signingIn && endpoint != "user/challenge_login" { throw CellularError.signInRejected(code) }
            throw HuaweiFailure.signedOut
        }
        if code == Self.lockedCode { throw CellularError.locked(minutes: nil) }
        if signingIn {
            if Self.wrongPasswordCodes.contains(code) { throw CellularError.wrongPassword(attemptsLeft: nil) }
            throw CellularError.signInRejected(code)
        }
        throw CellularError.unexpected("\(endpoint): \(code)")
    }

    // MARK: Pure helpers

    static func csrfTokens(in html: String) -> [String] {
        html.matches(of: /name="csrf_token"\s+content="(\S+)"/).map { String($0.1) }
    }

    static func sha256Password(username: String, password: String, token: String) -> String {
        let inner = Data(hexSHA256(Data(password.utf8)).utf8).base64EncodedString()
        return Data(hexSHA256(Data((username + inner + token).utf8)).utf8).base64EncodedString()
    }

    /// The firmware's SCRAM, which swaps HMAC's key and message against RFC 5802.
    static func scramProof(password: String, salt: Data, iterations: Int, firstNonce: String, serverNonce: String) -> (proof: String, serverSignature: String) {
        let message = Data("\(firstNonce),\(serverNonce),\(serverNonce)".utf8)
        let salted = pbkdf2SHA256(password: password, salt: salt, iterations: iterations)
        let clientKey = Data(HMAC<SHA256>.authenticationCode(for: salted, using: SymmetricKey(data: Data("Client Key".utf8))))
        let storedKey = Data(SHA256.hash(data: clientKey))
        let clientSignature = Data(HMAC<SHA256>.authenticationCode(for: storedKey, using: SymmetricKey(data: message)))
        let proof = Data(zip(clientKey, clientSignature).map { $0 ^ $1 })
        let serverKey = Data(HMAC<SHA256>.authenticationCode(for: salted, using: SymmetricKey(data: Data("Server Key".utf8))))
        let serverSignature = Data(HMAC<SHA256>.authenticationCode(for: serverKey, using: SymmetricKey(data: message)))
        return (proof.hex, serverSignature.hex)
    }

    static func pbkdf2SHA256(password: String, salt: Data, iterations: Int) -> Data {
        var out = Data(count: 32)
        let passwordBytes = Array(password.utf8)
        out.withUnsafeMutableBytes { outBytes in
            salt.withUnsafeBytes { saltBytes in
                _ = CCKeyDerivationPBKDF(
                    CCPBKDFAlgorithm(kCCPBKDF2), passwordBytes.map { CChar(bitPattern: $0) }, passwordBytes.count,
                    saltBytes.bindMemory(to: UInt8.self).baseAddress, salt.count,
                    CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(clamping: iterations),
                    outBytes.bindMemory(to: UInt8.self).baseAddress, 32)
            }
        }
        return out
    }

    private static func hexSHA256(_ data: Data) -> String { Data(SHA256.hash(data: data)).hex }

    private static func randomHex(_ count: Int) -> String {
        Data((0 ..< count).map { _ in UInt8.random(in: .min ... .max) }).hex
    }

    private static func escape(_ text: String) -> String {
        text.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    }

    /// Values come with units ("-108dBm", "-13.0dB"); RSRQ can carry a decimal.
    static func number(_ text: String?) -> Int? {
        guard let text, let match = text.firstMatch(of: /-?\d+(\.\d+)?/), let value = Double(match.0), abs(value) <= 200 else { return nil }
        return Int(value.rounded())
    }

    /// Whatever answers as the router picks these: past a million, only to keep us busy.
    static func rounds(_ text: String?) -> Int? {
        text.flatMap { Int($0) }.flatMap { (1 ... 1_000_000).contains($0) ? $0 : nil }
    }

    static func reading(signal: [String: String], status: [String: String], plmn: [String: String], traffic: [String: String], date: Date) -> CellularReading {
        let type = status["CurrentNetworkType"].flatMap { Int($0) } ?? 0
        let registered = type != 0
        let carrier = [plmn["FullName"], plmn["ShortName"]].compactMap { $0?.trimmingCharacters(in: .whitespaces) }.first { !$0.isEmpty }
        let cell = signal["cell_id"].flatMap { $0.isEmpty ? nil : $0 }
        return CellularReading(
            date: date,
            rsrp: registered ? number(signal["rsrp"]).flatMap { $0 < 0 ? $0 : nil } : nil,
            rsrq: registered ? number(signal["rsrq"]).flatMap { $0 < 0 ? $0 : nil } : nil,
            sinr: registered ? number(signal["sinr"]) : nil,
            rssi: registered ? number(signal["rssi"]).flatMap { $0 < 0 ? $0 : nil } : nil,
            technology: technologyName(type),
            carrier: registered ? carrier : nil,
            cellID: registered ? cell : nil,
            bars: status["SignalIcon"].flatMap { Int($0) },
            receivedBytes: traffic["CurrentDownload"].flatMap { Int64($0) },
            sentBytes: traffic["CurrentUpload"].flatMap { Int64($0) }
        )
    }

    static func technologyName(_ type: Int) -> String? {
        switch type {
        case 1, 2, 3: "2G"
        case 4 ... 18: "3G"
        case 19: "4G"
        case 41, 1011: "4G+"
        case 101 ... 111: "5G"
        default: nil
        }
    }
}

/// HiLink answers flat XML: a `<response>` or `<error>` root with one level of fields.
enum HiLinkXML {
    static func parse(_ data: Data) -> (root: String, fields: [String: String])? {
        let delegate = Delegate()
        let parser = XMLParser(data: data)
        parser.delegate = delegate
        guard parser.parse(), let root = delegate.root else {
            let text = String(decoding: data, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            return text == "OK" ? ("response", [:]) : nil
        }
        return (root, delegate.fields)
    }

    private final class Delegate: NSObject, XMLParserDelegate {
        var root: String?
        var fields: [String: String] = [:]
        private var depth = 0
        private var text = ""

        func parser(_ parser: XMLParser, didStartElement name: String, namespaceURI: String?, qualifiedName: String?, attributes: [String: String]) {
            depth += 1
            if depth == 1 { root = name }
            text = ""
        }

        func parser(_ parser: XMLParser, foundCharacters string: String) {
            text += string
        }

        func parser(_ parser: XMLParser, didEndElement name: String, namespaceURI: String?, qualifiedName: String?) {
            if depth == 2 { fields[name] = text.trimmingCharacters(in: .whitespacesAndNewlines) }
            depth -= 1
            text = ""
        }
    }
}

// MARK: ZTE

actor ZTERouter: CellularRouter {
    static let wrongPasswordResult = "3"
    static let fields = [
        "loginfo", "network_type", "network_provider", "network_provider_fullname", "signalbar", "cell_id",
        "lte_rsrp", "lte_rsrq", "lte_snr", "lte_rssi", "Z5g_rsrp", "Z5g_rsrq", "Z5g_SINR",
        "realtime_rx_bytes", "realtime_tx_bytes",
    ]

    let host: String
    private let password: String
    private let session: URLSession
    private let admit: @Sendable () async throws -> Void

    init(host: String, password: String, session: URLSession, admit: @escaping @Sendable () async throws -> Void) {
        self.host = host
        self.password = password
        self.session = session
        self.admit = admit
    }

    func reading() async throws -> CellularReading {
        var values = try await query(Self.fields)
        if values["loginfo"] != "ok" {
            try await signIn()
            values = try await query(Self.fields)
        }
        return Self.reading(values, date: .now)
    }

    func signOut() async {}

    private func signIn() async throws {
        let nonce = (try? await query(["LD"]))?["LD"]?.uppercased() ?? ""
        let encoded = nonce.isEmpty
            ? Data(password.utf8).base64EncodedString()
            : Self.hashedPassword(password, nonce: nonce)
        var request = URLRequest(url: try url("goform/goform_set_cmd_process"), timeoutInterval: 8)
        request.httpMethod = "POST"
        request.setValue("application/x-www-form-urlencoded", forHTTPHeaderField: "Content-Type")
        request.setValue("http://\(host)/", forHTTPHeaderField: "Referer")
        var form = URLComponents()
        form.queryItems = [.init(name: "isTest", value: "false"), .init(name: "goformId", value: "LOGIN"), .init(name: "password", value: encoded)]
        request.httpBody = Data((form.percentEncodedQuery ?? "").replacingOccurrences(of: "+", with: "%2B").utf8)
        let object = try await json(request)
        let result = object["result"].map { "\($0)" } ?? ""
        switch result {
        case "0": return
        case Self.wrongPasswordResult: throw CellularError.wrongPassword(attemptsLeft: nil)
        default: throw CellularError.signInRejected(result.isEmpty ? "—" : result)
        }
    }

    private func query(_ names: [String]) async throws -> [String: String] {
        var components = URLComponents()
        components.queryItems = [.init(name: "isTest", value: "false"), .init(name: "cmd", value: names.joined(separator: ",")), .init(name: "multi_data", value: "1")]
        var request = URLRequest(url: try url("goform/goform_get_cmd_process?\(components.percentEncodedQuery ?? "")"), timeoutInterval: 8)
        request.setValue("http://\(host)/", forHTTPHeaderField: "Referer")
        return try await json(request).mapValues { "\($0)" }
    }

    private func url(_ path: String) throws -> URL {
        guard let url = URL(string: "http://\(host)/\(path)") else {
            throw CellularError.unreachable(String(localized: "“\(host)” isn't an address"))
        }
        return url
    }

    private func json(_ request: URLRequest) async throws -> [String: Any] {
        try await admit()
        let data: Data
        do {
            (data, _) = try await session.data(for: request)
        } catch {
            throw CellularError.unreachable(error.localizedDescription)
        }
        guard let object = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
            throw CellularError.unexpected(String(decoding: data.prefix(120), as: UTF8.self))
        }
        return object
    }

    static func hashedPassword(_ password: String, nonce: String) -> String {
        let first = Data(SHA256.hash(data: Data(password.utf8))).hex.uppercased()
        return Data(SHA256.hash(data: Data((first + nonce).utf8))).hex.uppercased()
    }

    static func reading(_ values: [String: String], date: Date) -> CellularReading {
        func int(_ key: String) -> Int? { HuaweiRouter.number(values[key]) }
        func negative(_ key: String) -> Int? { int(key).flatMap { $0 < 0 ? $0 : nil } }
        let technology = technologyName(values["network_type"] ?? "")
        let registered = technology != nil
        let carrier = [values["network_provider_fullname"], values["network_provider"]].compactMap { $0?.trimmingCharacters(in: .whitespaces) }.first { !$0.isEmpty }
        let cell = values["cell_id"].flatMap { $0.isEmpty ? nil : $0 }
        return CellularReading(
            date: date,
            rsrp: registered ? negative("lte_rsrp") ?? negative("Z5g_rsrp") : nil,
            rsrq: registered ? negative("lte_rsrq") ?? negative("Z5g_rsrq") : nil,
            sinr: registered ? int("lte_snr") ?? int("Z5g_SINR") : nil,
            rssi: registered ? negative("lte_rssi") : nil,
            technology: technology,
            carrier: registered ? carrier : nil,
            cellID: registered ? cell : nil,
            bars: int("signalbar"),
            receivedBytes: values["realtime_rx_bytes"].flatMap { Int64($0) },
            sentBytes: values["realtime_tx_bytes"].flatMap { Int64($0) }
        )
    }

    static func technologyName(_ type: String) -> String? {
        let type = type.uppercased()
        if type.contains("ENDC") || type.contains("NR") || type == "SA" { return "5G" }
        if type.contains("LTE_A") || type.contains("LTE-A") || type.contains("LTE+") { return "4G+" }
        if type.contains("LTE") { return "4G" }
        if ["WCDMA", "HSPA", "HSDPA", "HSUPA", "UMTS", "TD-SCDMA", "DC-HSPA"].contains(where: type.contains) { return "3G" }
        if ["GSM", "GPRS", "EDGE"].contains(where: type.contains) { return "2G" }
        return nil
    }
}

extension Data {
    var hex: String { map { String(format: "%02x", $0) }.joined() }

    init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var bytes: [UInt8] = []
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index ..< next], radix: 16) else { return nil }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}
