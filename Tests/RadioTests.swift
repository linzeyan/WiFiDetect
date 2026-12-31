import Foundation
import Testing
@testable import WiFiDetect

struct LinkHubTests {
    /// Vectors from the encrypt() in the HH71's own web page (firmware HH71_NQ_02.00_08):
    /// a router that can't decode our sign-in answers every password as wrong, and five of
    /// those lock it.
    @Test(arguments: [("admin", "dc13ibej?7"), ("12345678", "df76ggho4241_[QZ"), ("1D4B", "df11`gnh")])
    func encodesLikeTheRoutersWebPage(plain: String, encoded: String) {
        #expect(LinkHubRouter.encode(plain) == encoded)
    }

    /// GetNetworkInfo and GetConnectionState as the HH71 answered them on 2026-12-10,
    /// identifiers changed. Numbers arrive as strings and the operator's name isn't UTF-8.
    @Test func parsesTheRoutersAnswer() throws {
        let network = try json(#"{"PLMN":"46689","NetworkType":8,"NetworkName":"�Scp","SpnName":" Taiwan T-STAR","CellId":"12345678","SignalStrength":2,"SINR":"0","RSRP":"-101","RSSI":"-70","RSRQ":"-13","Band":158}"#)
        let connection = try json(#"{"ConnectionStatus":2,"DlBytes":7961055426,"UlBytes":621349185}"#)
        let reading = LinkHubRouter.reading(network: network, connection: connection, date: Date(timeIntervalSince1970: 0))
        #expect(reading.rsrp == -101)
        #expect(reading.rsrq == -13)
        #expect(reading.sinr == 0)
        #expect(reading.rssi == -70)
        #expect(reading.technology == "4G")
        #expect(reading.carrier == "Taiwan T-STAR")
        #expect(reading.cellID == "12345678")
        #expect(reading.receivedBytes == 7_961_055_426)
    }

    /// With no service the router keeps sending its last or zero figures; plotting them
    /// would draw a signal that isn't there.
    @Test func noServiceMeansNoFigures() throws {
        let network = try json(#"{"NetworkType":0,"SINR":"0","RSRP":"-101","RSRQ":"-13","RSSI":"-70"}"#)
        let reading = LinkHubRouter.reading(network: network, connection: [:], date: .now)
        #expect(reading.rsrp == nil && reading.rsrq == nil && reading.sinr == nil && reading.rssi == nil)
    }

    @Test func emptyFiguresAreMissingNotZero() throws {
        let network = try json(#"{"NetworkType":8,"SINR":"","RSRP":"","RSRQ":"0","RSSI":""}"#)
        let reading = LinkHubRouter.reading(network: network, connection: [:], date: .now)
        #expect(reading.rsrp == nil && reading.rsrq == nil && reading.sinr == nil)
    }

    /// A number no signal can have is a missing one: the page can't write it out, nor the
    /// chart scale to it.
    @Test(arguments: ["9223372036854775807", "-9223372036854775808", "-201"])
    func impossibleFiguresAreMissing(figure: String) throws {
        let network = try json(#"{"NetworkType":8,"SINR":"\#(figure)","RSRP":"\#(figure)","RSRQ":\#(figure),"RSSI":\#(figure)}"#)
        let reading = LinkHubRouter.reading(network: network, connection: [:], date: .now)
        #expect(reading.rsrp == nil && reading.rsrq == nil && reading.sinr == nil && reading.rssi == nil)
    }

    /// Polling on with a wrong password would spend the router's five attempts in 25 seconds.
    @Test func wrongPasswordStopsPolling() {
        #expect(CellularError.wrongPassword(attemptsLeft: 4).stopsPolling)
        #expect(CellularError.locked(minutes: 3).stopsPolling)
        #expect(!CellularError.unreachable("timeout").stopsPolling)
    }

    private func json(_ text: String) throws -> [String: Any] {
        try #require(JSONSerialization.jsonObject(with: Data(text.utf8)) as? [String: Any])
    }
}

/// No Huawei router was at hand: the vectors come from running huawei-lte-api's own
/// Python (User.py, scram_client_proof and _encode_password) on the same inputs.
struct HuaweiTests {
    /// The firmware swaps HMAC key and message against RFC 5802; an RFC proof gets 108006,
    /// which counts as a wrong password.
    @Test func scramProofMatchesTheReferenceClient() throws {
        let salt = try #require(Data(hex: "00112233445566778899aabbccddeeff"))
        let (proof, server) = HuaweiRouter.scramProof(password: "secret", salt: salt, iterations: 100, firstNonce: String(repeating: "a", count: 64), serverNonce: String(repeating: "b", count: 64) + "cccccccc")
        #expect(proof == "dcfd683eacbf9db6418228e647d28952f9ccb08f5d1ec68dfb0aa32ed06e323d")
        #expect(server == "38123d9800299bf3cff38d7fa626da4ec753cf7ea0aef93af69c217f98d524c2")
    }

    @Test func sha256PasswordMatchesTheReferenceClient() {
        #expect(HuaweiRouter.sha256Password(username: "admin", password: "secret", token: "tok123") == "NDAxZWVmOWNiMTA3MzBjNjkwN2YzZGU1NTQ1ODUzY2JjNzg2MzIwNmUzZWQzNzY1MjRkYWRlMTk4YjY2Yjk0Nw==")
    }

    /// Figures carry their units, and some firmware sends RSRQ with a decimal.
    @Test func parsesFiguresWithUnits() throws {
        let signal = try xml("<response><rsrp>-108dBm</rsrp><rsrq>-13.0dB</rsrq><rssi>-79dBm</rssi><sinr>2dB</sinr><cell_id>36657366</cell_id></response>")
        let status = try xml("<response><CurrentNetworkType>19</CurrentNetworkType><SignalIcon>3</SignalIcon></response>")
        let plmn = try xml("<response><FullName>Chunghwa Telecom</FullName><ShortName>CHT</ShortName></response>")
        let traffic = try xml("<response><CurrentDownload>1000</CurrentDownload><CurrentUpload>200</CurrentUpload></response>")
        let reading = HuaweiRouter.reading(signal: signal, status: status, plmn: plmn, traffic: traffic, date: .now)
        #expect(reading.rsrp == -108)
        #expect(reading.rsrq == -13)
        #expect(reading.sinr == 2)
        #expect(reading.technology == "4G")
        #expect(reading.carrier == "Chunghwa Telecom")
        #expect(reading.bars == 3)
        #expect(reading.receivedBytes == 1000)
    }

    @Test func noServiceMeansNoFigures() throws {
        let signal = try xml("<response><rsrp>-108dBm</rsrp><sinr>2dB</sinr></response>")
        let status = try xml("<response><CurrentNetworkType>0</CurrentNetworkType></response>")
        let reading = HuaweiRouter.reading(signal: signal, status: status, plmn: [:], traffic: [:], date: .now)
        #expect(reading.rsrp == nil && reading.sinr == nil)
    }

    @Test(arguments: ["99999999999999999999dBm", "-99999999999999999999dBm", "-201dBm"])
    func impossibleFiguresAreMissing(figure: String) {
        #expect(HuaweiRouter.number(figure) == nil)
    }

    /// The rounds come from whatever answers as the router: too many would hold a core for
    /// minutes, and a number that isn't a count of rounds is no challenge.
    @Test(arguments: ["-1", "0", "1000001", "9223372036854775807", "", "x"])
    func impossibleRoundsAreNoChallenge(rounds: String) {
        #expect(HuaweiRouter.rounds(rounds) == nil)
    }

    @Test func readsTheChallengesRounds() {
        #expect(HuaweiRouter.rounds("100") == 100)
        #expect(HuaweiRouter.rounds(nil) == nil)
    }

    @Test func derivesAKeyFromAnyRounds() {
        #expect(HuaweiRouter.pbkdf2SHA256(password: "x", salt: Data([1]), iterations: -1).count == 32)
    }

    @Test func readsErrorsAndTokens() throws {
        let error = try #require(HiLinkXML.parse(Data("<?xml version=\"1.0\"?><error><code>108006</code><message></message></error>".utf8)))
        #expect(error.root == "error" && error.fields["code"] == "108006")
        #expect(HuaweiRouter.csrfTokens(in: #"<meta name="csrf_token" content="abc123"/><meta name="csrf_token" content="def456"/>"#) == ["abc123", "def456"])
    }

    private func xml(_ text: String) throws -> [String: String] {
        try #require(HiLinkXML.parse(Data(text.utf8))).fields
    }
}

/// ZTE goform: the hash is checked against the Home Assistant client's (mc.py) Python.
struct ZTETests {
    @Test func hashedPasswordMatchesTheReferenceClient() {
        #expect(ZTERouter.hashedPassword("secret", nonce: "ABCDEF") == "D82D6A33533518422522438D1974122B7FD0D53A54BBF46FB4D8D68D0FEC7C14")
    }

    /// Field names from the client's request list; the values are made up, since no
    /// captured answer was found.
    @Test func readsLTEFigures() {
        let reading = ZTERouter.reading(["network_type": "LTE", "network_provider": "FET", "lte_rsrp": "-95", "lte_rsrq": "-11", "lte_snr": "7", "signalbar": "3", "realtime_rx_bytes": "500"], date: .now)
        #expect(reading.rsrp == -95 && reading.rsrq == -11 && reading.sinr == 7)
        #expect(reading.technology == "4G" && reading.carrier == "FET" && reading.receivedBytes == 500)
    }

    @Test func limitedServiceMeansNoFigures() {
        let reading = ZTERouter.reading(["network_type": "Limited Service", "lte_rsrp": "-95"], date: .now)
        #expect(reading.rsrp == nil && reading.technology == nil)
    }

    /// Any other refusal must stop the sign-ins too, or polling spends the lockout counter.
    @Test func unknownRefusalStopsPolling() {
        #expect(CellularError.signInRejected("1").stopsPolling)
    }
}

struct CellularGradeTests {
    @Test(arguments: [
        (CellularMetric.rsrp, -80, SignalGrade.excellent), (.rsrp, -81, .good), (.rsrp, -90, .good), (.rsrp, -100, .fair), (.rsrp, -101, .poor),
        (.sinr, 20, .excellent), (.sinr, 13, .good), (.sinr, 0, .fair), (.sinr, -1, .poor),
        (.rsrq, -10, .excellent), (.rsrq, -15, .good), (.rsrq, -20, .fair), (.rsrq, -21, .poor),
    ])
    func boundariesBelongToTheBetterGrade(metric: CellularMetric, value: Int, expected: SignalGrade) {
        #expect(metric.grade(value) == expected)
    }

    /// The page's headline names what limits the link; it must be the worst-graded measure.
    @Test func weakestIsTheWorstGrade() {
        let reading = CellularReading(date: .now, rsrp: -101, rsrq: -13, sinr: 15)
        #expect(reading.weakest?.metric == .rsrp)
    }

    /// Equally bad, interference is named first: it costs speed before coverage does.
    @Test func tiesGoToSINR() {
        let reading = CellularReading(date: .now, rsrp: -105, rsrq: -13, sinr: -2)
        #expect(reading.weakest?.metric == .sinr)
    }

    @Test func noFiguresNoVerdict() {
        #expect(CellularReading(date: .now).weakest == nil)
    }
}

@MainActor
struct CellularMonitorTests {
    @Test func throughputFromTheByteCounters() throws {
        let a = CellularReading(date: Date(timeIntervalSince1970: 0), receivedBytes: 1_000_000, sentBytes: 100_000)
        let b = CellularReading(date: Date(timeIntervalSince1970: 5), receivedBytes: 1_625_000, sentBytes: 162_500)
        let speed = try #require(CellularMonitor.throughput(from: a, to: b))
        #expect(speed.received == 1_000_000)
        #expect(speed.sent == 100_000)
    }

    /// The counters restart when the router reconnects; a negative rate isn't a rate.
    @Test func counterResetIsNoThroughput() {
        let a = CellularReading(date: Date(timeIntervalSince1970: 0), receivedBytes: 5_000, sentBytes: 5_000)
        let b = CellularReading(date: Date(timeIntervalSince1970: 5), receivedBytes: 10, sentBytes: 10)
        #expect(CellularMonitor.throughput(from: a, to: b) == nil)
    }

    /// Both counters are whatever the router sends: one below zero is no count.
    @Test(arguments: [(Int64.min, Int64(0)), (0, .min), (.min, .min)])
    func negativeCountersAreNoThroughput(received: Int64, sent: Int64) {
        let a = CellularReading(date: Date(timeIntervalSince1970: 0), receivedBytes: received, sentBytes: sent)
        let b = CellularReading(date: Date(timeIntervalSince1970: 5), receivedBytes: .max, sentBytes: .max)
        #expect(CellularMonitor.throughput(from: a, to: b) == nil)
    }

    @Test func keepsAnHour() {
        let defaults = UserDefaults(suiteName: "CellularMonitorTests")!
        defaults.removePersistentDomain(forName: "CellularMonitorTests")
        let monitor = CellularMonitor(defaults: defaults, keychain: CellularKeychain(service: "CellularMonitorTests"))
        let start = Date(timeIntervalSince1970: 0)
        for second in stride(from: 0, through: 4000, by: 5) {
            monitor.record(CellularReading(date: start.addingTimeInterval(TimeInterval(second)), rsrp: -90))
        }
        #expect(monitor.readings.first!.date >= start.addingTimeInterval(4000 - CellularMonitor.keptFor))
        #expect(monitor.readings.last!.date == start.addingTimeInterval(4000))
    }
}

struct BluetoothListTests {
    /// One advertisement's RSSI jumps 10 dB or more; the list shows the median so rows
    /// don't reorder on every packet.
    @Test func signalIsTheMedianOfRecentReadings() {
        var list = BluetoothDeviceList()
        for (i, rssi) in [-50, -80, -52, -51, -90].enumerated() {
            list.record(id: "a", kind: .lowEnergy, name: nil, manufacturer: nil, isConnectable: false, rssi: rssi, at: Date(timeIntervalSince1970: Double(i)))
        }
        #expect(list.devices["a"]?.rssi == -52)
    }

    /// CoreBluetooth sends 127 for "no reading"; it must not become a reading.
    @Test func noReadingKeepsTheDeviceWithoutAPoint() {
        var list = BluetoothDeviceList()
        list.record(id: "a", kind: .lowEnergy, name: "Tag", manufacturer: nil, isConnectable: false, rssi: nil, at: .now)
        list.record(id: "a", kind: .lowEnergy, name: nil, manufacturer: nil, isConnectable: false, rssi: 127, at: .now)
        #expect(list.devices["a"]?.readings.isEmpty == true)
        #expect(list.devices["a"]?.name == "Tag")
    }

    @Test func forgetsDevicesNotHeardFor() {
        var list = BluetoothDeviceList()
        let start = Date(timeIntervalSince1970: 0)
        list.record(id: "old", kind: .lowEnergy, name: nil, manufacturer: nil, isConnectable: false, rssi: -60, at: start)
        list.record(id: "new", kind: .lowEnergy, name: nil, manufacturer: nil, isConnectable: false, rssi: -60, at: start.addingTimeInterval(100))
        list.prune(now: start.addingTimeInterval(BluetoothDeviceList.forgottenAfter + 1))
        #expect(list.devices.keys.sorted() == ["new"])
    }

    @Test func makerFromManufacturerData() {
        #expect(BluetoothCompany.name(manufacturerData: Data([0x4C, 0x00, 0x10])) == "Apple")
        #expect(BluetoothCompany.name(manufacturerData: Data([0x34, 0x12])) == "0x1234")
        #expect(BluetoothCompany.name(manufacturerData: Data([0x4C])) == nil)
    }
}
