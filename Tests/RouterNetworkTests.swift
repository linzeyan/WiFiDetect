import Darwin
import Foundation
import Synchronization
import Testing
@testable import WiFiDetect

/// The router's password may go out by itself only on a network its user signed in on: on
/// any other, the same private address is someone else's device, and reading what it
/// answered would hand it the password.
@MainActor
struct RouterNetworkTests {
    private let device = Device()

    @Test(.timeLimit(.minutes(1)), arguments: RouterModel.allCases)
    func nothingIsSentOnAnotherNetwork(model: RouterModel) async {
        defer { device.cleanUp() }
        let router = device.router
        let monitor = device.launch(model)
        monitor.signIn(password: device.password)
        #expect(await until { monitor.latest != nil })
        #expect(router.passwords == 1)

        device.network = "neighbor"
        router.endSessions()
        #expect(await until { monitor.error == .otherNetwork })
        let sent = router.requests.count
        #expect(await device.polls())
        #expect(router.requests.count == sent)
        #expect(router.passwords == 1)
        #expect(!monitor.needsSignIn)

        // Back home, nobody has to do anything.
        device.network = "home"
        let readings = monitor.readings.count
        #expect(await until { monitor.error == nil && monitor.readings.count > readings })
    }

    @Test(.timeLimit(.minutes(1)), arguments: RouterModel.allCases)
    func aLaunchOnAnotherNetworkSendsNothing(model: RouterModel) async {
        defer { device.cleanUp() }
        let router = device.router
        let first = device.launch(model)
        first.signIn(password: device.password)
        #expect(await until { first.latest != nil })
        let sent = await device.quit()

        device.network = "neighbor"
        let monitor = device.launch(model)
        #expect(await until { monitor.error == .otherNetwork })
        #expect(await device.polls())
        #expect(router.requests.count == sent)

        device.network = "home"
        #expect(await until { monitor.latest != nil })
    }

    /// Signed in with a version that remembered no network: at home or not can't be told,
    /// so it takes one tap, once.
    @Test(.timeLimit(.minutes(1)), arguments: RouterModel.allCases)
    func anUpdateSendsNothingUntilTheTap(model: RouterModel) async {
        defer { device.cleanUp() }
        let router = device.router
        device.signedInBeforeTheUpdate(model)
        let monitor = device.launch(model)
        #expect(await until { monitor.error == .unknownNetwork })
        #expect(await device.polls())
        #expect(router.requests.isEmpty)

        monitor.signInHere()
        #expect(monitor.error == nil && monitor.isConnecting)
        #expect(await until { monitor.latest != nil })
        await device.quit()

        let next = device.launch(model)
        #expect(await until { next.latest != nil })
        #expect(next.error == nil)
    }

    /// An iPhone without location access can't name its network. A tap covers the network
    /// it was made on: not the next one, not one joined while the app was suspended, not
    /// the next launch.
    @Test(.timeLimit(.minutes(1)))
    func aTapCoversANamelessNetworkUntilItChanges() async {
        defer { device.cleanUp() }
        let router = device.router
        device.network = nil
        let monitor = device.launch(.linkHub)
        monitor.signIn(password: device.password)
        #expect(await until { monitor.readings.count >= 5 })

        monitor.networkChanged()
        #expect(await until { monitor.error == .unknownNetwork })
        var sent = router.requests.count
        #expect(await device.polls())
        #expect(router.requests.count == sent)

        monitor.signInHere()
        #expect(await until { monitor.error == nil && !monitor.isConnecting })
        device.now += RouterNetworks.unwatched
        #expect(await until { monitor.error == .unknownNetwork })

        monitor.signInHere()
        #expect(await until { monitor.error == nil && !monitor.isConnecting })
        sent = await device.quit()
        let next = device.launch(.linkHub)
        #expect(await until { next.error == .unknownNetwork })
        #expect(router.requests.count == sent)
    }

    /// Allowed later, location gives the network a name: the tap then lasts.
    @Test(.timeLimit(.minutes(1)))
    func aNetworkNamedAfterTheTapIsRemembered() async {
        defer { device.cleanUp() }
        device.network = nil
        let monitor = device.launch(.linkHub)
        monitor.signIn(password: device.password)
        #expect(await until { monitor.latest != nil })
        device.network = "home"
        #expect(await device.polls())
        #expect(await until { device.remembered == ["home"] })
    }

    /// One router can have two networks (2.4 and 5 GHz), so a tap adds one; where no router
    /// answered, it adds nothing.
    @Test(.timeLimit(.minutes(1)))
    func aTapAddsTheNetworkTheRouterAnsweredOn() async {
        defer { device.cleanUp() }
        let router = device.router
        let monitor = device.launch(.linkHub)
        monitor.signIn(password: device.password)
        #expect(await until { monitor.latest != nil })

        device.network = "café"
        #expect(await until { monitor.error == .otherNetwork })
        router.isThere = false
        monitor.signInHere()
        #expect(await until { if case .unreachable = monitor.error { true } else { false } })
        router.isThere = true
        #expect(device.remembered == ["home"])

        device.network = "home 5 GHz"
        #expect(await until { monitor.error == .otherNetwork })
        monitor.signInHere()
        #expect(await until { device.remembered == ["home", "home 5 GHz"] })
        device.network = "home"
        #expect(await device.polls())
        #expect(monitor.error == nil)
    }

    /// Signing out ends the router's session, then forgets where that was. Elsewhere there
    /// is no session of ours to end.
    @Test(.timeLimit(.minutes(1)), arguments: [RouterModel.linkHub, .huawei], ["home", "neighbor"])
    func signingOutForgetsTheNetwork(model: RouterModel, network: String) async {
        defer { device.cleanUp() }
        let router = device.router
        let monitor = device.launch(model)
        monitor.signIn(password: device.password)
        #expect(await until { device.remembered == ["home"] })
        if network != "home" {
            device.network = network
            #expect(await until { monitor.error == .otherNetwork })
        }
        let sent = router.requests.count, checks = device.checks
        monitor.signOut()
        #expect(monitor.needsSignIn && device.remembered == nil)
        #expect(await until { device.checks > checks })
        if network == "home" {
            #expect(await until { router.requests.last?.lowercased().contains("logout") == true })
        } else {
            await device.settle()
            #expect(router.requests.count == sent)
        }
    }

    /// The password typed at another place is that place's: it isn't home's any more.
    @Test(.timeLimit(.minutes(1)))
    func signingInAnewStartsWithThisNetworkAlone() async {
        defer { device.cleanUp() }
        let router = device.router
        let monitor = device.launch(.linkHub)
        monitor.signIn(password: device.password)
        #expect(await until { device.remembered == ["home"] })
        device.network = "office"
        #expect(await until { monitor.error == .otherNetwork })
        let sent = router.requests.count
        monitor.signIn(password: device.password)
        #expect(await until { device.remembered == ["office"] })
        #expect(!router.requests.dropFirst(sent).contains { $0.contains("Logout") })
        device.network = "home"
        #expect(await until { monitor.error == .otherNetwork })
    }
}

// MARK: The route table's answer

struct RouteReplyTests {
    private let mac: [UInt8] = [0x84, 0x1b, 0x5e, 0x01, 0x02, 0x03]

    @Test func readsTheHardwareAddress() {
        #expect(NetworkIdentity.hop(in: reply(gateway: link(mac))) == .hardware("841b5e010203"))
    }

    @Test func readsTheGatewayOnTheWay() {
        let gateway: [UInt8] = [16, UInt8(AF_INET), 0, 0, 192, 168, 1, 1] + [UInt8](repeating: 0, count: 8)
        #expect(NetworkIdentity.hop(in: reply(gateway: gateway)) == .gateway(in_addr(s_addr: inet_addr("192.168.1.1"))))
    }

    /// What macOS writes in place of an address it hides is the same on every network, and
    /// so is an address not resolved yet: taken as an identity, all networks would be one.
    @Test(arguments: [[2, 0, 0, 0, 0, 0], [0, 0, 0, 0, 0, 0], []] as [[UInt8]])
    func aHiddenAddressIsNoIdentity(address: [UInt8]) {
        #expect(NetworkIdentity.hop(in: reply(gateway: link(address))) == nil)
    }

    @Test func anythingButAWholeReplyIsNothing() {
        let whole = reply(gateway: link(mac))
        for length in 0 ..< whole.count - 6 {
            #expect(NetworkIdentity.hop(in: Array(whole.prefix(length))) == nil)
        }
        #expect(NetworkIdentity.hop(in: reply(gateway: link(mac), errno: ESRCH)) == nil)
        #expect(NetworkIdentity.hop(in: [UInt8](repeating: 0xff, count: 200)) == nil)
    }

    /// This Mac itself is behind no gateway.
    @Test func loopbackHasNoIdentity() async {
        #expect(await NetworkIdentity.current(host: "127.0.0.1:8080") == nil)
        #expect(await NetworkIdentity.current(host: "not an address") == nil)
    }

    private func reply(gateway: [UInt8], errno: Int32 = 0) -> [UInt8] {
        var header = rt_msghdr()
        header.rtm_addrs = RTA_DST | RTA_GATEWAY
        header.rtm_errno = errno
        let destination: [UInt8] = [16, UInt8(AF_INET), 0, 0, 192, 168, 8, 1] + [UInt8](repeating: 0, count: 8)
        return withUnsafeBytes(of: header, Array.init) + destination + gateway
    }

    /// sockaddr_dl on en0.
    private func link(_ address: [UInt8]) -> [UInt8] {
        [20, UInt8(AF_LINK), 11, 0, 6, 3, UInt8(address.count), 0] + Array("en0".utf8) + address + [UInt8](repeating: 0, count: 9 - address.count)
    }
}

// MARK: Fakes

/// One Mac or iPhone, over its launches: what it stored, the network it's on, and the
/// router's address, answered by a `FakeRouter`.
@MainActor
private final class Device {
    let password = "harmless-Test-Pass-42"
    let router: FakeRouter
    var network: String? = "home"
    var now = ContinuousClock.now
    /// How often the app asked which network it's on, once before each request.
    private(set) var checks = 0
    private var launches = 0
    private static var devices = 0
    private let name: String
    private let defaults: UserDefaults
    private let keychain: CellularKeychain

    init() {
        // Numbered, so every run uses the same few: macOS keeps an emptied suite's file.
        Self.devices += 1
        name = "RouterNetworkTests-\(Self.devices)"
        defaults = UserDefaults(suiteName: name)!
        keychain = CellularKeychain(service: name)
        router = FakeRouter(host: "\(name.lowercased()).test")
        cleanUp()
    }

    var remembered: [String]? { defaults.stringArray(forKey: CellularMonitor.Keys.networks) }

    func launch(_ model: RouterModel) -> CellularMonitor {
        launches += 1
        let launch = launches
        defaults.set(model.rawValue, forKey: CellularMonitor.Keys.model)
        defaults.set(router.host, forKey: CellularMonitor.Keys.host)
        return CellularMonitor(
            defaults: defaults, keychain: keychain, session: FakeRouter.session, interval: .milliseconds(10),
            identify: { _ in
                // An app that has quit gets no further than this.
                while launch != self.launches { try? await Task.sleep(for: .seconds(3600)) }
                self.checks += 1
                return self.network
            },
            now: { self.now }
        )
    }

    /// Quits the app, still signed in, and says how many requests it had sent.
    @discardableResult
    func quit() async -> Int {
        launches += 1
        await settle()
        return router.requests.count
    }

    func signedInBeforeTheUpdate(_ model: RouterModel) {
        keychain.setPassword(password)
        defaults.set(true, forKey: CellularMonitor.Keys.enabled)
    }

    /// Lets the app come to a few more requests it might send.
    func polls() async -> Bool {
        let start = checks
        return await until { self.checks >= start + 10 }
    }

    /// Lets a request on its way arrive.
    func settle() async {
        try? await Task.sleep(for: .milliseconds(200))
    }

    func cleanUp() {
        launches += 1
        keychain.deletePassword()
        defaults.removePersistentDomain(forName: name)
    }
}

/// What answers at the router's address: enough of all three makes to sign in and read,
/// with any password.
private struct FakeRouter {
    let host: String

    static let session: URLSession = {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [Answering.self]
        return URLSession(configuration: configuration)
    }()

    private static let states = Mutex<[String: State]>([:])

    private struct State {
        /// Path, query and body.
        var requests: [String] = []
        var isSignedIn = false
        var isThere = true
    }

    private var state: State { Self.states.withLock { $0[host] ?? State() } }
    var requests: [String] { state.requests }
    /// Requests with the password in them, whichever way the make encodes it.
    var passwords: Int { requests.count { $0.contains("\"Login\"") || $0.contains("user/login") || $0.contains("goformId=LOGIN") } }

    var isThere: Bool {
        get { state.isThere }
        nonmutating set { Self.states.withLock { $0[host, default: State()].isThere = newValue } }
    }

    /// Another device at the same address has no session of ours, and asks for a sign-in.
    func endSessions() {
        Self.states.withLock { $0[host, default: State()].isSignedIn = false }
    }

    private static func answer(_ host: String, _ request: String) -> String? {
        states.withLock { states in
            var state = states[host] ?? State()
            defer { states[host] = state }
            state.requests.append(request)
            guard state.isThere else { return nil }
            switch request {
            case let r where r.contains("api=Login"), let r where r.contains("goformId=LOGIN"), let r where r.contains("user/login"):
                state.isSignedIn = true
                return r.contains("api=") ? #"{"result":{"token":"77"}}"# : r.contains("goform") ? #"{"result":"0"}"# : "<response>OK</response>"
            case let r where r.lowercased().contains("logout"):
                state.isSignedIn = false
                return r.contains("api=") ? #"{"result":{}}"# : "<response>OK</response>"
            case let r where r.contains("jrd/webapi"):
                return state.isSignedIn ? #"{"result":{"NetworkType":8,"RSRP":"-95","SINR":"10","DlBytes":1,"UlBytes":1}}"# : #"{"error":{"code":"-32699","message":"signed out"}}"#
            case let r where r.contains("goform"):
                return r.contains("cmd=LD") ? #"{"LD":""}"# : #"{"loginfo":"\#(state.isSignedIn ? "ok" : "")","network_type":"LTE","lte_rsrp":"-95"}"#
            case let r where r.contains("state-login"):
                return "<response><State>-1</State><password_type>0</password_type></response>"
            case let r where r.contains("api/webserver"):
                return "<response><token>t</token></response>"
            case let r where r.contains("api/"):
                return state.isSignedIn ? "<response><rsrp>-95dBm</rsrp><CurrentNetworkType>19</CurrentNetworkType></response>" : "<error><code>125002</code></error>"
            default:
                return "<html></html>"
            }
        }
    }

    private final class Answering: URLProtocol, @unchecked Sendable {
        override class func canInit(with request: URLRequest) -> Bool { true }
        override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
        override func stopLoading() {}

        override func startLoading() {
            let url = request.url!
            guard let answer = FakeRouter.answer(url.host()!, "\(url.path())?\(url.query() ?? "") \(body())") else {
                client?.urlProtocol(self, didFailWithError: URLError(.cannotConnectToHost))
                return
            }
            client?.urlProtocol(self, didReceive: HTTPURLResponse(url: url, statusCode: 200, httpVersion: nil, headerFields: nil)!, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data(answer.utf8))
            client?.urlProtocolDidFinishLoading(self)
        }

        private func body() -> String {
            guard let stream = request.httpBodyStream else { return "" }
            stream.open()
            defer { stream.close() }
            var data = Data(), buffer = [UInt8](repeating: 0, count: 4096)
            while case let count = stream.read(&buffer, maxLength: buffer.count), count > 0 { data.append(contentsOf: buffer[..<count]) }
            return String(decoding: data, as: UTF8.self)
        }
    }
}

@MainActor
private func until(_ condition: () -> Bool) async -> Bool {
    for _ in 0 ..< 300 {
        if condition() { return true }
        try? await Task.sleep(for: .milliseconds(10))
    }
    return condition()
}
