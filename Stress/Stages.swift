import AppKit
import CryptoKit
import NIOCore
import NIOHTTP1
import NIOPosix
import NIOSSL
import SwiftUI
import X509

@MainActor
enum Stages {
    private static let stage = Stage.shared
    private static var probe: Probe!

    static func run() async {
        let arguments = ProcessInfo.processInfo.arguments
        guard let index = arguments.firstIndex(of: "--stage"), let file = arguments.firstIndex(of: "--out") else { return NSApp.terminate(nil) }
        let name = arguments[index + 1]
        let path = arguments[file + 1]
        FileManager.default.createFile(atPath: path, contents: nil)
        let output = FileHandle(forWritingAtPath: path)!
        probe = Probe(stage: name, output: output)
        try? await Task.sleep(for: .seconds(2))
        switch name {
        case "idle": await idle()
        case "look": await look()
        case "signal": await signal()
        case "radios": await radios()
        case "companion": await companion()
        case "traffic": await traffic()
        case "connections": await connections(flows: 10_000)
        case "connections50k": await connections(flows: 50_000)
        case "capture": await capture()
        case "routerflows": await routerFlows()
        case "requests": await requests()
        case "inspector": await inspector()
        case "websocket": await webSocket()
        case "bodies": await bodies()
        case "scripts": await scripts()
        case "proxy": await proxy()
        default: output.write(Data("unknown stage \(name)\n".utf8))
        }
        try? FileManager.default.removeItem(at: stage.directory)
        output.write(Data("DONE\n".utf8))
        exit(0)
    }

    // MARK: Driving the window

    private static func find<T: NSView>(_ type: T.Type, in view: NSView? = nil) -> [T] {
        guard let root = view ?? NSApp.windows.first(where: { $0.title != "" && $0.contentView != nil && $0.isVisible })?.contentView?.superview else { return [] }
        return ((root as? T).map { [$0] } ?? []) + root.subviews.flatMap { find(type, in: $0) }
    }

    private static var table: NSTableView? {
        find(NSTableView.self).max { $0.tableColumns.count < $1.tableColumns.count }
    }

    private static func show(_ page: StressPage) async {
        stage.page = page
        try? await Task.sleep(for: .seconds(1.5))
    }

    private static func pause(_ milliseconds: Int) async {
        try? await Task.sleep(for: .milliseconds(milliseconds))
    }

    private static func choose(_ segment: Int, of count: Int) -> Bool {
        guard let control = find(NSSegmentedControl.self).last(where: { $0.segmentCount == count }) else { return false }
        control.selectedSegment = segment
        return control.sendAction(control.action, to: control.target)
    }

    private static func scroll() async -> [String: Double] {
        guard let table else { return ["missing_table": 1] }
        for step in 1 ... 60 {
            table.scrollRowToVisible(min(step * 25, table.numberOfRows - 1))
            await pause(30)
        }
        table.scrollRowToVisible(0)
        return ["rows": Double(table.numberOfRows)]
    }

    private static func sort(_ title: String) async -> [String: Double] {
        guard let table, let column = table.tableColumns.first(where: { $0.title == title }), let descriptor = column.sortDescriptorPrototype else { return ["missing_column": 1] }
        table.sortDescriptors = [descriptor]
        await pause(1000)
        table.sortDescriptors = [descriptor.reversedSortDescriptor as! NSSortDescriptor]
        await pause(1000)
        return [:]
    }

    private static func search(_ text: String) async -> [String: Double] {
        guard let field = find(NSSearchField.self).first else { return ["missing_search": 1] }
        field.window?.makeFirstResponder(field)
        for end in text.indices {
            field.currentEditor()?.insertText(String(text[end]))
            await pause(150)
        }
        await pause(600)
        let rows = Double(table?.numberOfRows ?? -1)
        field.currentEditor()?.selectAll(nil)
        field.currentEditor()?.insertText("")
        await pause(600)
        return ["rows_found": rows]
    }

    // MARK: Wi-Fi

    private static func week(hz: Double) -> [WiFiSample] {
        let end = Date.now.addingTimeInterval(-10)
        let count = Int(7 * 86400 * hz) - 600
        return (0 ..< count).map { i in
            let t = Double(i) / hz
            return WiFiSample(date: end.addingTimeInterval(t - Double(count) / hz), rssi: -55 + Int(12 * sin(t / 900)) - i % 5, noise: -93 + i % 3)
        }
    }

    private static func publish(hz: Double, seconds: Double) async {
        for i in 0 ..< Int(hz * seconds) {
            stage.monitor.publish(WiFiSample(date: .now, rssi: -55 - i % 7, noise: -92 - i % 3), nil)
            await pause(Int(1000 / hz))
        }
    }

    /// Not measured: for a person to look at and click on. Rows that trade places every
    /// second for a minute, then a body as JSON, then one no longer kept.
    private static func look() async {
        await show(.connections)
        for tick in 0 ..< 60 {
            let now = Date.now.timeIntervalSince1970
            stage.traffic.helper.receiver.didCapture(Load.encode((0 ..< 12).map { Load.packet(($0 * 7 + tick * 5) % 12, 1, time: now + Double($0) / 1000) }))
            await pause(1000)
        }
        guard let log = stage.proxy.server?.log else { return }
        await show(.requests)
        Load.request(log, 1, body: Load.gzip(Load.json(bytes: 9 << 20)), gzipped: true)
        Load.request(log, 2, body: Load.json(bytes: 2000))
        await pause(1500)
        await select(0)
        _ = choose(1, of: 3)
        await pause(20_000)
        for n in 0 ..< 60 { Load.request(log, 100 + n, body: Data(count: 10 << 20)) }
        await pause(20_000)
    }

    private static func idle() async {
        stage.monitor.start(hz: 2)
        await show(.signal)
        await probe.phase("signal page, real polling 2 Hz", seconds: 20)
        await show(.connections)
        await probe.phase("connections page, no traffic", seconds: 15)
        await show(.requests)
        await probe.phase("requests page, no traffic", seconds: 15)
        NSApp.windows.first { $0.isVisible }?.close()
        await probe.phase("window closed", seconds: 20)
    }

    private static func signal() async {
        await probe.phase("write a week at 4 Hz") {
            let samples = await Task.detached { await week(hz: 4) }.value
            let store = SampleStore(directory: stage.directory)
            store.append(samples)
            _ = await store.readings(from: .now, through: .now)
            return ["samples": Double(samples.count)]
        }
        await probe.phase("restore the week") {
            await stage.monitor.restore()
            return ["kept": Double(stage.monitor.history.samples.count)]
        }
        await probe.phase("after restore", seconds: 3)
        await show(.signal)
        for (index, window) in TimeWindow.allCases.enumerated() {
            let chosen = choose(index, of: TimeWindow.allCases.count)
            await pause(500)
            await probe.phase("chart \(Int(window.rawValue)) s at 4 Hz") {
                await publish(hz: 4, seconds: 8)
                return ["chosen": chosen ? 1 : 0]
            }
        }
        await probe.phase("export the week as CSV") {
            let url = stage.directory.appending(path: "week.csv")
            try await stage.monitor.exportCSV(window: TimeWindow.sevenDays.rawValue, to: url)
            return ["mb_file": Double(try FileManager.default.attributesOfItem(atPath: url.path)[.size] as! Int) / 1_048_576]
        }
        await show(.menuBar)
        await probe.phase("menu bar panel at 4 Hz") {
            await publish(hz: 4, seconds: 8)
            return [:]
        }
    }

    private static func radios() async {
        await show(.bluetooth)
        func hear(_ seconds: Double) async {
            for tick in 0 ..< Int(seconds * 50) {
                for k in 0 ..< 30 {
                    let device = (tick * 30 + k) % 300
                    stage.bluetooth.record(id: "device-\(device)", kind: .lowEnergy, name: device % 3 == 0 ? nil : "Device \(device)", rssi: -50 - (device + tick) % 40)
                }
                await pause(20)
            }
        }
        await probe.phase("300 devices, 1500 advertisements/s, first 20 s") { await hear(20); return ["devices": Double(stage.bluetooth.devices.count)] }
        await probe.phase("after a minute of readings") { await hear(60); return [:] }
        await probe.phase("same, 10 s more") { await hear(10); return [:] }
        let start = Date.now.addingTimeInterval(-3600)
        stage.cellular = (0 ..< 720).map { CellularReading(date: start.addingTimeInterval(Double($0) * 5), rsrp: -95 - $0 % 9, rsrq: -10 - $0 % 4, sinr: 12 + $0 % 7, rssi: -65) }
        await show(.cellular)
        await probe.phase("router 4G chart, an hour, a reading a second") {
            for i in 0 ..< 10 {
                stage.cellular.append(CellularReading(date: .now, rsrp: -95 - i, rsrq: -10, sinr: 12, rssi: -65))
                await pause(1000)
            }
            return [:]
        }
    }

    private static func companion() async {
        let now = Date.now
        for i in 0 ..< 14_400 {
            stage.monitor.publish(WiFiSample(date: now.addingTimeInterval(Double(i - 14_400) / 4), rssi: -55 - i % 9, noise: -92), nil)
        }
        let server = CompanionServer(monitor: stage.monitor)
        guard let port = try? await server.start(advertise: false) else { return }
        await probe.phase("8 iPhones connect, an hour of history each", seconds: 5) {
            for _ in 0 ..< 8 { Phone.connect(port: Int(port.rawValue)) }
            return [:]
        }
        await probe.phase("4 Hz to 8 iPhones") {
            await publish(hz: 4, seconds: 10)
            return ["clients": Double(server.clients.count), "mb_received": Double(Phone.received.withLock { $0 }) / 1_048_576]
        }
        server.stop()
    }

    // MARK: Traffic

    private static func batches(perSecond: Int, flows: Int, seconds: Int) async -> (data: [Data], start: Date, encode: Double) {
        let count = perSecond / 4
        @Sendable nonisolated func make(_ tick: Int, _ start: Double) -> Data {
            Load.encode((0 ..< count).map { Load.packet((tick * count + $0) % flows, tick * count + $0, time: start + Double(tick) / 4 + Double($0) / Double(count) / 4) })
        }
        let clock = ContinuousClock()
        let one = clock.measure { _ = make(0, 0) }
        let start = Date.now.addingTimeInterval((one / .seconds(1)) * Double(seconds * 4) + 1)
        let data = await Task.detached { (0 ..< seconds * 4).map { make($0, start.timeIntervalSince1970) } }.value
        return (data, start, one / .milliseconds(1))
    }

    private static func deliver(_ batches: [Data], from start: Date) async -> [String: Double] {
        let receiver = stage.traffic.helper.receiver
        nonisolated(unsafe) let sink = receiver
        let busy = await Task.detached {
            var busy = Duration.zero
            for (tick, batch) in batches.enumerated() {
                let due = start.addingTimeInterval(Double(tick + 1) / 4).timeIntervalSinceNow
                if due > 0 { try? await Task.sleep(for: .seconds(due)) }
                busy += ContinuousClock().measure { sink.didCapture(batch) }
            }
            return busy
        }.value
        return ["ms_per_batch": busy / .milliseconds(1) / Double(batches.count), "flows": Double(stage.traffic.flows.count)]
    }

    private static func fill(flows: Int, named: Bool = true) async {
        let now = Date.now.timeIntervalSince1970
        let receiver = stage.traffic.helper.receiver
        if named {
            for chunk in stride(from: 0, to: flows / 3 + 1, by: 5000) {
                receiver.didCapture(Load.encode((chunk ..< min(chunk + 5000, flows / 3 + 1)).map { Load.dnsAnswer($0, time: now) }))
            }
        }
        for chunk in stride(from: 0, to: flows, by: 5000) {
            receiver.didCapture(Load.encode((chunk ..< min(chunk + 5000, flows)).map { Load.packet($0, $0, time: now) }))
        }
        try? await Task.sleep(for: .seconds(3))
    }

    private static func traffic() async {
        stage.page = .traffic
        await probe.phase("10,000 connections arrive") { await fill(flows: 10_000); return ["flows": Double(stage.traffic.flows.count)] }
        await probe.phase("idle after them", seconds: 10)
        let live = await batches(perSecond: 20_000, flows: 10_000, seconds: 10)
        await probe.phase("overview, 20,000 packets/s") { await deliver(live.data, from: live.start).merging(["encode_ms": live.encode]) { $1 } }
        _ = choose(3, of: TimeWindow.allCases.count)
        let hour = await batches(perSecond: 20_000, flows: 10_000, seconds: 10)
        await probe.phase("overview, 1 hour window") { await deliver(hour.data, from: hour.start) }
        await show(.blank)
        let hidden = await batches(perSecond: 20_000, flows: 10_000, seconds: 10)
        await probe.phase("no traffic page showing") { await deliver(hidden.data, from: hidden.start) }
    }

    private static func connections(flows: Int) async {
        stage.page = .connections
        await probe.phase("\(flows) connections arrive") { await fill(flows: flows); return ["flows": Double(stage.traffic.flows.count)] }
        await probe.phase("idle", seconds: 8)
        let live = await batches(perSecond: 20_000, flows: flows, seconds: 10)
        await probe.phase("20,000 packets/s") { await deliver(live.data, from: live.start) }
        await probe.phase("scroll") { await scroll() }
        await probe.phase("sort by Domain") { await sort("Domain") }
        await probe.phase("sort by Program") { await sort("Program") }
        await probe.phase("search edge12") { await search("edge12") }
        await probe.phase("blacklist of 5,000 lines", seconds: 4) {
            stage.watchlist.blacklistText = (0 ..< 5000).map { "198.\(18 + $0 / 65536).\($0 / 256 % 256).\($0 % 256)" }.joined(separator: "\n")
            return [:]
        }
        let listed = await batches(perSecond: 20_000, flows: flows, seconds: 5)
        await probe.phase("20,000 packets/s with the blacklist") { await deliver(listed.data, from: listed.start) }
        stage.watchlist.blacklistText = ""
        guard flows == 10_000 else { return }
        await probe.phase("3,000 addresses without a name", seconds: 25) {
            let now = Date.now.timeIntervalSince1970
            let packets = (0 ..< 3000).map { Load.packet(300_000 + $0 * 3, 1, time: now) }
            stage.traffic.helper.receiver.didCapture(Load.encode(packets))
            return [:]
        }
        await probe.phase("after the names", seconds: 5) { ["names": Double(stage.traffic.reverseNames.count)] }
    }

    private static func capture() async {
        let url = stage.directory.appendingPathExtension("pcap")
        await probe.phase("write the file") {
            try await Task.detached { try Load.capture(to: url, packets: 3_000_000, flows: 200_000) }.value
            return [:]
        }
        for (name, page) in [("overview", StressPage.traffic), ("connections", .connections)] {
            await show(page)
            await probe.phase("open 3,000,000 packets, 200,000 connections: \(name)") {
                await stage.traffic.open(url)
                while stage.traffic.file?.progress != nil { await pause(50) }
                return ["flows": Double(stage.traffic.flows.count), "packets": Double(stage.traffic.file?.packets ?? 0)]
            }
            await probe.phase("file open, idle: \(name)", seconds: 5)
            await stage.traffic.backToLive()
        }
        try? FileManager.default.removeItem(at: url)
    }

    private static func routerFlows() async {
        await show(.routerFlows)
        let table = stage.routerFlows.collector
        func send(_ count: Int, _ offset: Int) {
            for n in 0 ..< count {
                let datagram = Load.routerDatagram(offset + n, records: 30, distinct: 9_990)
                table.table.withLock { $0.receive(datagram, from: IPAddress("192.168.1.1")!, at: .now) }
            }
        }
        await probe.phase("9,990 flows arrive", seconds: 3) { send(333, 0); return [:] }
        await probe.phase("idle", seconds: 5)
        await probe.phase("3,000 records/s") {
            for tick in 0 ..< 100 { send(10, tick * 10); await pause(100) }
            return ["flows": Double(stage.routerFlows.flows.count)]
        }
        await probe.phase("scroll") { await scroll() }
        await probe.phase("search 443") { await search("443") }
        await probe.phase("a scan: 60,000 new flows", seconds: 3) {
            await Task.detached {
                for n in 0 ..< 2000 {
                    let datagram = await Load.routerDatagram(n, records: 30, distinct: 60_000)
                    table.table.withLock { $0.receive(datagram, from: IPAddress("192.168.1.1")!, at: .now) }
                }
            }.value
            return ["flows": Double(stage.routerFlows.flows.count)]
        }
    }

    // MARK: Proxy

    private static func requests() async {
        guard let log = stage.proxy.server?.log else { return }
        stage.page = .requests
        let body = Load.json(bytes: 2000)
        await probe.phase("10,000 requests arrive", seconds: 4) {
            for n in 0 ..< 10_000 { Load.request(log, n, body: body) }
            return [:]
        }
        await probe.phase("idle", seconds: 8)
        func live(_ seconds: Double) async {
            for n in 0 ..< Int(seconds * 50) { Load.request(log, 20_000 + n, body: body); await pause(20) }
        }
        await probe.phase("50 requests/s at the limit") { await live(10); return ["rows": Double(table?.numberOfRows ?? -1)] }
        await probe.phase("scroll") { await scroll() }
        await probe.phase("sort by Host") { await sort("Host") }
        await probe.phase("search api12") { await search("api12") }
        await show(.blank)
        await probe.phase("50 requests/s, another page showing") { await live(10); return [:] }
        await probe.phase("export HAR") { ["mb_file": Double(try HAR(stage.proxy.flows).encoded().count) / 1_048_576] }
    }

    private static func select(_ row: Int) async {
        table?.selectRowIndexes([row], byExtendingSelection: false)
        await pause(1500)
    }

    private static func inspector() async {
        guard let log = stage.proxy.server?.log else { return }
        stage.page = .requests
        let small = Load.json(bytes: 2000), large = Load.json(bytes: 9 << 20)
        Load.request(log, 1, body: small)
        Load.request(log, 2, body: Load.gzip(large), gzipped: true)
        let held = Load.request(log, 3, body: Load.json(bytes: 2 << 20))
        await pause(2000)
        func live(_ seconds: Double) async {
            for n in 0 ..< Int(seconds * 10) { Load.request(log, 100 + n, body: small); await pause(100) }
        }
        await probe.phase("10 requests/s, small response selected") { await select(0); await live(6); return ["rows": Double(table?.numberOfRows ?? -1)] }
        await probe.phase("select a 9 MB gzip JSON response") { await select(1); return [:] }
        await probe.phase("10 requests/s, it stays selected") { await live(6); return [:] }
        await probe.phase("as JSON") {
            let chosen = choose(1, of: 3)
            await live(6)
            return ["chosen": chosen ? 1 : 0]
        }
        await probe.phase("as hex") { _ = choose(2, of: 3); await live(6); return [:] }
        log.update(held) { $0.paused = .response }
        await probe.phase("a 2 MB response held at a breakpoint", seconds: 4)
        await probe.phase("10 requests/s while it's held") { await live(6); return [:] }
        await probe.phase("type 20 characters into its body") {
            guard let view = find(NSTextView.self).max(by: { $0.string.count < $1.string.count }) else { return ["missing_editor": 1] }
            view.window?.makeFirstResponder(view)
            view.setSelectedRange(NSRange(location: 1, length: 0))
            for _ in 0 ..< 20 { view.insertText("x", replacementRange: view.selectedRange()); await pause(100) }
            return ["characters": Double(view.string.count)]
        }
    }

    private static func webSocket() async {
        guard let log = stage.proxy.server?.log else { return }
        stage.page = .requests
        let id = log.begin(kind: .https, method: "GET", url: "https://ws.example.com/socket", host: "ws.example.com")
        log.update(id) { $0.status = 101; $0.reason = "Switching Protocols"; $0.response.headers = Load.headers }
        let text = Load.json(bytes: 600)
        func frame(_ payload: Data) -> ByteBuffer { ByteBuffer(bytes: [0x81, 126, UInt8(payload.count >> 8), UInt8(payload.count & 255)] + payload) }
        let buffer = frame(text)
        await probe.phase("100,000 messages, not selected") {
            await Task.detached {
                var parser = WebSocketParser(fromClient: false)
                for _ in 0 ..< 100_000 {
                    let messages = parser.read(buffer)
                    log.update(id) { flow in messages.forEach { flow.record($0) } }
                }
            }.value
            return [:]
        }
        await pause(1000)
        await probe.phase("select it, Messages") {
            await select(0)
            let chosen = choose(2, of: 3)
            await pause(1000)
            return ["chosen": chosen ? 1 : 0, "kept": Double(stage.proxy.flows.first?.messages.count ?? -1)]
        }
        await probe.phase("100 messages/s, shown") {
            var parser = WebSocketParser(fromClient: false)
            for _ in 0 ..< 800 {
                let messages = parser.read(buffer)
                log.update(id) { flow in messages.forEach { flow.record($0) } }
                await pause(10)
            }
            return [:]
        }
        await probe.phase("idle, shown", seconds: 5)
    }

    private static func bodies() async {
        guard let log = stage.proxy.server?.log else { return }
        await show(.requests)
        let body = Load.json(bytes: 5 << 20)
        for round in 1 ... 6 {
            await probe.phase("\(round * 100) responses of 5 MB", seconds: 2) {
                await Task.detached {
                    for n in 0 ..< 100 {
                        let id = log.begin(kind: .https, method: "GET", url: "https://media.example.com/\(n)", host: "media.example.com")
                        for start in stride(from: 0, to: body.count, by: 65536) {
                            log.update(id) { $0.response.append(body[start ..< min(start + 65536, body.count)]) }
                        }
                        log.update(id) { $0.status = 200; $0.finished = .now }
                    }
                }.value
                return log.state.withLock { ["flows": Double($0.flows.count), "body_mb": Double(body.count) / 1e6, "kept_mb": Double($0.keptBytes) / 1e6] }
            }
        }
        stage.proxy.clear()
        await probe.phase("cleared", seconds: 3)
    }

    private static func scripts() async {
        guard let server = stage.proxy.server else { return }
        let source = "function onResponse(request, response) { const body = JSON.parse(response.body); body.items.pop(); response.body = JSON.stringify(body); return response }"
        for (name, bytes, count) in [("2 KB", 2000, 1000), ("1 MB", 1 << 20, 50)] {
            var flow = ProxyFlow(id: 1, kind: .https, started: .now, method: "GET", url: "https://api.example.com/v1/items", host: "api.example.com")
            flow.status = 200
            flow.response.headers = Load.headers
            flow.response.append(Load.json(bytes: bytes))
            let message = flow
            await probe.phase("\(count) scripts over \(name)") {
                let loop = MultiThreadedEventLoopGroup.singleton.any()
                for _ in 0 ..< count { _ = try await server.scripts.run(source, .response, message, path: "/v1/items", on: loop).get() }
                return [:]
            }
        }
        await probe.phase("50 rules matched against 10,000 URLs") {
            var policy = ProxyPolicy()
            policy.mapLocalRules = (0 ..< 50).map { MapLocalRule(pattern: "https://api\($0).example.org/v1/*", path: "/tmp/x") }
            let rules = policy
            return await Task.detached {
                var hits = 0
                for n in 0 ..< 10_000 where rules.localFile(for: "https://api\(n % 50).example.com/v1/items/\(n)") != nil { hits += 1 }
                return ["hits": Double(hits)]
            }.value
        }
    }

    private static func proxy() async {
        do {
            let key = Certificate.PrivateKey(P256.Signing.PrivateKey())
            let authority = try CertificateAuthority(certificate: try CertificateAuthority.makeRoot(key: key), key: key)
            let origin = try await Origins.start(tls: nil), secure = try await Origins.start(tls: try authority.serverContext(for: "127.0.0.1"))
            let server = try ProxyServer(upstreamRoots: .certificates([try NIOSSLCertificate(bytes: authority.der, format: .der)]))
            server.policy.withLock { $0.authority = authority; $0.decrypt = HostPatterns(["127.0.0.1"]) }
            let port = try await server.start(port: 0)
            func curl(_ arguments: [String]) async throws -> [String: Double] {
                let process = Process()
                process.executableURL = URL(filePath: "/usr/bin/curl")
                process.arguments = ["-sk", "-x", "http://127.0.0.1:\(port)", "--noproxy", "", "-o", "/dev/null", "-w", "%{http_code}\n"] + arguments
                let pipe = Pipe()
                process.standardOutput = pipe
                try process.run()
                let output = await Task.detached { pipe.fileHandleForReading.readDataToEndOfFile() }.value
                process.waitUntilExit()
                let codes = String(decoding: output, as: UTF8.self).split(separator: "\n")
                return ["ok": Double(codes.count { $0 == "200" }), "answers": Double(codes.count), "exit": Double(process.terminationStatus)]
            }
            let parallel = ["-Z", "--parallel-max", "32"]
            await probe.phase("4,000 HTTP requests, 32 at a time") { try await curl(parallel + ["http://127.0.0.1:\(origin)/small/[1-4000]"]) }
            await probe.phase("4,000 more, at 8,000 in the log") { try await curl(parallel + ["http://127.0.0.1:\(origin)/small/[1-4000]"]) }
            await probe.phase("4,000 more, past the limit of 10,000") { try await curl(parallel + ["http://127.0.0.1:\(origin)/small/[1-4000]"]) }
            await probe.phase("2 GB over HTTP") { try await curl(["http://127.0.0.1:\(origin)/large"]) }
            server.log.clear()
            await probe.phase("2,000 decrypted HTTPS requests, 32 at a time") { try await curl(parallel + ["--http1.1", "https://127.0.0.1:\(secure)/small/[1-2000]"]) }
            await probe.phase("2,000 decrypted HTTP/2 requests, 32 at a time") { try await curl(parallel + ["--http2", "https://127.0.0.1:\(secure)/small/[1-2000]"]) }
            await probe.phase("2 GB decrypted") { try await curl(["--http1.1", "https://127.0.0.1:\(secure)/large"]) }
            server.policy.withLock { $0.decrypt = HostPatterns([]) }
            await probe.phase("2 GB through a tunnel") { try await curl(["--http1.1", "https://127.0.0.1:\(secure)/large"]) }
            await probe.phase("after", seconds: 3) { ["flows": Double(server.log.state.withLock { $0.flows.count })] }
        } catch {
            await probe.phase("proxy setup failed: \(error)")
        }
    }
}
