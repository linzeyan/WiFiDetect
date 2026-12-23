import Foundation

enum Load {
    static let local = localAddresses().filter { $0.isV4 && $0.scope == .privateNetwork }.sorted().first ?? IPAddress("10.0.0.2")!

    static func remote(_ i: Int) -> IPAddress { .v4(0x0800_0000 &+ UInt32(truncatingIfNeeded: i &* 7919)) }

    static let owners: [SocketOwner] = (1024 ..< 61024).map {
        SocketOwner(proto: PacketParser.tcp, localPort: UInt16($0), pid: Int32(100 + $0 % 60), name: "Program \($0 % 60)", path: "/Applications/Program \($0 % 60).app")
    }

    static func packet(_ flow: Int, _ n: Int, time: Double) -> PacketSummary {
        var packet = PacketSummary(time: time, length: n % 3 == 0 ? 90 : 1460)
        let (port, far) = (UInt16(1024 + flow % 60000), remote(flow / 3))
        packet.proto = PacketParser.tcp
        if n % 3 == 0 {
            (packet.source, packet.destination, packet.sourcePort, packet.destinationPort) = (local, far, port, 443)
        } else {
            (packet.source, packet.destination, packet.sourcePort, packet.destinationPort) = (far, local, 443, port)
        }
        packet.tcpFlags = PacketParser.ack
        return packet
    }

    static func dnsAnswer(_ i: Int, time: Double) -> PacketSummary {
        guard case .v4(let address) = remote(i) else { fatalError() }
        var bytes: [UInt8] = [0, 1, 0x81, 0x80, 0, 1, 0, 1, 0, 0, 0, 0]
        for label in ["edge\(i)", "cdn\(i % 40)", "example", "com"] { bytes += [UInt8(label.utf8.count)] + Array(label.utf8) }
        bytes += [0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4] + withUnsafeBytes(of: address.bigEndian, Array.init)
        var packet = PacketSummary(time: time, length: bytes.count + 42)
        packet.proto = PacketParser.udp
        (packet.source, packet.destination, packet.sourcePort, packet.destinationPort) = (IPAddress("1.1.1.1"), local, 53, 53000)
        packet.dns = Data(bytes)
        return packet
    }

    static func encode(_ packets: [PacketSummary]) -> Data {
        CaptureBatch(capture: 1, packets: packets, dropped: 0).encoded()
    }

    static func json(bytes: Int, seed: Int = 0) -> Data {
        var text = "{\"items\":["
        var i = seed
        while text.utf8.count < bytes - 120 {
            text += "{\"id\":\(i),\"name\":\"Item \(i)\",\"url\":\"https://api.example.com/v1/items/\(i)\",\"tags\":[\"a\",\"b\"],\"price\":\(i % 997)},"
            i += 1
        }
        return Data((text + "{\"id\":-1}]}").utf8)
    }

    static func gzip(_ data: Data) -> Data {
        let deflated = try! (data as NSData).compressed(using: .zlib) as Data
        return Data([0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3]) + deflated + Data(count: 8)
    }

    static let headers: [(name: String, value: String)] = [
        ("content-type", "application/json; charset=utf-8"), ("cache-control", "no-store, max-age=0"), ("server", "example"),
        ("etag", "\"5f3a-91b2c3d4e5f6\""), ("vary", "Accept-Encoding, Origin"), ("x-request-id", "0b9f7f0e-6f7b-4c4a-9a53-0a2f1c7f1f10"),
        ("strict-transport-security", "max-age=63072000"), ("date", "Wed, 23 Dec 2026 00:00:00 GMT"),
    ]

    @discardableResult
    static func request(_ log: ProxyLog, _ n: Int, body: Data, gzipped: Bool = false) -> Int {
        let host = "api\(n % 50).example.com"
        let id = log.begin(kind: .https, method: n % 5 == 0 ? "POST" : "GET", url: "https://\(host)/v1/items/\(n)?page=\(n % 9)", host: host)
        log.update(id) { flow in
            flow.request.headers = [("host", host), ("user-agent", "Stress/1.0"), ("accept", "*/*"), ("accept-encoding", "gzip, br")]
        }
        log.update(id) { flow in
            flow.status = n % 40 == 0 ? 404 : 200
            flow.reason = "OK"
            flow.response.headers = headers + (gzipped ? [("content-encoding", "gzip")] : [])
            flow.responded = .now
        }
        log.update(id) { flow in
            flow.response.append(body)
            flow.finished = .now
        }
        return id
    }

    static func capture(to url: URL, packets: Int, flows: Int) throws {
        FileManager.default.createFile(atPath: url.path, contents: nil)
        let handle = try FileHandle(forWritingTo: url)
        defer { try? handle.close() }
        func little(_ values: UInt32...) -> [UInt8] { values.flatMap { withUnsafeBytes(of: $0.littleEndian, Array.init) } }
        func big(_ address: IPAddress) -> [UInt8] { address.bytes }
        var data = Data(little(0xa1b2_c3d4, 0x0004_0002, 0, 0, 65535, 1))
        let start = UInt32(Date.now.timeIntervalSince1970) - 3600
        for n in 0 ..< packets {
            let packet = packet(n % flows, n / flows, time: 0)
            let length = packet.length
            let caught = min(length, 90)
            data.append(contentsOf: little(start + UInt32(n / (packets / 3000 + 1)), UInt32(n % 1_000_000), UInt32(caught), UInt32(length)))
            var frame = [UInt8](repeating: 0, count: caught)
            (frame[12], frame[13], frame[14], frame[23], frame[46], frame[47]) = (0x08, 0, 0x45, 6, 0x50, 0x10)
            frame.replaceSubrange(26 ..< 30, with: big(packet.source!))
            frame.replaceSubrange(30 ..< 34, with: big(packet.destination!))
            frame.replaceSubrange(34 ..< 38, with: [UInt8(packet.sourcePort >> 8), UInt8(packet.sourcePort & 255), UInt8(packet.destinationPort >> 8), UInt8(packet.destinationPort & 255)])
            data.append(contentsOf: frame)
            if data.count > 8 << 20 {
                try handle.write(contentsOf: data)
                data.removeAll(keepingCapacity: true)
            }
        }
        try handle.write(contentsOf: data)
    }

    static func routerDatagram(_ n: Int, records: Int, distinct: Int) -> [UInt8] {
        func big16(_ value: Int) -> [UInt8] { [UInt8(value >> 8 & 255), UInt8(value & 255)] }
        func big32(_ value: Int) -> [UInt8] { big16(value >> 16) + big16(value & 0xffff) }
        let fields = [(8, 4), (12, 4), (7, 2), (11, 2), (4, 1), (1, 4), (2, 4)]
        let template = big16(256) + big16(fields.count) + fields.flatMap { big16($0.0) + big16($0.1) }
        var body: [UInt8] = []
        for r in 0 ..< records {
            let flow = (n * records + r) % distinct
            body += big32(0xc0a8_0000 + flow % 200) + remote(flow).bytes + big16(1024 + flow % 60000) + big16(443) + [6] + big32(1400) + big32(3)
        }
        let sets = big16(2) + big16(template.count + 4) + template + big16(256) + big16(body.count + 4) + body
        return big16(10) + big16(sets.count + 16) + big32(Int(Date.now.timeIntervalSince1970)) + big32(n) + big32(1) + sets
    }
}
