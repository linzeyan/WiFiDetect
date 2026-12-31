import Foundation
#if os(macOS)
import Darwin
#else
import NetworkExtension
#endif

/// Tells the network a router is reached through from every other. Its address can't: the
/// same few private addresses are in use on millions of networks.
enum NetworkIdentity {
    /// Nil when it can't be told. Never asks for a permission.
    static func current(host: String) async -> String? {
        #if os(macOS)
        guard let name = URLComponents(string: "http://\(host)")?.host, let address = await address(of: name) else { return nil }
        return nextHop(to: address)
        #else
        await NEHotspotNetwork.fetchCurrent()?.ssid
        #endif
    }

    #if os(macOS)
    private static func address(of name: String) async -> in_addr? {
        await withCheckedContinuation { continuation in
            DispatchQueue.global(qos: .utility).async {
                var hints = addrinfo()
                hints.ai_family = AF_INET
                hints.ai_socktype = SOCK_STREAM
                var found: UnsafeMutablePointer<addrinfo>?
                defer { freeaddrinfo(found) }
                guard getaddrinfo(name, nil, &hints, &found) == 0, let address = found?.pointee.ai_addr else { return continuation.resume(returning: nil) }
                continuation.resume(returning: UnsafeRawPointer(address).loadUnaligned(as: sockaddr_in.self).sin_addr)
            }
        }
    }

    /// The hardware address of what packets to `address` are handed to: the router itself,
    /// or the gateway on the way to it.
    private static func nextHop(to address: in_addr) -> String? {
        switch route(to: address) {
        case .hardware(let address): address
        case .gateway(let gateway):
            if case .hardware(let address) = route(to: gateway) { address } else { nil }
        case nil: nil
        }
    }

    enum Hop: Equatable {
        case hardware(String)
        case gateway(in_addr)

        static func == (a: Self, b: Self) -> Bool {
            switch (a, b) {
            case (.hardware(let a), .hardware(let b)): a == b
            case (.gateway(let a), .gateway(let b)): a.s_addr == b.s_addr
            default: false
            }
        }
    }

    /// Asks the kernel, as `route get` does; nothing goes out on the network.
    private static func route(to address: in_addr) -> Hop? {
        let socket = Darwin.socket(PF_ROUTE, SOCK_RAW, AF_INET)
        guard socket >= 0 else { return nil }
        defer { close(socket) }
        var timeout = timeval(tv_sec: 1, tv_usec: 0)
        setsockopt(socket, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        let sequence = Int32.random(in: 1 ... .max)
        var header = rt_msghdr()
        var target = sockaddr_in()
        header.rtm_msglen = UInt16(MemoryLayout<rt_msghdr>.size + MemoryLayout<sockaddr_in>.size)
        header.rtm_version = UInt8(RTM_VERSION)
        header.rtm_type = UInt8(RTM_GET)
        header.rtm_addrs = RTA_DST
        header.rtm_seq = sequence
        target.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        target.sin_family = sa_family_t(AF_INET)
        target.sin_addr = address
        let request = withUnsafeBytes(of: header, Array.init) + withUnsafeBytes(of: target, Array.init)
        guard write(socket, request, request.count) == request.count else { return nil }
        // Every routing socket hears every change to the table; ours is the one with our number.
        var reply = [UInt8](repeating: 0, count: 2048)
        while true {
            let count = read(socket, &reply, reply.count)
            guard count >= MemoryLayout<rt_msghdr>.size else { return nil }
            let answer = reply.withUnsafeBytes { $0.loadUnaligned(as: rt_msghdr.self) }
            if answer.rtm_seq == sequence, answer.rtm_pid == getpid() { return hop(in: Array(reply[..<count])) }
        }
    }

    /// The gateway in a routing reply: a header, then the destination and the gateway, each
    /// padded to four bytes.
    static func hop(in reply: [UInt8]) -> Hop? {
        reply.withUnsafeBytes { bytes in
            guard bytes.count >= MemoryLayout<rt_msghdr>.size else { return nil }
            let header = bytes.loadUnaligned(as: rt_msghdr.self)
            guard header.rtm_errno == 0, header.rtm_addrs & (RTA_DST | RTA_GATEWAY) == RTA_DST | RTA_GATEWAY else { return nil }
            var offset = MemoryLayout<rt_msghdr>.size
            guard offset < bytes.count else { return nil }
            offset += max(4, (Int(bytes[offset]) + 3) & ~3)
            guard offset + 8 <= bytes.count, offset + Int(bytes[offset]) <= bytes.count else { return nil }
            let gateway = UnsafeRawBufferPointer(rebasing: bytes[offset ..< offset + Int(bytes[offset])])
            guard gateway.count >= 8 else { return nil }
            switch Int32(gateway[1]) {
            case AF_INET:
                return .gateway(gateway.loadUnaligned(fromByteOffset: 4, as: in_addr.self))
            case AF_LINK:
                // sockaddr_dl: the interface's name and the hardware address follow 8 fixed bytes.
                let start = 8 + Int(gateway[5]), length = Int(gateway[6])
                guard length == 6, start + length <= gateway.count else { return nil }
                let address = Data(gateway[start ..< start + length])
                // Apple's stand-in for an address it hides, and no address yet: the same on every network.
                guard address != Data([2, 0, 0, 0, 0, 0]), address != Data(count: 6) else { return nil }
                return .hardware(address.hex)
            default:
                return nil
            }
        }
    }
    #endif
}
