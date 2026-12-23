import Foundation
import Observation
import ServiceManagement

@MainActor @Observable
final class HelperClient {
    let status = SMAppService.Status.enabled
    @ObservationIgnored let receiver: HelperClientProtocol
    @ObservationIgnored var onInterruption: [() -> Void] = []

    init(receiver: HelperClientProtocol) {
        self.receiver = receiver
    }

    func refreshStatus() {}
    func register() throws {}
    func unregister() async throws {}
    func version() async throws -> String { "stress" }
    func startCapture(id: Int, interface: String, filter: String, pcap: FileHandle?) async throws {}
    func stopCapture() async throws {}
    func socketOwners() async throws -> [SocketOwner] { Load.owners }
    func enableSystemProxy(port: Int, bypass: [String]) async throws {}
    func restoreSystemProxy() async throws {}
}

enum HelperError: LocalizedError {
    case failed(String)

    var errorDescription: String? {
        switch self {
        case .failed(let message): message
        }
    }
}
