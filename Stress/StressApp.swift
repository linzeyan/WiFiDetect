import AppKit
import SwiftUI

@main
struct StressApp: App {
    @NSApplicationDelegateAdaptor private var delegate: StressDelegate

    var body: some Scene {
        Window("Stress", id: "main") {
            StressWindow()
        }
        .defaultSize(width: 1280, height: 860)
    }
}

private final class StressDelegate: NSObject, NSApplicationDelegate {
    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { false }
}

enum StressPage {
    case blank, signal, menuBar, bluetooth, cellular, traffic, connections, routerFlows, requests
}

@MainActor @Observable
final class Stage {
    static let shared = Stage()

    var page = StressPage.blank
    var cellular: [CellularReading] = []
    @ObservationIgnored let directory = URL.temporaryDirectory.appending(path: "wifidetect-stress-\(ProcessInfo.processInfo.processIdentifier)")
    let monitor: WiFiMonitor
    let traffic: TrafficStore
    let proxy: ProxyStore
    let watchlist: Watchlist
    let routerFlows: RouterFlowStore
    let bluetooth = BluetoothScanner()

    private init() {
        monitor = WiFiMonitor(store: SampleStore(directory: directory))
        traffic = TrafficStore()
        proxy = ProxyStore(helper: traffic.helper, network: NetworkExtensionClient())
        watchlist = Watchlist(traffic: traffic)
        routerFlows = RouterFlowStore()
    }
}

private struct StressWindow: View {
    @State private var stage = Stage.shared
    @State private var started = false

    var body: some View {
        NavigationSplitView {
            List { Text("Stress") }.navigationSplitViewColumnWidth(180)
        } detail: {
            switch stage.page {
            case .blank: Text("Stress")
            case .signal: SignalView()
            case .menuBar: MenuBarPanel()
            case .bluetooth: BluetoothView(scanner: stage.bluetooth)
            case .cellular: CellularChart(readings: stage.cellular, window: 3600)
            case .traffic: TrafficOverview()
            case .connections: ConnectionsView()
            case .routerFlows: RouterFlowsView()
            case .requests: RequestsView()
            }
        }
        .frame(minWidth: 1200, minHeight: 720)
        .environment(stage.monitor)
        .environment(stage.traffic)
        .environment(stage.proxy)
        .environment(stage.watchlist)
        .environment(stage.routerFlows)
        .task {
            guard !started else { return }
            started = true
            // Not the view's own task: closing the window would cancel it.
            Task { await Stages.run() }
        }
    }
}
