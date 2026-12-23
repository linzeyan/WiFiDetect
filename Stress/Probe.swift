import Darwin
import Foundation
import Synchronization

final class Probe: Sendable {
    static let stallLimit = 0.05

    struct Window {
        var stalls: [Double] = []
        var peak = 0
    }

    private let window = Mutex(Window())
    private let output: FileHandle
    private let stage: String

    init(stage: String, output: FileHandle) {
        self.stage = stage
        self.output = output
        Thread.detachNewThread { [self] in
            while true {
                let sent = DispatchTime.now().uptimeNanoseconds
                let answered = DispatchSemaphore(value: 0)
                DispatchQueue.main.async { answered.signal() }
                answered.wait()
                let took = Double(DispatchTime.now().uptimeNanoseconds - sent) / 1e9
                if took > Self.stallLimit { window.withLock { $0.stalls.append(took) } }
                usleep(5000)
            }
        }
        Thread.detachNewThread { [self] in
            while true {
                let now = Self.footprint()
                window.withLock { $0.peak = max($0.peak, now) }
                usleep(20000)
            }
        }
    }

    static func footprint() -> Int {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(MemoryLayout<task_vm_info_data_t>.size / MemoryLayout<natural_t>.size)
        let status = withUnsafeMutablePointer(to: &info) {
            $0.withMemoryRebound(to: integer_t.self, capacity: Int(count)) { task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO), $0, &count) }
        }
        return status == KERN_SUCCESS ? Int(info.phys_footprint) : 0
    }

    static func cpu() -> Double {
        var usage = rusage()
        getrusage(RUSAGE_SELF, &usage)
        func seconds(_ time: timeval) -> Double { Double(time.tv_sec) + Double(time.tv_usec) / 1e6 }
        return seconds(usage.ru_utime) + seconds(usage.ru_stime)
    }

    @MainActor
    func phase(_ name: String, seconds: Double = 0, _ body: () async throws -> [String: Double] = { [:] }) async {
        try? await Task.sleep(for: .milliseconds(50))
        window.withLock { $0 = Window() }
        let before = (memory: Self.footprint(), cpu: Self.cpu(), time: ContinuousClock.now)
        var extra: [String: Double] = [:]
        var failure: String?
        do { extra = try await body() } catch { failure = String(describing: error) }
        let spent = ContinuousClock.now - before.time
        if spent < .seconds(seconds) { try? await Task.sleep(for: .seconds(seconds) - spent) }
        try? await Task.sleep(for: .milliseconds(20))
        let wall = Double((ContinuousClock.now - before.time) / .milliseconds(1)) / 1000
        let cpu = Self.cpu() - before.cpu
        let seen = window.withLock { $0 }
        func megabytes(_ bytes: Int) -> Double { (Double(bytes) / 1_048_576 * 10).rounded() / 10 }
        func round(_ value: Double) -> Double { (value * 10).rounded() / 10 }
        var record: [String: Any] = [
            "stage": stage, "phase": name, "wall_s": round(wall), "cpu_s": (cpu * 1000).rounded() / 1000, "cpu_pct": round(cpu / wall * 100),
            "stalls": seen.stalls.count, "worst_ms": round((seen.stalls.max() ?? 0) * 1000), "stalled_ms": round(seen.stalls.reduce(0, +) * 1000),
            "mb_start": megabytes(before.memory), "mb_end": megabytes(Self.footprint()), "mb_peak": megabytes(seen.peak),
        ]
        for (key, value) in extra { record[key] = (value * 1000).rounded() / 1000 }
        if let failure { record["error"] = failure }
        let line = try! JSONSerialization.data(withJSONObject: record, options: [.sortedKeys, .withoutEscapingSlashes])
        output.write(Data("PERF ".utf8) + line + Data("\n".utf8))
    }
}
