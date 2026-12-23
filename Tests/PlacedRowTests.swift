import SwiftUI
import Testing
@testable import WiFiDetect

@MainActor
struct PlacedRowTests {
    private struct Row: PlacedRow {
        var id = 0
        let host: String
        var size = 0
        var seen = Date.distantPast
    }

    private final class Box<Value> {
        var value: Value
        init(_ value: Value) { self.value = value }
        var binding: Binding<Value> { Binding { self.value } set: { self.value = $0 } }
    }

    private let before = ["a", "b", "c"].map { Row(host: $0) }.placed(by: [])
    private let after = ["c", "a", "b"].map { Row(host: $0) }.placed(by: [])

    /// The order the header asks for, whichever column it is, ties going to the columns
    /// clicked before it and then staying as they were: the same as `sorted(using:)`.
    @Test func ordersAsTheHeadersAsk() {
        let rows = (0 ..< 200).map { n in
            Row(host: "host\(n * 37 % 23)", size: n * 31 % 11, seen: Date(timeIntervalSinceReferenceDate: Double(n * 17 % 13) / 4))
        }
        let columns: [(SortOrder) -> KeyPathComparator<Row>] = [{ KeyPathComparator(\.host, order: $0) }, { KeyPathComparator(\.size, order: $0) }, { KeyPathComparator(\.seen, order: $0) }]
        for first in columns.indices {
            for second in columns.indices where second != first {
                for order in [SortOrder.forward, .reverse] {
                    let asked = [columns[first](order), columns[second](.forward)]
                    let placed = rows.placed(by: asked), expected = rows.sorted(using: asked)
                    #expect(placed.map(\.id) == Array(rows.indices))
                    #expect(placed.map { [$0.host, "\($0.size)", "\($0.seen)"] } == expected.map { [$0.host, "\($0.size)", "\($0.seen)"] })
                }
            }
        }
    }

    /// Rows go by their place, which changes under the user every second; what they
    /// picked must not: "Add to Favorites" would star a host they never clicked.
    @Test func selectionFollowsTheRowToItsNewPlace() {
        let picked = Box<Set<String>>([])
        picked.binding.places(in: before, by: \.host).wrappedValue = [0, 1]
        #expect(picked.value == ["a", "b"])
        #expect(picked.binding.places(in: after, by: \.host).wrappedValue == [1, 2])

        let one = Box<String?>(nil)
        one.binding.place(in: before, by: \.host).wrappedValue = 2
        #expect(one.value == "c")
        #expect(one.binding.place(in: after, by: \.host).wrappedValue == 0)
    }

    /// A search can leave the picked row out of the table, and a click can land as the
    /// table gets shorter: neither may pick another row.
    @Test func aRowNotShownIsNotSelected() {
        let one = Box<String?>("z")
        #expect(one.binding.place(in: before, by: \.host).wrappedValue == nil)
        one.binding.place(in: before, by: \.host).wrappedValue = 3
        #expect(one.value == nil)
    }
}
