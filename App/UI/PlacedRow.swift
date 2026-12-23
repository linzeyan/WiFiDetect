import SwiftUI

/// A table row identified by its place, not by what it shows: see docs/FN.md.
protocol PlacedRow: Identifiable, Sendable where ID == Int {
    var id: Int { get set }
}

extension Array where Element: PlacedRow {
    /// `sorted(using:)`, then numbered. Sorts places rather than rows, and by plain
    /// numbers where the first column is one.
    func placed(by order: [KeyPathComparator<Element>]) -> Self {
        let numbers = order.first.flatMap { numbers($0.keyPath) }
        let forward = order.first?.order == .forward
        let others = numbers == nil ? order[...] : order.dropFirst()
        var places = Array<Int>(indices)
        places.sort { a, b in
            if let numbers, numbers[a] != numbers[b] {
                return forward ? numbers[a] < numbers[b] : numbers[a] > numbers[b]
            }
            for column in others {
                switch column.compare(self[a], self[b]) {
                case .orderedAscending: return true
                case .orderedDescending: return false
                case .orderedSame: continue
                }
            }
            return a < b
        }
        var rows: Self = []
        rows.reserveCapacity(count)
        for (place, from) in places.enumerated() {
            rows.append(self[from])
            rows[place].id = place
        }
        return rows
    }

    /// Nil if the column isn't one of numbers or dates.
    private func numbers(_ column: PartialKeyPath<Element>) -> [Double]? {
        var numbers: [Double] = []
        numbers.reserveCapacity(count)
        for row in self {
            switch row[keyPath: column] {
            case let value as Date: numbers.append(value.timeIntervalSinceReferenceDate)
            case let value as Int: numbers.append(Double(value))
            case let value as Double: numbers.append(value)
            default: return nil
            }
        }
        return numbers
    }
}

extension Binding {
    /// A selection kept by `key`, which outlives a new order, as the places a table selects by.
    func places<Row: PlacedRow, Key: Hashable & Sendable>(in rows: [Row], by key: KeyPath<Row, Key> & Sendable) -> Binding<Set<Int>> where Value == Set<Key> {
        Binding<Set<Int>> {
            wrappedValue.isEmpty ? [] : Set(rows.lazy.filter { wrappedValue.contains($0[keyPath: key]) }.map(\.id))
        } set: { places in
            wrappedValue = Set(places.lazy.filter(rows.indices.contains).map { rows[$0][keyPath: key] })
        }
    }

    func place<Row: PlacedRow, Key: Hashable & Sendable>(in rows: [Row], by key: KeyPath<Row, Key> & Sendable) -> Binding<Int?> where Value == Key? {
        Binding<Int?> {
            wrappedValue.flatMap { selected in rows.first { $0[keyPath: key] == selected }?.id }
        } set: { place in
            wrappedValue = place.flatMap { rows.indices.contains($0) ? rows[$0][keyPath: key] : nil }
        }
    }
}
