#if os(macOS)
import PacketCore
import SwiftUI

/// Consistent OSI/TCP-IP layer color palette shared across the Builder, RFC Bit-Grid, Hex Inspector, and Flow View.
extension LayerKind {
    var accentColor: Color {
        switch self {
        case .link:        return Color(red: 0.45, green: 0.52, blue: 0.65) // L2 Slate
        case .network:     return Color(red: 0.20, green: 0.52, blue: 0.96) // L3 Blue
        case .transport:   return Color(red: 0.62, green: 0.36, blue: 0.94) // L4 Purple
        case .application: return Color(red: 0.14, green: 0.72, blue: 0.48) // L7 Emerald
        }
    }
}

extension FlowEventSeverity {
    var color: Color {
        switch self {
        case .probe:   return .blue
        case .normal:  return .green
        case .warning: return .orange
        case .error:   return .red
        }
    }
}
#endif
