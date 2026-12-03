#if os(macOS)
import Darwin
import Foundation
import PacketCore

/// Errors thrown by the macOS `/dev/bpf*` device engine.
public enum BPFError: Error, LocalizedError, Sendable {
    case noAvailableBPFDevice(errno: Int32)
    case permissionDenied
    case ioctlFailed(name: String, errno: Int32)
    case invalidBPFFilter(String)
    case writeFailed(errno: Int32)
    case notOpen

    public var errorDescription: String? {
        switch self {
        case .noAvailableBPFDevice(let code):
            return "Could not open any /dev/bpf* device (errno=\(code)). Ensure the Privileged Helper or ChmodBPF is enabled."
        case .permissionDenied:
            return "Permission denied opening /dev/bpf*. Install the PacketCraft Privileged Helper in System Settings → Login Items."
        case let .ioctlFailed(name, code):
            return "BPF ioctl \(name) failed: \(String(cString: strerror(code))) (errno=\(code))."
        case .invalidBPFFilter(let detail):
            return "Invalid BPF filter expression: \(detail)"
        case .writeFailed(let code):
            return "BPF frame injection failed: \(String(cString: strerror(code))) (errno=\(code))."
        case .notOpen:
            return "BPF device is not open."
        }
    }
}

/// Captured raw wire frame with kernel BPF timestamp.
public struct CapturedRawFrame: Sendable {
    public let timestamp: Date
    public let interfaceName: String
    public let linkType: DataLinkType
    public let data: Data

    public init(timestamp: Date, interfaceName: String, linkType: DataLinkType, data: Data) {
        self.timestamp = timestamp
        self.interfaceName = interfaceName
        self.linkType = linkType
        self.data = data
    }
}

// MARK: - Darwin BPF ioctl Constants (macOS <net/bpf.h>)

private let IOCPARM_MASK: UInt = 0x1FFF
private let IOC_OUT: UInt  = 0x4000_0000
private let IOC_IN: UInt   = 0x8000_0000
private let IOC_INOUT: UInt = IOC_IN | IOC_OUT
private let IOC_VOID: UInt = 0x2000_0000

private func _IO(_ group: Character, _ num: UInt) -> UInt {
    IOC_VOID | (UInt(group.asciiValue ?? 0) << 8) | num
}
private func _IOR<T>(_ group: Character, _ num: UInt, _ type: T.Type) -> UInt {
    IOC_OUT | ((UInt(MemoryLayout<T>.size) & IOCPARM_MASK) << 16) | (UInt(group.asciiValue ?? 0) << 8) | num
}
private func _IOW<T>(_ group: Character, _ num: UInt, _ type: T.Type) -> UInt {
    IOC_IN | ((UInt(MemoryLayout<T>.size) & IOCPARM_MASK) << 16) | (UInt(group.asciiValue ?? 0) << 8) | num
}
private func _IOWR<T>(_ group: Character, _ num: UInt, _ type: T.Type) -> UInt {
    IOC_INOUT | ((UInt(MemoryLayout<T>.size) & IOCPARM_MASK) << 16) | (UInt(group.asciiValue ?? 0) << 8) | num
}

private let BIOCGBLEN_CMD: UInt     = _IOR("B", 102, UInt32.self)
private let BIOCSBLEN_CMD: UInt     = _IOWR("B", 102, UInt32.self)
private let BIOCSETF_CMD: UInt      = _IOW("B", 103, bpf_program.self)
private let BIOCPROMISC_CMD: UInt   = _IO("B", 105)
private let BIOCGDLT_CMD: UInt      = _IOR("B", 106, UInt32.self)
private let BIOCSETIF_CMD: UInt     = _IOW("B", 108, ifreq.self)
private let BIOCIMMEDIATE_CMD: UInt = _IOW("B", 112, UInt32.self)
private let BIOCSHDRCMPLT_CMD: UInt = _IOW("B", 117, UInt32.self)
private let BIOCSSEESENT_CMD: UInt  = _IOW("B", 119, UInt32.self)

/// Direct macOS `/dev/bpf*` interface supporting both raw L2/L3/L4 frame injection (`BIOCSHDRCMPLT`)
/// and low-latency asynchronous packet capture (`BIOCIMMEDIATE` + `DispatchSourceRead`).
public final class BPFDevice: @unchecked Sendable {
    public let interfaceName: String
    public private(set) var linkType: DataLinkType = .ethernet
    public private(set) var bufferLength: Int = 32768

    private var fd: Int32 = -1
    private var readSource: DispatchSourceRead?
    private let ioQueue = DispatchQueue(label: "com.packetcraft.bpf.io", qos: .userInteractive)
    private let lock = NSLock()

    public init(interfaceName: String) {
        self.interfaceName = interfaceName
    }

    deinit {
        close()
    }

    /// Opens `/dev/bpf0..255`, binds to `interfaceName`, configures `BIOCIMMEDIATE`, `BIOCSHDRCMPLT`, and `BIOCSSEESENT`.
    public func open(
        promiscuous: Bool = true,
        headerComplete: Bool = true,
        seeSent: Bool = true,
        bufferSize: UInt32 = 65536
    ) throws {
        lock.lock()
        defer { lock.unlock() }

        guard fd < 0 else { return }

        var openedFD: Int32 = -1
        var lastErr: Int32 = 0
        var sawPermissionDenied = false

        for idx in 0..<256 {
            let path = "/dev/bpf\(idx)"
            let candidate = Darwin.open(path, O_RDWR | O_NONBLOCK)
            if candidate >= 0 {
                openedFD = candidate
                break
            }
            lastErr = errno
            if lastErr == EACCES || lastErr == EPERM {
                sawPermissionDenied = true
            } else if lastErr == ENOENT {
                break
            }
        }

        guard openedFD >= 0 else {
            if sawPermissionDenied {
                throw BPFError.permissionDenied
            }
            throw BPFError.noAvailableBPFDevice(errno: lastErr)
        }

        // Request capture buffer size before BIOCSETIF (required by macOS BPF).
        var reqBufLen = bufferSize
        _ = ioctl(openedFD, BIOCSBLEN_CMD, &reqBufLen)

        // Bind BPF descriptor to interface (e.g., en0, lo0, feth0).
        var ifr = ifreq()
        withUnsafeMutableBytes(of: &ifr.ifr_name) { dst in
            let utf8 = Array(interfaceName.utf8.prefix(dst.count - 1))
            for (i, byte) in utf8.enumerated() {
                dst[i] = byte
            }
        }
        guard ioctl(openedFD, BIOCSETIF_CMD, &ifr) == 0 else {
            let err = errno
            Darwin.close(openedFD)
            throw BPFError.ioctlFailed(name: "BIOCSETIF(\(interfaceName))", errno: err)
        }

        // Query actual kernel buffer length.
        var actualBufLen: UInt32 = 32768
        if ioctl(openedFD, BIOCGBLEN_CMD, &actualBufLen) == 0 {
            self.bufferLength = Int(actualBufLen)
        }

        // Query link-layer framing type (Ethernet vs Loopback DLT_NULL vs Raw IP).
        var dlt: UInt32 = 1
        if ioctl(openedFD, BIOCGDLT_CMD, &dlt) == 0 {
            self.linkType = DataLinkType(rawValue: dlt) ?? .ethernet
        }

        // Deliver frames immediately for real-time flow visualization & accurate RTT.
        var immediate: UInt32 = 1
        _ = ioctl(openedFD, BIOCIMMEDIATE_CMD, &immediate)

        // Preserve crafted L2 source MAC header verbatim on write().
        var hdrCmplt: UInt32 = headerComplete ? 1 : 0
        _ = ioctl(openedFD, BIOCSHDRCMPLT_CMD, &hdrCmplt)

        // Echo transmitted frames into capture stream with kernel timestamps.
        var seeSentFlag: UInt32 = seeSent ? 1 : 0
        _ = ioctl(openedFD, BIOCSSEESENT_CMD, &seeSentFlag)

        if promiscuous {
            _ = ioctl(openedFD, BIOCPROMISC_CMD)
        }

        self.fd = openedFD
    }

    /// Injects raw L2/L3/L4 wire bytes directly onto the bound interface via BPF `write()`.
    public func injectFrame(_ data: Data) throws -> Int {
        lock.lock()
        let currentFD = fd
        lock.unlock()

        guard currentFD >= 0 else { throw BPFError.notOpen }

        let written = data.withUnsafeBytes { rawBuf -> Int in
            guard let base = rawBuf.baseAddress else { return 0 }
            return Darwin.write(currentFD, base, rawBuf.count)
        }
        if written < 0 {
            throw BPFError.writeFailed(errno: errno)
        }
        return written
    }

    /// Starts non-blocking frame capture using `DispatchSourceRead`, invoking `onFrame` for every wire packet.
    public func startCapture(onFrame: @escaping @Sendable (CapturedRawFrame) -> Void) throws {
        lock.lock()
        defer { lock.unlock() }

        guard fd >= 0 else { throw BPFError.notOpen }
        guard readSource == nil else { return }

        let capturedFD = fd
        let bufLen = max(4096, bufferLength)
        let iface = interfaceName
        let dlt = linkType

        let source = DispatchSource.makeReadSource(fileDescriptor: capturedFD, queue: ioQueue)
        source.setEventHandler {
            var buffer = [UInt8](repeating: 0, count: bufLen)
            let bytesRead = Darwin.read(capturedFD, &buffer, bufLen)
            guard bytesRead > 0 else { return }

            // Parse packed macOS `bpf_hdr` records aligned on BPF_WORDALIGN (4-byte) boundaries.
            var offset = 0
            let hdrSize = MemoryLayout<bpf_hdr>.size
            while offset + hdrSize <= bytesRead {
                let hdr: bpf_hdr = buffer.withUnsafeBytes { raw in
                    raw.loadUnaligned(fromByteOffset: offset, as: bpf_hdr.self)
                }
                let capLen = Int(hdr.bh_caplen)
                let hdrLen = Int(hdr.bh_hdrlen)
                let frameStart = offset + hdrLen
                let frameEnd = frameStart + capLen
                if frameEnd <= bytesRead && capLen > 0 {
                    let frameData = Data(buffer[frameStart..<frameEnd])
                    let seconds = Double(hdr.bh_tstamp.tv_sec) + Double(hdr.bh_tstamp.tv_usec) / 1_000_000.0
                    let ts = Date(timeIntervalSince1970: seconds)
                    onFrame(CapturedRawFrame(timestamp: ts, interfaceName: iface, linkType: dlt, data: frameData))
                }
                let alignedStep = (hdrLen + capLen + 3) & ~3
                if alignedStep <= 0 { break }
                offset += alignedStep
            }
        }
        source.resume()
        self.readSource = source
    }

    /// Stops capture and closes the `/dev/bpf*` file descriptor.
    public func close() {
        lock.lock()
        defer { lock.unlock() }

        readSource?.cancel()
        readSource = nil
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    /// Checks whether the current unprivileged process already has read/write access to any `/dev/bpf*` device (e.g., via ChmodBPF).
    public static func hasDirectBPFAccess() -> Bool {
        for idx in 0..<8 {
            if Darwin.access("/dev/bpf\(idx)", R_OK | W_OK) == 0 {
                return true
            }
        }
        return false
    }
}
#endif
