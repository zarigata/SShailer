import Foundation
import libssh2

/// Errors surfaced by `SSHCore`. All values are `Sendable` and never contain secrets.
public enum SSHError: Error, Sendable, CustomStringConvertible, Equatable {
    case nameResolution(String)
    case connect(String)
    case handshake(String)
    case hostKeyRejected(HostKey)
    case authFailed(availableMethods: [String])
    case keyboardInteractiveCancelled
    case agent(String)
    case channelOpenFailed(String)
    case channelClosed
    case timeout
    case libssh2(code: Int32, message: String)
    case sftp(code: Int32, message: String)
    case invalidState(String)

    public var description: String {
        switch self {
        case .nameResolution(let host): return "Could not resolve host \"\(host)\""
        case .connect(let message): return "Connection failed: \(message)"
        case .handshake(let message): return "SSH handshake failed: \(message)"
        case .hostKeyRejected(let key): return "Host key rejected (\(key.algorithm) \(key.fingerprint))"
        case .authFailed(let methods): return "Authentication failed. Server accepts: \(methods.joined(separator: ", "))"
        case .keyboardInteractiveCancelled: return "Keyboard-interactive authentication was cancelled"
        case .agent(let message): return "SSH agent: \(message)"
        case .channelOpenFailed(let message): return "Could not open channel: \(message)"
        case .channelClosed: return "The channel is closed"
        case .timeout: return "The operation timed out"
        case .libssh2(let code, let message): return "SSH error \(code): \(message)"
        case .sftp(let code, let message): return "SFTP error \(code): \(message)"
        case .invalidState(let message): return "Invalid state: \(message)"
        }
    }

    /// Maps the session's last error (or `fallback` when the session has none) to an `SSHError`.
    static func sessionError(_ session: OpaquePointer?, fallback: Int32 = 0) -> SSHError {
        var message: UnsafeMutablePointer<CChar>?
        var messageLength: Int32 = 0
        let code = libssh2_session_last_error(session, &message, &messageLength, 0)
        let text = message.map { String(cString: $0) } ?? "unknown libssh2 error"
        switch code != 0 ? code : fallback {
        case LIBSSH2_ERROR_SOCKET_SEND, LIBSSH2_ERROR_SOCKET_RECV, LIBSSH2_ERROR_SOCKET_NONE,
             LIBSSH2_ERROR_SOCKET_TIMEOUT, LIBSSH2_ERROR_SOCKET_DISCONNECT:
            return .connect(text)
        case LIBSSH2_ERROR_KEY_EXCHANGE_FAILURE, LIBSSH2_ERROR_KNOWN_HOSTS:
            return .handshake(text)
        case LIBSSH2_ERROR_CHANNEL_CLOSED, LIBSSH2_ERROR_CHANNEL_FAILURE:
            return .channelClosed
        case LIBSSH2_ERROR_TIMEOUT:
            return .timeout
        case LIBSSH2_ERROR_CHANNEL_REQUEST_DENIED, LIBSSH2_ERROR_CHANNEL_UNKNOWN, LIBSSH2_ERROR_CHANNEL_WINDOW_EXCEEDED:
            return .channelOpenFailed(text)
        default:
            return .libssh2(code: code != 0 ? code : fallback, message: text)
        }
    }

    static func sftpError(_ sftp: OpaquePointer?, fallback: Int32 = 0) -> SSHError {
        let code = sftp.map { Int32(libssh2_sftp_last_error($0)) } ?? 0
        let finalCode = code != 0 ? code : fallback
        return .sftp(code: finalCode, message: Self.sftpMessage(UInt(finalCode)))
    }

    private static func sftpMessage(_ code: UInt) -> String {
        switch code {
        case UInt(LIBSSH2_FX_EOF): return "end of file"
        case UInt(LIBSSH2_FX_NO_SUCH_FILE): return "no such file"
        case UInt(LIBSSH2_FX_PERMISSION_DENIED): return "permission denied"
        case UInt(LIBSSH2_FX_FAILURE): return "failure"
        case UInt(LIBSSH2_FX_BAD_MESSAGE): return "bad message"
        case UInt(LIBSSH2_FX_NO_CONNECTION): return "no connection"
        case UInt(LIBSSH2_FX_CONNECTION_LOST): return "connection lost"
        case UInt(LIBSSH2_FX_OP_UNSUPPORTED): return "operation unsupported"
        case UInt(LIBSSH2_FX_INVALID_HANDLE): return "invalid handle"
        case UInt(LIBSSH2_FX_NO_SUCH_PATH): return "no such path"
        case UInt(LIBSSH2_FX_FILE_ALREADY_EXISTS): return "file already exists"
        case UInt(LIBSSH2_FX_WRITE_PROTECT): return "write protected"
        case UInt(LIBSSH2_FX_NO_MEDIA): return "no media"
        case UInt(LIBSSH2_FX_NO_SPACE_ON_FILESYSTEM): return "no space left on filesystem"
        case UInt(LIBSSH2_FX_QUOTA_EXCEEDED): return "quota exceeded"
        case UInt(LIBSSH2_FX_UNKNOWN_PRINCIPAL): return "unknown principal"
        case UInt(LIBSSH2_FX_LOCK_CONFLICT): return "lock conflict"
        default: return "SFTP error \(code)"
        }
    }
}
