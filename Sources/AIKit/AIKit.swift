import Foundation

// AI Copilot backends (plan §7): Ollama's native API and any OpenAI-compatible endpoint
// (LM Studio, vLLM, llama.cpp, Ollama's own /v1, OpenRouter...). Everything streams text
// pieces as they arrive; redaction and prompts sit above this layer.

public struct ChatMessage: Codable, Sendable, Equatable {
    public enum Role: String, Codable, Sendable { case system, user, assistant }
    public let role: Role
    public let content: String

    public init(role: Role, content: String) {
        self.role = role
        self.content = content
    }

    public static func system(_ text: String) -> ChatMessage { ChatMessage(role: .system, content: text) }
    public static func user(_ text: String) -> ChatMessage { ChatMessage(role: .user, content: text) }
}

public struct ChatRequest: Sendable {
    public var messages: [ChatMessage]
    public var temperature: Double?

    public init(messages: [ChatMessage], temperature: Double? = nil) {
        self.messages = messages
        self.temperature = temperature
    }
}

public struct AIModel: Sendable, Identifiable, Equatable {
    public let name: String
    /// Provider-specific extra, shown in the model picker (size, owner...).
    public let detail: String
    public var id: String { name }

    public init(name: String, detail: String) {
        self.name = name
        self.detail = detail
    }
}

public struct ProviderStatus: Sendable, Equatable {
    public let isRunning: Bool
    public let version: String?

    public init(isRunning: Bool, version: String?) {
        self.isRunning = isRunning
        self.version = version
    }

    public static let offline = ProviderStatus(isRunning: false, version: nil)
}

public enum AIError: Error, Equatable {
    case badURL(String)
    case httpStatus(Int, String)
    case malformedResponse(String)
}

public protocol AIProvider: Sendable {
    var name: String { get }
    /// Running? Version? Never throws: "offline" is a valid answer.
    func probe() async -> ProviderStatus
    func listModels() async throws -> [AIModel]
    /// Text pieces in arrival order. Ends with the last piece; throws on transport or HTTP errors.
    func stream(_ request: ChatRequest, model: String) -> AsyncThrowingStream<String, Error>
    /// Requests still open in this provider's session; 0 once every stream finished or was cancelled.
    var activeRequestCount: Int { get async }
}

// MARK: - Line parsers (pure, unit-tested)

public enum StreamPiece: Equatable, Sendable {
    case text(String)
    case end
}

public enum StreamParser {
    /// One NDJSON line of Ollama's `/api/chat`.
    public static func ollama(line: String) throws -> StreamPiece? {
        struct Chunk: Decodable {
            struct Message: Decodable { let content: String? }
            let message: Message?
            let done: Bool?
        }
        let chunk: Chunk
        do { chunk = try JSONDecoder().decode(Chunk.self, from: Data(line.utf8)) }
        catch { throw AIError.malformedResponse(String(line.prefix(120))) }
        if chunk.done == true { return .end }
        if let text = chunk.message?.content, !text.isEmpty { return .text(text) }
        return nil
    }

    /// One line of an OpenAI-compatible SSE stream: `data: {json}` or `data: [DONE]`.
    /// Everything else (blank separators, `event:`/`id:` fields) carries no text.
    public static func openAI(line: String) throws -> StreamPiece? {
        guard line.hasPrefix("data:") else { return nil }
        let payload = line.dropFirst(5).trimmingCharacters(in: .whitespaces)
        if payload == "[DONE]" { return .end }
        struct Chunk: Decodable {
            struct Choice: Decodable {
                struct Delta: Decodable { let content: String? }
                let delta: Delta?
            }
            let choices: [Choice]
        }
        let chunk: Chunk
        do { chunk = try JSONDecoder().decode(Chunk.self, from: Data(payload.utf8)) }
        catch { throw AIError.malformedResponse(String(payload.prefix(120))) }
        if let text = chunk.choices.first?.delta?.content, !text.isEmpty { return .text(text) }
        return nil
    }
}

// MARK: - Shared HTTP plumbing

/// One ephemeral URLSession per provider: no cookie store and no on-disk cache, so prompts never touch disk here.
final class HTTPStream: Sendable {
    let session: URLSession

    init() {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.timeoutIntervalForRequest = 120   // longest allowed gap between tokens
        configuration.timeoutIntervalForResource = 600
        session = URLSession(configuration: configuration)
    }

    func url(_ base: String, _ path: String) throws -> URL {
        var root = base
        while root.hasSuffix("/") { root.removeLast() }
        guard let rootURL = URL(string: root) else { throw AIError.badURL(base + "/" + path) }
        return rootURL.appending(path: path)
    }

    func get(_ url: URL, headers: [String: String] = [:]) async throws -> (Data, HTTPURLResponse) {
        var request = URLRequest(url: url)
        for (field, value) in headers { request.setValue(value, forHTTPHeaderField: field) }
        let (data, response) = try await session.data(for: request)
        return (data, try Self.checked(response, data))
    }

    func post(_ url: URL, json body: Data, headers: [String: String] = [:]) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = body
        for (field, value) in headers { request.setValue(value, forHTTPHeaderField: field) }
        return request
    }

    private static func checked(_ response: URLResponse, _ body: Data) throws -> HTTPURLResponse {
        guard let http = response as? HTTPURLResponse else { throw AIError.malformedResponse("not an HTTP response") }
        guard (200...299).contains(http.statusCode) else {
            throw AIError.httpStatus(http.statusCode, String(decoding: body.prefix(200), as: UTF8.self))
        }
        return http
    }

    /// Lines of a streaming response. A non-2xx status throws with the start of the error body.
    func lines(for request: URLRequest) -> AsyncThrowingStream<String, Error> {
        AsyncThrowingStream { continuation in
            let task = Task {
                do {
                    let (bytes, response) = try await session.bytes(for: request)
                    if let http = response as? HTTPURLResponse, !(200...299).contains(http.statusCode) {
                        var body = Data()
                        for try await byte in bytes {
                            body.append(byte)
                            if body.count >= 4096 { break }
                        }
                        throw AIError.httpStatus(http.statusCode, String(decoding: body.prefix(200), as: UTF8.self))
                    }
                    for try await line in bytes.lines {
                        if Task.isCancelled { break }
                        if case .terminated = continuation.yield(line) { break }
                    }
                    continuation.finish()
                } catch {
                    continuation.finish(throwing: error)
                }
            }
            // The consumer stopped reading (finished early or cancelled): stop the network request too.
            continuation.onTermination = { _ in task.cancel() }
        }
    }
}

/// Turns raw lines into text pieces and forwards cancellation down the chain.
func parsedLines(_ lines: AsyncThrowingStream<String, Error>,
                 _ parse: @escaping @Sendable (String) throws -> StreamPiece?) -> AsyncThrowingStream<String, Error> {
    AsyncThrowingStream { continuation in
        let task = Task {
            do {
                for try await line in lines {
                    if Task.isCancelled { break }
                    guard let piece = try parse(line) else { continue }
                    if piece == .end { break }
                    if case .text(let text) = piece, case .terminated = continuation.yield(text) { break }
                }
                continuation.finish()
            } catch {
                continuation.finish(throwing: error)
            }
        }
        continuation.onTermination = { _ in task.cancel() }
    }
}

// MARK: - Ollama (native NDJSON)

public struct OllamaProvider: AIProvider {
    public let name = "Ollama"
    private let base: String
    private let http: HTTPStream

    public init(baseURL: String = "http://127.0.0.1:11434") {
        base = baseURL
        http = HTTPStream()
    }

    public var activeRequestCount: Int {
        get async { await http.session.allTasks.count }
    }

    public func probe() async -> ProviderStatus {
        struct Version: Decodable { let version: String }
        guard let url = try? http.url(base, "api/version"),
              let (data, _) = try? await http.get(url) else { return .offline }
        return ProviderStatus(isRunning: true, version: try? JSONDecoder().decode(Version.self, from: data).version)
    }

    public func listModels() async throws -> [AIModel] {
        struct Tags: Decodable {
            struct Entry: Decodable { let name: String; let size: Int64? }
            let models: [Entry]
        }
        let (data, _) = try await http.get(try http.url(base, "api/tags"))
        let tags = try JSONDecoder().decode(Tags.self, from: data)
        return tags.models.map {
            AIModel(name: $0.name, detail: ByteCountFormatter.string(fromByteCount: $0.size ?? 0, countStyle: .file))
        }
    }

    public func stream(_ request: ChatRequest, model: String) -> AsyncThrowingStream<String, Error> {
        do {
            let body = try JSONEncoder().encode(StreamBody(model: model, messages: request.messages, temperature: request.temperature))
            let urlRequest = http.post(try http.url(base, "api/chat"), json: body)
            return parsedLines(http.lines(for: urlRequest)) { try StreamParser.ollama(line: $0) }
        } catch {
            return AsyncThrowingStream { $0.finish(throwing: error) }
        }
    }
}

/// JSON body both protocols accept: `{model, messages, stream: true, temperature?}`.
struct StreamBody: Encodable {
    let model: String
    let messages: [ChatMessage]
    let stream: Bool
    let temperature: Double?

    init(model: String, messages: [ChatMessage], temperature: Double?) {
        self.model = model
        self.messages = messages
        self.temperature = temperature
        stream = true
    }
}

// MARK: - OpenAI-compatible (SSE)

public struct OpenAICompatibleProvider: AIProvider {
    public let name: String
    private let base: String
    private let apiKey: String?
    private let http: HTTPStream

    public init(baseURL: String = "http://127.0.0.1:1234/v1", apiKey: String? = nil, name: String = "OpenAI-compatible") {
        self.name = name
        base = baseURL
        self.apiKey = apiKey
        http = HTTPStream()
    }

    private var headers: [String: String] { apiKey.map { ["Authorization": "Bearer \($0)"] } ?? [:] }

    public var activeRequestCount: Int {
        get async { await http.session.allTasks.count }
    }

    public func probe() async -> ProviderStatus {
        guard let url = try? http.url(base, "models"), (try? await http.get(url, headers: headers)) != nil else { return .offline }
        return ProviderStatus(isRunning: true, version: nil)
    }

    public func listModels() async throws -> [AIModel] {
        struct List: Decodable {
            struct Entry: Decodable { let id: String; let owned_by: String? }
            let data: [Entry]
        }
        let (data, _) = try await http.get(try http.url(base, "models"), headers: headers)
        let list = try JSONDecoder().decode(List.self, from: data)
        return list.data.map { AIModel(name: $0.id, detail: $0.owned_by ?? "") }
    }

    public func stream(_ request: ChatRequest, model: String) -> AsyncThrowingStream<String, Error> {
        do {
            let body = try JSONEncoder().encode(StreamBody(model: model, messages: request.messages, temperature: request.temperature))
            let urlRequest = http.post(try http.url(base, "chat/completions"), json: body, headers: headers)
            return parsedLines(http.lines(for: urlRequest)) { try StreamParser.openAI(line: $0) }
        } catch {
            return AsyncThrowingStream { $0.finish(throwing: error) }
        }
    }
}
