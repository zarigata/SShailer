import Foundation
import Testing
@testable import AIKit

@Suite struct StreamParserTests {
    /// Shapes captured from Ollama 0.40.24 on 19 Dec 2026.
    @Test func ollamaChunks() throws {
        #expect(try StreamParser.ollama(
            line: #"{"model":"m","message":{"role":"assistant","content":"Hello"},"done":false}"#
        ) == .text("Hello"))
        #expect(try StreamParser.ollama(
            line: #"{"message":{"role":"assistant","content":""},"done":true,"done_reason":"stop","eval_count":6}"#
        ) == .end)
        #expect(try StreamParser.ollama(line: #"{"done":false,"message":{"content":""}}"#) == nil)
        #expect(throws: AIError.self) { try StreamParser.ollama(line: "not json") }
    }

    @Test func openAISSE() throws {
        #expect(try StreamParser.openAI(
            line: #"data: {"id":"c1","choices":[{"index":0,"delta":{"role":"assistant","content":"Hi"},"finish_reason":null}]}"#
        ) == .text("Hi"))
        #expect(try StreamParser.openAI(
            line: #"data: {"id":"c1","choices":[{"index":0,"delta":{"content":""},"finish_reason":"stop"}]}"#
        ) == nil)
        #expect(try StreamParser.openAI(line: "data: [DONE]") == .end)
        #expect(try StreamParser.openAI(line: "") == nil)
        #expect(try StreamParser.openAI(line: "event: ping") == nil)
        #expect(throws: AIError.self) { try StreamParser.openAI(line: "data: {broken") }
    }

    @Test func requestEncoding() throws {
        let body = try JSONEncoder().encode(StreamBody(model: "m", messages: [.system("be brief"), .user("hi")], temperature: nil))
        let object = try #require(JSONSerialization.jsonObject(with: body) as? [String: Any])
        let messages = try #require(object["messages"] as? [[String: String]])
        #expect(messages == [["role": "system", "content": "be brief"], ["role": "user", "content": "hi"]])
        #expect(object["stream"] as? Bool == true)
        #expect(object["model"] as? String == "m")
        #expect(object["temperature"] == nil)
    }
}
