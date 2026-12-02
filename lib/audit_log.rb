# frozen_string_literal: true

require "json"
require "fileutils"
require "time"

module JevMcp
  # Append-only calibration log (no secrets or raw PII) so outcomes can be
  # checked against human code reviews later.
  class AuditLog
    def initialize(path)
      @path = path
    end

    def record(tool:, target: nil, verdict: nil, confidence: nil, cached: false, meta: {})
      return unless @path

      FileUtils.mkdir_p(File.dirname(@path))
      entry = {
        ts: Time.now.utc.iso8601,
        tool: tool,
        target: target,
        verdict: verdict,
        confidence: confidence,
        cached: cached
      }.merge(meta).compact
      File.open(@path, "a") { |f| f.puts(JSON.generate(entry)) }
    rescue StandardError
      # Logging must never break an MCP tool call.
      nil
    end
  end
end
