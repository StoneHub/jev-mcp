# frozen_string_literal: true

require "pathname"
require "tmpdir"

module JevMcp
  # Scrubs PII and credentials before any text leaves this machine to TypeSafe,
  # and enforces a strict path allowlist + secret-file denylist for disk reads.
  module Scrubber
    DEFAULT_ALLOWED_ROOTS = [
      File.expand_path("~/Developer"),
      File.expand_path("~/gitrepos"),
      "/tmp",
      "/private/tmp",
      (File.realpath(Dir.tmpdir) rescue Dir.tmpdir)
    ].uniq.freeze

    DENIED_BASENAME_PATTERNS = [
      /\A\.env(?:\..+)?\z/i,
      /credentials/i,
      /master\.key\z/i,
      /secret/i,
      /\.(?:key|pem|p12|pfx|crt|der|env)\z/i,
      /\Aid_rsa|\Aid_ed25519/i,
      /\A\.netrc\z/i,
      /\A\.npmrc\z/i
    ].freeze

    DENIED_PATH_SEGMENTS = %w[.ssh .aws .gnupg .config .kube creds].freeze

    MAX_FILE_BYTES = 40_000

    module_function

    def allowed_roots
      raw = ENV["JEV_ALLOWED_ROOTS"].to_s.strip
      return DEFAULT_ALLOWED_ROOTS if raw.empty?

      raw.split(":").map { |p| File.expand_path(p) }.uniq
    end

    def scrub_text(text, max_chars: nil)
      return "" if text.nil?

      s = text.to_s.dup
      # Credentials / API tokens / auth headers
      s.gsub!(/(Bearer\s+)[A-Za-z0-9._~+\/-]+=*/i, '\1[token]')
      s.gsub!(/\b(?:sk|pk|rk|ghp|gho|ghu|ghs|xoxb|xoxp|xoxa|AKIA)[-_A-Za-z0-9]{12,}\b/, "[secret]")
      s.gsub!(/\b(api[_-]?key|client[_-]?secret|access[_-]?token|refresh[_-]?token|webhook[_-]?secret|password|authorization)(\s*[:=]\s*["']?)[^\s"',}]+/i, '\1\2[redacted]')
      # PII: emails, phone numbers, UUIDs, URL query params, numeric entity IDs
      s.gsub!(/[\w.+-]+@[\w-]+\.[\w.-]+/, "[email]")
      s.gsub!(/\b((?:account|tenant|org|firm|customer|client|user|record|call)[_ ]?id)(:?\s*#?)\d+/i, '\1\2[id]')
      s.gsub!(/(?<!\w)(?:\+?1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}(?!\w)/, "[phone]")
      s.gsub!(/\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/i, "[uuid]")
      s.gsub!(/(https?:\/\/[^\s?#"']+)\?[^\s#"']+/, '\1?[query]')
      max_chars && s.length > max_chars ? "#{s[0, max_chars]}\n...[truncated]" : s
    end

    def scrub_value(value, max_chars: 12_000)
      case value
      when String then scrub_text(value, max_chars: max_chars)
      when Array then value.map { |v| scrub_value(v, max_chars: max_chars) }
      when Hash then value.transform_values { |v| scrub_value(v, max_chars: max_chars) }
      else value
      end
    end

    def read_safe_file(path, start_line: nil, end_line: nil, max_bytes: MAX_FILE_BYTES, roots: allowed_roots)
      raise ArgumentError, "file path is required" if path.to_s.strip.empty?

      expanded = File.expand_path(path.to_s)
      raise SecurityError, "file does not exist: #{path}" unless File.exist?(expanded)

      real = File.realpath(expanded)
      raise SecurityError, "not a regular file: #{path}" unless File.file?(real)

      unless roots.any? { |root| real == root || real.start_with?("#{root}/") }
        raise SecurityError, "path outside allowed roots: #{real}"
      end

      segments = Pathname.new(real).each_filename.to_a
      if segments.any? { |seg| DENIED_PATH_SEGMENTS.include?(seg.downcase) }
        raise SecurityError, "refusing sensitive directory: #{real}"
      end

      base = File.basename(real)
      if DENIED_BASENAME_PATTERNS.any? { |pat| pat.match?(base) }
        raise SecurityError, "refusing sensitive file: #{base}"
      end

      lines = File.readlines(real, chomp: false)
      if start_line || end_line
        s_idx = [(start_line || 1).to_i - 1, 0].max
        e_idx = end_line ? [end_line.to_i - 1, lines.length - 1].min : lines.length - 1
        selected = lines[s_idx..e_idx] || []
        numbered = selected.each_with_index.map { |line, i| "#{s_idx + i + 1}: #{line}" }.join
      else
        numbered = lines.each_with_index.map { |line, i| "#{i + 1}: #{line}" }.join
      end

      content = numbered.bytesize > max_bytes ? "#{numbered.byteslice(0, max_bytes)}\n...[truncated]" : numbered
      { path: real, total_lines: lines.length, content: scrub_text(content) }
    end
  end
end
