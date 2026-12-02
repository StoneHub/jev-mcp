# frozen_string_literal: true

module JevMcp
  # Repo-agnostic deterministic Ruby source inspection: extracts methods, visibility,
  # reference counts, and zero-token static flags (single-use private helpers,
  # hash keys explicitly stripped by base files, Time.parse without zone, etc.).
  module CodeInspector
    MethodInfo = Struct.new(:name, :owner, :visibility, :start_line, :end_line, :line_count, :call_count, :source, keyword_init: true)

    module_function

    def extract_methods(raw_source)
      lines = raw_source.lines
      methods = []
      class_stack = []
      visibility_stack = [:public]
      i = 0

      while i < lines.length
        line = lines[i]
        stripped = line.strip

        indent = line[/\A */].length
        while class_stack.any? && !stripped.empty? && !stripped.start_with?("#") && indent <= class_stack.last[:indent]
          class_stack.pop
          visibility_stack.pop
        end

        if stripped =~ /\A(?:class|module)\s+([A-Za-z0-9_:]+)/
          class_stack.push(name: Regexp.last_match(1), indent: indent)
          visibility_stack.push(:public)
        elsif %w[private protected public].include?(stripped)
          visibility_stack[-1] = stripped.to_sym
        elsif stripped =~ /\Adef\s+(?:self\.)?([a-zA-Z_][a-zA-Z0-9_]*[?!=]?)/
          name = Regexp.last_match(1)
          owner = class_stack.map { |c| c[:name] }.join("::")
          vis = visibility_stack.last
          start_idx = i

          comment_idx = start_idx - 1
          comment_idx -= 1 while comment_idx >= 0 && lines[comment_idx].strip.start_with?("#")
          block_start = comment_idx + 1

          end_idx =
            if stripped =~ /\Adef\s+[^\n=]+\s=\s/ && !stripped.include?("==")
              i
            else
              find_method_end(lines, i, indent)
            end

          numbered = (block_start..end_idx).map { |idx| "#{idx + 1}: #{lines[idx]}" }.join
          methods << MethodInfo.new(
            name: name,
            owner: owner,
            visibility: vis,
            start_line: start_idx + 1,
            end_line: end_idx + 1,
            line_count: end_idx - start_idx + 1,
            call_count: 0,
            source: numbered
          )
          i = end_idx + 1
          next
        end

        i += 1
      end

      # Reference counts outside each method's own `def <name>` header (handles ?, !, = suffixes).
      methods.each do |m|
        pattern = /(?<![A-Za-z0-9_])#{Regexp.escape(m.name)}(?![A-Za-z0-9_?!=])/
        def_pattern = /\bdef\s+(?:self\.)?#{Regexp.escape(m.name)}(?![A-Za-z0-9_?!=])/
        total_hits = raw_source.scan(pattern).length
        def_hits = raw_source.scan(def_pattern).length
        m.call_count = [total_hits - def_hits, 0].max
      end

      methods
    end

    def find_method_end(lines, start_idx, def_indent)
      j = start_idx + 1
      while j < lines.length
        l = lines[j]
        return j if l.strip == "end" && l[/\A */].length == def_indent

        j += 1
      end
      lines.length - 1
    end

    # Fast deterministic checks that catch mechanical bloat before Jev runs.
    def static_flags(raw_source, methods:, base_texts: [])
      flags = []

      # 1. Single-use or unused private methods
      methods.each do |m|
        next unless m.visibility == :private
        next if %w[initialize].include?(m.name)

        if m.call_count == 0
          flags << { line: m.start_line, kind: "unused_private_method", detail: "private def #{m.name} appears unused in this file" }
        elsif m.call_count == 1
          flags << { line: m.start_line, kind: "single_use_private_method", detail: "private def #{m.name} (#{m.line_count} lines) is only referenced once — candidate to inline" }
        end
      end

      # 2. Hash keys explicitly stripped by base files via `.without(:foo, ...)`
      stripped_keys = base_texts.flat_map do |bt|
        bt.scan(/\.without\(([^)]+)\)/).flatten.flat_map { |arg| arg.scan(/:([a-z_]+)/).flatten }
      end.uniq - %w[id attributes]

      raw_source.lines.each_with_index do |line, idx|
        next if line.strip.start_with?("#")

        stripped_keys.each do |key|
          if line =~ /\b#{Regexp.escape(key)}\s*:/
            flags << {
              line: idx + 1,
              kind: "dead_key_stripped_by_base",
              detail: "sets `#{key}:` which a base file strips via `.without(...:#{key}...)`"
            }
          end
        end

        if line.include?("Time.parse(")
          flags << { line: idx + 1, kind: "time_parse_without_zone", detail: "uses Time.parse instead of Time.zone.parse" }
        end
      end

      # 3. Multiple transform_* methods (often a sign of duplicated parsing/mapping logic)
      transforms = methods.select { |m| m.name.start_with?("transform_") }
      if transforms.size > 1
        flags << {
          line: transforms.first.start_line,
          kind: "multiple_transforms",
          detail: "#{transforms.size} transform_* methods (#{transforms.map(&:name).join(', ')}) — confirm payloads genuinely cannot share one transform"
        }
      end

      flags
    end

    # Summarizes a base file into compact excerpts around key hooks/callbacks/filters
    # so Jev receives real framework code without overflowing context.
    def summarize_base_file(raw_source, path:, max_chars: 6_000)
      return "#{path}:\n#{raw_source}" if raw_source.length <= max_chars

      lines = raw_source.lines
      head = lines.first(100).each_with_index.map { |l, i| "#{i + 1}: #{l}" }.join
      interesting = []
      lines.each_with_index do |l, i|
        if l =~ /\b(?:def\s+(?:default_\w+|call|perform|process|target)|without\(|before_validation|before_save|after_commit)\b/
          slice_end = [i + 25, lines.length - 1].min
          interesting << (i..slice_end).map { |k| "#{k + 1}: #{lines[k]}" }.join
        end
      end
      combined = ([head] + interesting).uniq.join("\n---\n")
      combined = combined[0, max_chars] if combined.length > max_chars
      "#{path} (excerpt):\n#{combined}"
    end
  end
end
