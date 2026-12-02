# frozen_string_literal: true

require_relative "scrubber"
require_relative "code_inspector"

module JevMcp
  # Fixed-rubric Jev tools + deterministic Ruby decision policies.
  # Jev measures calibrated probabilities; Ruby code enforces the verdict.
  class Policy
    LOW_CONFIDENCE = 0.70

    def initialize(client:, audit_log: nil)
      @client = client
      @audit_log = audit_log
    end

    def fact_check(args)
      claim = require_string(args, "claim")
      evidence = args["evidence"].to_s

      if args["evidence_file"] && !args["evidence_file"].to_s.strip.empty?
        file_info = Scrubber.read_safe_file(
          args["evidence_file"],
          start_line: args["start_line"],
          end_line: args["end_line"]
        )
        evidence = [evidence, "FILE #{file_info[:path]}:\n#{file_info[:content]}"].reject(&:empty?).join("\n\n")
      end

      raise ArgumentError, "evidence or evidence_file is required" if evidence.strip.empty?

      res = @client.ask(
        state: {
          claim: Scrubber.scrub_text(claim, max_chars: 1_000),
          evidence: Scrubber.scrub_text(evidence, max_chars: 16_000)
        },
        questions: {
          verdict: {
            type: "choice",
            instructions: "Judging strictly from `evidence`, is `claim` true?",
            criteria: {
              "supported" => "The evidence directly shows the claim is true.",
              "contradicted" => "The evidence directly shows the claim is false.",
              "not_enough_evidence" => "The evidence neither shows it true nor false."
            }
          }
        }
      )

      verdict = res.dig("answers", "verdict", "choice")
      conf = res.dig("answers", "verdict", "confidence")
      @audit_log&.record(tool: "fact_check", target: args["evidence_file"], verdict: verdict, confidence: conf, cached: res["_cached"])
      res.merge("policy_note" => fact_check_note(verdict, conf))
    end

    def decide(args)
      situation = require_string(args, "situation")
      question = require_string(args, "question")
      options = args.fetch("options")
      raise ArgumentError, "options must be a hash with at least 2 entries" unless options.is_a?(Hash) && options.size >= 2

      state = { situation: Scrubber.scrub_text(situation, max_chars: 14_000) }
      if args["evidence_files"].is_a?(Array) && !args["evidence_files"].empty?
        state[:evidence_files] = args["evidence_files"].first(5).map do |path|
          Scrubber.read_safe_file(path, max_bytes: 8_000)
        end
      end

      res = @client.ask(
        state: state,
        questions: {
          decision: {
            type: "choice",
            instructions: "#{Scrubber.scrub_text(question, max_chars: 500)} Decide strictly from the provided state.",
            criteria: Scrubber.scrub_value(options, max_chars: 500)
          }
        }
      )

      pick = res.dig("answers", "decision", "choice")
      conf = res.dig("answers", "decision", "confidence").to_f
      @audit_log&.record(tool: "decide", target: question[0, 80], verdict: pick, confidence: conf, cached: res["_cached"])
      res.merge(
        "low_confidence" => conf < LOW_CONFIDENCE,
        "policy_note" => conf < LOW_CONFIDENCE ? "Confidence #{conf.round(2)} < #{LOW_CONFIDENCE}; surface uncertainty and name the missing fact." : "Confidence #{conf.round(2)}."
      )
    end

    # Fixed-rubric "is this actually needed?" gate.
    # Claude supplies structured facts only; Ruby owns the rubric and verdict math.
    def worth_building(args)
      proposal = require_string(args, "proposal")
      trigger_evidence = require_string(args, "trigger_evidence")
      observed_in_prod = !!args.fetch("observed_in_prod")
      already_handled_by = require_string(args, "already_handled_by")
      no_code_option = require_string(args, "no_code_option")
      loc_estimate = args["loc_estimate"] ? args["loc_estimate"].to_i : nil
      reviewer_asked = !!args["reviewer_asked"]

      state = {
        proposal: Scrubber.scrub_text(proposal, max_chars: 2_000),
        trigger_evidence: Scrubber.scrub_text(trigger_evidence, max_chars: 4_000),
        observed_in_prod: observed_in_prod,
        already_handled_by: Scrubber.scrub_text(already_handled_by, max_chars: 2_000),
        no_code_option: Scrubber.scrub_text(no_code_option, max_chars: 2_000),
        loc_estimate: loc_estimate
      }.compact

      res = @client.ask(
        state: state,
        questions: {
          real_trigger: {
            type: "noul",
            instructions: "Does `trigger_evidence` plus `observed_in_prod` prove this failure has actually occurred in reality (not merely theoretical, doc-mentioned, or self-inflicted in a test setup)?",
            criteria: {
              true => "Concrete observed failure in production or on a real live run.",
              false => "Theoretical, only read in docs, never observed, or caused only by dev/test setup."
            }
          },
          impact_if_skipped: {
            type: "score",
            instructions: "If this proposal is NOT built, how severely does it hurt real customers in production?",
            criteria: [
              "No real impact: theoretical, cosmetic, or already prevented by existing code.",
              "Rare or minor inconvenience with a straightforward manual/admin/policy workaround.",
              "Recurring customer-facing failure or lost data/calls for an affected customer.",
              "Broad multi-customer outage, security vulnerability, or data corruption."
            ]
          },
          covered_elsewhere: {
            type: "noul",
            instructions: "Do `already_handled_by` or `no_code_option` already cover this adequately without adding new code?",
            criteria: {
              true => "Existing code, framework behavior, or a simple no-code process already handles it.",
              false => "Nothing else handles it; new code is the only real fix."
            }
          },
          proportional: {
            type: "choice",
            instructions: "Weighing `real_trigger`, `impact_if_skipped`, `covered_elsewhere`, and `loc_estimate`, what is the right minimalist engineering decision?",
            criteria: {
              "skip" => "Do not write code. Theoretical, never seen, or adequately covered elsewhere.",
              "one_liner" => "Only worth keeping if it is a tiny 1-3 line guard or comment, not new machinery.",
              "build" => "Worth building because it addresses a real, uncovered, material problem."
            }
          }
        }
      )

      answers = res["answers"] || {}
      verdict, reason = compute_worth_building_verdict(
        answers: answers,
        observed_in_prod: observed_in_prod,
        loc_estimate: loc_estimate,
        reviewer_asked: reviewer_asked
      )

      prop_conf = answers.dig("proportional", "confidence").to_f
      @audit_log&.record(
        tool: "worth_building",
        target: proposal[0, 80],
        verdict: verdict,
        confidence: prop_conf,
        cached: res["_cached"],
        meta: {
          observed_in_prod: observed_in_prod,
          impact: answers.dig("impact_if_skipped", "score")&.round(2)
        }
      )

      {
        "verdict" => verdict,
        "reason" => reason,
        "scores" => {
          "real_trigger" => answers["real_trigger"],
          "impact_if_skipped" => answers["impact_if_skipped"],
          "covered_elsewhere" => answers["covered_elsewhere"],
          "proportional" => answers["proportional"]
        },
        "_cached" => res["_cached"]
      }
    end

    # Disk-reading minimalist reviewer: reads the actual file, base framework files,
    # and real captures from disk (never relying on an LLM summary or sibling copies).
    def review_code(args)
      file_path = require_string(args, "file_path")
      target_file = Scrubber.read_safe_file(file_path, max_bytes: 50_000)
      raw_source = File.read(target_file[:path])

      base_paths = Array(args["base_files"]).first(6)
      base_raw_texts = []
      base_summaries = base_paths.map do |bp|
        info = Scrubber.read_safe_file(bp, max_bytes: 80_000)
        base_raw = File.read(info[:path])
        base_raw_texts << base_raw
        Scrubber.scrub_text(CodeInspector.summarize_base_file(base_raw, path: File.basename(info[:path]), max_chars: 4_500))
      end

      capture_paths = Array(args["capture_files"]).first(5)
      captures = capture_paths.map do |cp|
        info = Scrubber.read_safe_file(cp, max_bytes: 6_000)
        "CAPTURE #{File.basename(info[:path])}:\n#{info[:content]}"
      end

      methods = CodeInspector.extract_methods(raw_source)
      static_flags = CodeInspector.static_flags(raw_source, methods: methods, base_texts: base_raw_texts)

      focus = Array(args["focus_methods"]).map(&:to_s)
      flagged_lines = static_flags.map { |f| f[:line] }
      selected =
        if !focus.empty?
          methods.select { |m| focus.include?(m.name) }
        else
          methods.select do |m|
            m.line_count >= 3 ||
              (m.visibility == :private && m.call_count <= 1) ||
              flagged_lines.any? { |ln| ln >= m.start_line && ln <= m.end_line }
          end
        end

      # Cap to 25 methods per call so BridgeComponent + Client + DownloadAudioService are all covered
      selected = selected.first(25)
      context_text = Scrubber.scrub_text(args["context"].to_s, max_chars: 1_000)
      base_blob = base_summaries.join("\n\n")
      captures_blob = captures.empty? ? "(no real captures supplied)" : captures.join("\n\n")

      # Evaluate methods concurrently (4 threads) to keep latency low
      queue = Queue.new
      selected.each { |m| queue << m }
      results = []
      mutex = Mutex.new

      workers = [4, selected.size].min.times.map do
        Thread.new do
          while (m = begin; queue.pop(true); rescue ThreadError; nil; end)
            method_flags = static_flags.select { |f| f[:line] >= m.start_line && f[:line] <= m.end_line }
            r = evaluate_method(
              method: m,
              method_flags: method_flags,
              file_name: File.basename(target_file[:path]),
              context_text: context_text,
              base_blob: base_blob,
              captures_blob: captures_blob
            )
            mutex.synchronize { results << r }
          end
        end
      end
      workers.each(&:join)

      rank = { "DELETE" => 0, "INLINE" => 1, "COMMENT_OR_SIMPLIFY" => 2, "KEEP" => 3 }
      results.sort_by! { |r| [rank.fetch(r["verdict"], 9), r["start_line"]] }

      summary_counts = results.group_by { |r| r["verdict"] }.transform_values(&:size)
      @audit_log&.record(
        tool: "review_code",
        target: File.basename(target_file[:path]),
        verdict: summary_counts.map { |k, v| "#{k}:#{v}" }.join(","),
        meta: { static_flags: static_flags.size, methods_checked: results.size }
      )

      {
        "file" => target_file[:path],
        "methods_checked" => results.size,
        "summary" => summary_counts,
        "static_flags" => static_flags,
        "methods" => results
      }
    end

    def compute_worth_building_verdict(answers:, observed_in_prod:, loc_estimate:, reviewer_asked:)
      # System One `noul` returns a float probability in 0.0..1.0 (not a Ruby boolean).
      real_prob = noul_prob(answers["real_trigger"])
      impact = answers.dig("impact_if_skipped", "score").to_f
      covered_prob = noul_prob(answers["covered_elsewhere"])
      prop = answers.dig("proportional", "choice")
      prop_conf = answers.dig("proportional", "confidence").to_f

      if reviewer_asked
        return ["REVIEWER_ASK", "Reviewer explicitly requested this; review Jev scores to decide whether to implement or push back."]
      end

      if !observed_in_prod && real_prob <= 0.30 && impact < 2.0
        return ["SKIP", "No observed failure (real_trigger=#{real_prob.round(2)}) and impact if skipped is #{impact.round(2)}/3. Do not write speculative code."]
      end

      if covered_prob >= 0.70 && impact < 1.8
        return ["SKIP", "Already covered by existing code or no-code option (covered=#{covered_prob.round(2)}), impact #{impact.round(2)}/3."]
      end

      if prop == "skip" && prop_conf >= 0.6
        return ["SKIP", "Jev recommends skip (conf=#{prop_conf.round(2)}, impact=#{impact.round(2)}/3)."]
      end

      if prop == "one_liner" || (impact < 1.5 && loc_estimate && loc_estimate > 5)
        return ["ONE_LINER_ONLY", "Low impact (#{impact.round(2)}/3) for #{loc_estimate || '?'} LOC; only accept a 1-3 line fix or skip."]
      end

      if prop_conf < LOW_CONFIDENCE
        return ["ASK_USER", "Low confidence (#{prop_conf.round(2)} < #{LOW_CONFIDENCE}); surface the open fact to the user."]
      end

      ["BUILD", "Real, uncovered issue (impact=#{impact.round(2)}/3, conf=#{prop_conf.round(2)})."]
    end

    private

    def evaluate_method(method:, method_flags:, file_name:, context_text:, base_blob:, captures_blob:)
      state = {
        file: file_name,
        context: context_text,
        method_name: "#{method.owner}##{method.name}",
        visibility: method.visibility.to_s,
        call_count_in_file: method.call_count,
        static_flags: method_flags,
        method_code: Scrubber.scrub_text(method.source, max_chars: 4_000),
        base_rails_code: base_blob.empty? ? "(no base files supplied)" : base_blob,
        real_captures: captures_blob
      }

      res = @client.ask(
        state: state,
        questions: {
          redundant_with_base: {
            type: "noul",
            instructions: "Judging from `base_rails_code` and `static_flags`, does the base framework/model already do what `method_code` (or a line inside it) does, making it redundant or dead code?",
            criteria: {
              true => "Base code already handles this behavior or strips/ignores what this code sets.",
              false => "Base code does not handle this; the integration must do it."
            }
          },
          theoretical_guard: {
            type: "noul",
            instructions: "Does `method_code` add defensive guards, deduplication, filtering, token refresh, or retry machinery that is NOT required by `real_captures`?",
            criteria: {
              true => "Adds speculative/theoretical protection not shown to be needed by real captures.",
              false => "Only handles observed behavior or required protocol/auth mechanics."
            }
          },
          unexplained_surprise: {
            type: "noul",
            instructions: "Would a senior Rails reviewer reading `method_code` cold ask 'what is going on here?' or 'why does this helper exist?' (e.g., single-use private helper, surprising `.first` or magic constant, unexplained override of a base field)?",
            criteria: {
              true => "Likely to trigger a reviewer question as written.",
              false => "Clear, minimal, and self-explanatory as written."
            }
          },
          action: {
            type: "choice",
            instructions: "As a minimalist senior reviewer who values deleting unnecessary code above all else, what should happen to `method_code`?",
            criteria: {
              "delete" => "Remove the method or its redundant/speculative lines (already handled by base code, dead key, or theoretical guard).",
              "inline" => "Single-use private helper or unnecessary wrapper; fold into its caller.",
              "comment_or_simplify" => "Behavior is needed, but simplify it or add one concise line explaining a non-obvious override/behavior.",
              "keep" => "Minimal, necessary, and clean; leave as is."
            }
          }
        }
      )

      ans = res["answers"] || {}
      action = ans.dig("action", "choice") || "keep"
      action_conf = ans.dig("action", "confidence").to_f
      red_prob = noul_prob(ans["redundant_with_base"])
      theo_prob = noul_prob(ans["theoretical_guard"])
      surp_prob = noul_prob(ans["unexplained_surprise"])

      static_kinds = method_flags.map { |f| f[:kind] }
      verdict =
        if static_kinds.include?("dead_key_stripped_by_base")
          "DELETE"
        elsif method.visibility == :private && method.call_count <= 1 && action != "delete"
          "INLINE"
        elsif action == "delete" || red_prob >= 0.70 || theo_prob >= 0.70
          "DELETE"
        elsif action == "inline"
          "INLINE"
        elsif action == "comment_or_simplify" || surp_prob >= 0.75
          "COMMENT_OR_SIMPLIFY"
        else
          "KEEP"
        end

      {
        "method" => "#{method.owner}##{method.name}",
        "visibility" => method.visibility.to_s,
        "start_line" => method.start_line,
        "end_line" => method.end_line,
        "call_count" => method.call_count,
        "verdict" => verdict,
        "action_choice" => action,
        "action_confidence" => action_conf.round(2),
        "flags" => {
          "redundant_with_base" => red_prob.round(2),
          "theoretical_guard" => theo_prob.round(2),
          "unexplained_surprise" => surp_prob.round(2)
        },
        "static_flags" => method_flags,
        "_cached" => res["_cached"]
      }
    end

    def noul_prob(entry)
      val = entry.is_a?(Hash) ? entry["noul"] : entry
      return 1.0 if val == true
      return 0.0 if val == false || val.nil?

      val.to_f
    end

    def require_string(args, key)
      val = args[key]
      raise ArgumentError, "#{key} is required" if val.nil? || val.to_s.strip.empty?

      val.to_s
    end

    def fact_check_note(verdict, conf)
      case verdict
      when "contradicted" then "CONTRADICTED (#{conf.to_f.round(2)}): fix or cut this claim."
      when "not_enough_evidence" then "NOT ENOUGH EVIDENCE (#{conf.to_f.round(2)}): label as a guess or fetch primary source."
      else "Supported (#{conf.to_f.round(2)})."
      end
    end
  end
end
