#!/usr/bin/env ruby
# frozen_string_literal: true

# Local stdio MCP server wrapping TypeSafe's Jev (System One) for calibrated
# fact-checking, decisions, minimalist "worth building" gates, and disk-backed code review.
#
# Key: TYPESAFE_API_KEY from env, else $JEV_ENV_FILE or ~/.config/jev.env. Never logged.
# PII & secrets are scrubbed before leaving this machine; sensitive files are blocked.

require "json"
require_relative "lib/jev_client"
require_relative "lib/scrubber"
require_relative "lib/policy"
require_relative "lib/audit_log"

ROOT = __dir__

TOOLS = [
  {
    name: "fact_check",
    description: "Independent check from Jev (TypeSafe) of one claim against source text or a local file on disk. Call on load-bearing claims before telling the user they are checked or putting them in a draft/PR. Prefer `evidence_file` (+ optional start_line/end_line) so Ruby reads the real file instead of a summary. Returns supported / contradicted / not_enough_evidence with odds.",
    inputSchema: {
      type: "object",
      properties: {
        claim: { type: "string", description: "The single claim to check, one sentence." },
        evidence: { type: "string", description: "Raw source text (optional if evidence_file is given)." },
        evidence_file: { type: "string", description: "Absolute path to a local source file (code, log, capture) read directly from disk." },
        start_line: { type: "integer", description: "Optional 1-based start line for evidence_file." },
        end_line: { type: "integer", description: "Optional 1-based end line for evidence_file." }
      },
      required: %w[claim]
    }
  },
  {
    name: "decide",
    description: "Independent second opinion from Jev (TypeSafe) on a general choice with 2+ options. Put raw facts in `situation` (or pass `evidence_files` to read from disk) and write neutral option descriptions. For 'should we build this code/guard?' decisions, use `worth_building` instead so the rubric is fixed.",
    inputSchema: {
      type: "object",
      properties: {
        situation: { type: "string", description: "The raw facts Jev should decide from." },
        question: { type: "string", description: "What to decide, one sentence." },
        options: {
          type: "object",
          description: "Option name to a one-line neutral description of when it is right. Two or more.",
          additionalProperties: { type: "string" }
        },
        evidence_files: {
          type: "array",
          items: { type: "string" },
          description: "Optional local file paths read from disk as supporting evidence."
        }
      },
      required: %w[situation question options]
    }
  },
  {
    name: "worth_building",
    description: "Fixed-rubric 'is this actually needed?' gate. Call BEFORE recommending or writing any new guard, defensive check, refactor, or fix. You supply only structured facts; Ruby owns the rubric and verdict policy (SKIP / ONE_LINER_ONLY / BUILD / REVIEWER_ASK / ASK_USER). If verdict is SKIP, list the item as skipped instead of proposing work.",
    inputSchema: {
      type: "object",
      properties: {
        proposal: { type: "string", description: "What code, guard, or feature is being proposed." },
        trigger_evidence: { type: "string", description: "Exact observed failure (Honeybadger fault, log line, capture) or 'none - theoretical/docs only'." },
        observed_in_prod: { type: "boolean", description: "True ONLY if this failure has actually been observed in production or a real live run." },
        already_handled_by: { type: "string", description: "What existing code, base class, model callback, or vendor behavior already does (or 'nothing')." },
        no_code_option: { type: "string", description: "Non-code alternative such as admin UI step, env var, policy, or vendor alert (or 'none')." },
        loc_estimate: { type: "integer", description: "Estimated net lines of code added." },
        reviewer_asked: { type: "boolean", description: "True if a human reviewer explicitly requested this change on the PR." }
      },
      required: %w[proposal trigger_evidence observed_in_prod already_handled_by no_code_option]
    }
  },
  {
    name: "review_code",
    description: "Disk-backed minimalist code review. Ruby reads `file_path`, optional `base_files` (base classes/controllers/models — avoid sibling integrations), and optional `capture_files` directly from disk, runs deterministic static bloat checks, and scores every method against fixed criteria (redundant_with_base, theoretical_guard, unexplained_surprise -> DELETE / INLINE / COMMENT_OR_SIMPLIFY / KEEP).",
    inputSchema: {
      type: "object",
      properties: {
        file_path: { type: "string", description: "Absolute path to the source file under review." },
        base_files: {
          type: "array",
          items: { type: "string" },
          description: "Paths to base classes/rails/models this file plugs into (not sibling integrations)."
        },
        capture_files: {
          type: "array",
          items: { type: "string" },
          description: "Paths to real captured payloads or dev logs proving vendor behavior."
        },
        context: { type: "string", description: "One-sentence description of what this file is for." },
        focus_methods: {
          type: "array",
          items: { type: "string" },
          description: "Optional list of specific method names to inspect; omit to scan all non-trivial methods."
        }
      },
      required: %w[file_path]
    }
  }
].freeze

class JevMcpServer
  def initialize(policy:, io_in: $stdin, io_out: $stdout)
    @policy = policy
    @in = io_in
    @out = io_out
  end

  def dispatch_tool(name, args)
    case name
    when "fact_check" then @policy.fact_check(args)
    when "decide" then @policy.decide(args)
    when "worth_building" then @policy.worth_building(args)
    when "review_code" then @policy.review_code(args)
    else
      raise ArgumentError, "unknown tool #{name}"
    end
  end

  def handle_message(msg)
    id = msg["id"]
    case msg["method"]
    when "initialize"
      reply(id, {
        protocolVersion: msg.dig("params", "protocolVersion") || "2025-06-18",
        capabilities: { tools: {} },
        serverInfo: { name: "jev", version: "0.2.0" }
      })
    when "notifications/initialized"
      nil
    when "ping"
      reply(id, {})
    when "tools/list"
      reply(id, { tools: TOOLS })
    when "tools/call"
      begin
        out = dispatch_tool(msg.dig("params", "name"), msg.dig("params", "arguments") || {})
        reply(id, { content: [{ type: "text", text: JSON.pretty_generate(out) }] })
      rescue StandardError, SecurityError => e
        reply(id, { content: [{ type: "text", text: "Jev error: #{e.message}" }], isError: true })
      end
    else
      reply(id, error: { code: -32601, message: "method not found" }) if id
    end
  end

  def run
    @in.each_line do |line|
      next if line.strip.empty?

      begin
        handle_message(JSON.parse(line))
      rescue JSON::ParserError => e
        warn "bad input: #{e.message}"
      end
    end
  end

  private

  def reply(id, result = nil, error: nil)
    msg = { jsonrpc: "2.0", id: id }
    error ? msg[:error] = error : msg[:result] = result
    @out.puts(JSON.generate(msg))
    @out.flush
  end
end

if $PROGRAM_NAME == __FILE__
  client = JevMcp::Client.new(cache_dir: File.join(ROOT, "cache"))
  audit_log = JevMcp::AuditLog.new(File.join(ROOT, "history.jsonl"))
  policy = JevMcp::Policy.new(client: client, audit_log: audit_log)
  JevMcpServer.new(policy: policy).run
end
