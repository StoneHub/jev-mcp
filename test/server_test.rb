# frozen_string_literal: true

require "minitest/autorun"
require "stringio"
require "tmpdir"
require "json"
require_relative "../server"

class JevMcpTest < Minitest::Test
  def test_scrubber_strips_pii_and_secrets
    raw = <<~TEXT
      Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig
      client_secret="supersecretvalue123"
      token=xoxb-12345678901234567890
      email jane.doe@example.com phone (555) 123-4567
      account_id: 942 uuid 550e8400-e29b-41d4-a716-446655440000
      url https://api.example.com/download?access_token=abc123&foo=bar
    TEXT

    scrubbed = JevMcp::Scrubber.scrub_text(raw)
    refute_includes scrubbed, "eyJhbGci"
    refute_includes scrubbed, "supersecretvalue123"
    refute_includes scrubbed, "xoxb-12345678901234567890"
    refute_includes scrubbed, "jane.doe@example.com"
    refute_includes scrubbed, "555) 123-4567"
    refute_includes scrubbed, "942"
    refute_includes scrubbed, "550e8400-e29b-41d4-a716-446655440000"
    refute_includes scrubbed, "access_token=abc123"
    assert_includes scrubbed, "[email]"
    assert_includes scrubbed, "[phone]"
    assert_includes scrubbed, "[uuid]"
    assert_includes scrubbed, "https://api.example.com/download?[query]"
  end

  def test_read_safe_file_blocks_secrets_and_outside_roots
    Dir.mktmpdir do |dir|
      env_path = File.join(dir, ".env.local")
      File.write(env_path, "SECRET=123\n")
      assert_raises(SecurityError) { JevMcp::Scrubber.read_safe_file(env_path) }

      creds_dir = File.join(dir, "creds")
      Dir.mkdir(creds_dir)
      cred_file = File.join(creds_dir, "provider.txt")
      File.write(cred_file, "token=abc\n")
      assert_raises(SecurityError) { JevMcp::Scrubber.read_safe_file(cred_file) }

      assert_raises(SecurityError) { JevMcp::Scrubber.read_safe_file("/etc/hosts") }

      ok_file = File.join(dir, "sample.rb")
      File.write(ok_file, "line1\nline2\nline3\n")
      res = JevMcp::Scrubber.read_safe_file(ok_file, start_line: 2, end_line: 3)
      assert_equal "2: line2\n3: line3\n", res[:content]
    end
  end

  def test_code_inspector_catches_bloat_and_stripped_keys
    sample = <<~RUBY
      module Adapters::Acme
        class Handler
          def receive(raw)
            return unless signed?(raw)
            transform_started(raw)
          end

          def transform_started(c)
            { id: c["id"], status: c["status"] }
          end

          def transform_ended(c)
            { id: c["id"], duration: c["dur"], name: helper_once(c) }
          end

          private

          def signed?(raw)
            !raw.nil?
          end

          def helper_once(c)
            c["name"]
          end
        end
      end
    RUBY

    base = "safe_attrs = attrs.without(:id, :attributes, :duration)\n"
    methods = JevMcp::CodeInspector.extract_methods(sample)
    flags = JevMcp::CodeInspector.static_flags(sample, methods: methods, base_texts: [base])
    kinds = flags.map { |f| f[:kind] }

    assert_includes kinds, "multiple_transforms"
    assert_includes kinds, "dead_key_stripped_by_base"
    assert_includes kinds, "single_use_private_method"
    refute_includes kinds, "unused_private_method"
  end

  def test_client_caches_identical_requests
    Dir.mktmpdir do |cache_dir|
      calls = 0
      transport = lambda do |_payload|
        calls += 1
        { "answers" => { "verdict" => { "choice" => "supported", "confidence" => 0.95 } } }
      end

      client = JevMcp::Client.new(api_key: "test", cache_dir: cache_dir, transport: transport)
      r1 = client.ask(state: { a: 1 }, questions: { q: { type: "choice" } })
      r2 = client.ask(state: { a: 1 }, questions: { q: { type: "choice" } })

      assert_equal 1, calls
      assert_equal false, r1["_cached"]
      assert_equal true, r2["_cached"]
    end
  end

  def test_worth_building_policy_skips_theoretical_low_impact
    transport = lambda do |_payload|
      {
        "answers" => {
          "real_trigger" => { "type" => "noul", "noul" => 0.01 },
          "impact_if_skipped" => { "score" => 0.16 },
          "covered_elsewhere" => { "type" => "noul", "noul" => 0.78 },
          "proportional" => { "choice" => "skip", "confidence" => 0.98 }
        }
      }
    end
    policy = JevMcp::Policy.new(client: JevMcp::Client.new(api_key: "test", transport: transport))
    res = policy.worth_building(
      "proposal" => "Add login failure circuit breaker",
      "trigger_evidence" => "none - read in vendor docs",
      "observed_in_prod" => false,
      "already_handled_by" => "credential check already runs on save",
      "no_code_option" => "admin unblocks IP in provider portal",
      "loc_estimate" => 15
    )

    assert_equal "SKIP", res["verdict"]
  end

  def test_worth_building_policy_builds_real_high_impact
    transport = lambda do |_payload|
      {
        "answers" => {
          "real_trigger" => { "type" => "noul", "noul" => 0.95 },
          "impact_if_skipped" => { "score" => 2.4 },
          "covered_elsewhere" => { "type" => "noul", "noul" => 0.10 },
          "proportional" => { "choice" => "build", "confidence" => 0.92 }
        }
      }
    end
    policy = JevMcp::Policy.new(client: JevMcp::Client.new(api_key: "test", transport: transport))
    res = policy.worth_building(
      "proposal" => "Ignore duplicate state events after completion",
      "trigger_evidence" => "Captured log shows 5-7 state events per transaction, one after completion",
      "observed_in_prod" => true,
      "already_handled_by" => "nothing",
      "no_code_option" => "none",
      "loc_estimate" => 2
    )

    assert_equal "BUILD", res["verdict"]
  end

  def test_review_code_forces_delete_on_stripped_key_and_inline_on_single_use_private
    Dir.mktmpdir do |dir|
      target = File.join(dir, "adapter.rb")
      base = File.join(dir, "base_sync.rb")
      File.write(base, "safe_attrs = attrs.without(:id, :attributes, :duration)\n")
      File.write(target, <<~RUBY)
        class Adapter
          def transform_end(c)
            { id: c["id"], duration: c["dur"], name: one_shot(c) }
          end

          private

          def one_shot(c)
            c["name"]
          end
        end
      RUBY

      transport = lambda do |_payload|
        {
          "answers" => {
            "redundant_with_base" => { "type" => "noul", "noul" => 0.2 },
            "theoretical_guard" => { "type" => "noul", "noul" => 0.2 },
            "unexplained_surprise" => { "type" => "noul", "noul" => 0.2 },
            "action" => { "choice" => "keep", "confidence" => 0.8 }
          }
        }
      end

      policy = JevMcp::Policy.new(client: JevMcp::Client.new(api_key: "test", transport: transport))
      res = policy.review_code("file_path" => target, "base_files" => [base])

      by_name = res["methods"].each_with_object({}) { |m, h| h[m["method"]] = m }
      assert_equal "DELETE", by_name["Adapter#transform_end"]["verdict"]
      assert_equal "INLINE", by_name["Adapter#one_shot"]["verdict"]
    end
  end

  def test_json_rpc_server_end_to_end
    Dir.mktmpdir do |dir|
      evidence = File.join(dir, "note.txt")
      File.write(evidence, "Provider delivered 6 events.\n")

      transport = lambda do |_payload|
        { "answers" => { "verdict" => { "choice" => "supported", "confidence" => 0.99 } } }
      end
      policy = JevMcp::Policy.new(client: JevMcp::Client.new(api_key: "test", transport: transport))

      input = [
        { jsonrpc: "2.0", id: 1, method: "initialize", params: {} },
        { jsonrpc: "2.0", id: 2, method: "tools/list" },
        { jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "fact_check", arguments: { claim: "6 events arrived", evidence_file: evidence } } },
        { jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "fact_check", arguments: { claim: "x", evidence_file: "/etc/hosts" } } }
      ].map { |m| JSON.generate(m) }.join("\n") + "\n"

      out = StringIO.new
      JevMcpServer.new(policy: policy, io_in: StringIO.new(input), io_out: out).run
      replies = out.string.lines.map { |l| JSON.parse(l) }

      assert_equal "0.2.0", replies[0].dig("result", "serverInfo", "version")
      tool_names = replies[1].dig("result", "tools").map { |t| t["name"] }
      assert_equal %w[fact_check decide worth_building review_code], tool_names

      fc_body = JSON.parse(replies[2].dig("result", "content", 0, "text"))
      assert_equal "supported", fc_body.dig("answers", "verdict", "choice")

      assert_equal true, replies[3].dig("result", "isError")
      assert_includes replies[3].dig("result", "content", 0, "text"), "outside allowed roots"
    end
  end
end
