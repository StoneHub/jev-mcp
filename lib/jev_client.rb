# frozen_string_literal: true

require "digest"
require "fileutils"
require "json"
require "net/http"
require "uri"

module JevMcp
  # HTTP client for TypeSafe's System One (Jev) API with timeouts, single retry on
  # transient errors, and content-addressed disk caching.
  class Client
    ENDPOINT = URI("https://api.typesafe.ai/v1/systemone")
    DEFAULT_ENV_FILE = File.expand_path("~/.config/jev.env")
    DEFAULT_MODEL = "jev-latest"

    def initialize(api_key: nil, cache_dir: nil, model: DEFAULT_MODEL, transport: nil, env_file: nil)
      @api_key = api_key
      @cache_dir = cache_dir
      @model = model
      @transport = transport
      @env_file = env_file || ENV["JEV_ENV_FILE"] || DEFAULT_ENV_FILE
    end

    def ask(state:, questions:, use_cache: true)
      payload = { model: @model, state: state, questions: questions }
      cache_path = cache_file_for(payload)

      if use_cache && cache_path && File.exist?(cache_path)
        return JSON.parse(File.read(cache_path)).merge("_cached" => true)
      end

      result = @transport ? @transport.call(payload) : http_post_with_retry(payload)

      if use_cache && cache_path
        FileUtils.mkdir_p(File.dirname(cache_path))
        File.write(cache_path, JSON.generate(result))
      end

      result.merge("_cached" => false)
    end

    private

    def resolve_api_key
      return @api_key if @api_key && !@api_key.empty?

      @api_key = ENV["TYPESAFE_API_KEY"]
      if (@api_key.nil? || @api_key.empty?) && @env_file && File.exist?(@env_file)
        @api_key = File.foreach(@env_file)
          .map(&:strip)
          .find { |l| l.start_with?("TYPESAFE_API_KEY=") }
          &.split("=", 2)&.last&.delete("\"'")
      end

      raise "TYPESAFE_API_KEY not found in env or #{@env_file}" if @api_key.nil? || @api_key.empty?

      @api_key
    end

    def cache_file_for(payload)
      return nil unless @cache_dir

      digest = Digest::SHA256.hexdigest(JSON.generate(payload))[0, 20]
      File.join(@cache_dir, "#{digest}.json")
    end

    def http_post_with_retry(payload)
      attempts = 0
      begin
        attempts += 1
        req = Net::HTTP::Post.new(
          ENDPOINT,
          "Authorization" => "Bearer #{resolve_api_key}",
          "Content-Type" => "application/json"
        )
        req.body = JSON.generate(payload)
        res = Net::HTTP.start(
          ENDPOINT.host,
          ENDPOINT.port,
          use_ssl: true,
          open_timeout: 10,
          read_timeout: 45
        ) { |http| http.request(req) }

        if res.code.to_i >= 500 && attempts < 2
          sleep 0.5
          raise Net::ReadTimeout, "transient #{res.code}"
        end

        raise "TypeSafe #{res.code}: #{res.body.to_s[0, 300]}" unless res.is_a?(Net::HTTPSuccess)

        JSON.parse(res.body)
      rescue Net::OpenTimeout, Net::ReadTimeout, Errno::ECONNRESET => e
        retry if attempts < 2
        raise "TypeSafe request failed after #{attempts} attempts: #{e.message}"
      end
    end
  end
end
