# frozen_string_literal: true

require "json"
require "uri"

module Support
  # A fake Fox Login for the discovery tests: serves +doc+ (or +doc_status+, or a network error)
  # at the discovery path of every host, with an ETag and If-None-Match -> 304, and answers API
  # calls from +routes+ keyed "METHOD host/path" or "METHOD /path" (the path as sent,
  # percent-encoded); a route is [status, body] or a lambda taking the call. Records every request.
  class FakeFox
    Call = Struct.new(:method, :url, :headers, :body) do
      def uri
        URI.parse(url)
      end

      def host_path
        "#{uri.host}#{uri.port && uri.port != uri.default_port ? ":#{uri.port}" : ''}#{uri.path}"
      end
    end

    attr_accessor :doc, :doc_status, :network_error, :etag, :cache_control, :routes
    attr_reader :calls

    def initialize(doc = nil, routes = {})
      @doc = doc
      @routes = routes
      @doc_status = nil
      @network_error = false
      @etag = "v1"
      @cache_control = "public, max-age=300"
      @calls = []
    end

    def call(method, url, headers: {}, body: nil)
      record = Call.new(method, url, headers, body)
      @calls << record
      uri = record.uri
      if uri.path == FoxLogin::Discovery::PATH
        raise Errno::ECONNREFUSED, "connection refused" if @network_error
        if @doc_status
          return FoxLogin::HttpResponse.new(status: @doc_status, body: '{"error":{"code":"discovery_unavailable","message":"x"}}')
        end

        etag = "\"#{@etag}\""
        response_headers = { "ETag" => etag, "Cache-Control" => @cache_control }
        return FoxLogin::HttpResponse.new(status: 304, headers: response_headers) if headers["if-none-match"] == etag

        return FoxLogin::HttpResponse.new(status: 200, headers: response_headers, body: JSON.generate(@doc))
      end

      route = @routes["#{method} #{record.host_path}"] || @routes["#{method} #{uri.path}"]
      unless route
        return FoxLogin::HttpResponse.new(
          status: 404, body: JSON.generate({ "error" => { "code" => "not_found", "message" => "#{method} #{record.host_path}" } })
        )
      end
      status, answer = route.respond_to?(:call) ? route.call(record) : route
      FoxLogin::HttpResponse.new(status: status, body: status == 204 ? nil : JSON.generate(answer))
    end

    def docs
      @calls.select { |c| c.uri.path == FoxLogin::Discovery::PATH }
    end

    # host/path of every API call.
    def api
      @calls.reject { |c| c.uri.path == FoxLogin::Discovery::PATH }.map { |c| "#{c.uri.host}#{c.uri.path}" }
    end

    def doc_hosts
      docs.map { |c| c.uri.host }
    end
  end
end
