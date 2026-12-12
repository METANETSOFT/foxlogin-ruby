# frozen_string_literal: true

require "json"
require "uri"

module Support
  # A fake FoxLogin transport: routes requests by URL path, records every
  # call, and returns canned (or dynamically computed) responses. Same shape
  # as the JS reference's mockFetch / the Python tests' make_mock_transport.
  class MockTransport
    Call = Struct.new(:method, :url, :path, :headers, :body) do
      def json_body
        body ? JSON.parse(body) : nil
      end
    end

    attr_reader :calls

    def initialize(routes = {})
      @routes = routes
      @calls = []
    end

    def call(method, url, headers: {}, body: nil)
      path = URI.parse(url).path
      # No discovery document (SDK contract 0.11): the built-in hosts and paths. Not recorded.
      return FoxLogin::HttpResponse.new(status: 404, body: '{"error":{"code":"not_found","message":"no"}}') if path == FoxLogin::Discovery::PATH
      record = Call.new(method, url, path, headers, body)
      @calls << record

      route = @routes[path]
      return FoxLogin::HttpResponse.new(
        status: 404, body: JSON.generate({ "error" => { "code" => "not_found", "message" => "nope" } })
      ) unless route

      result = route.respond_to?(:call) ? route.call(record) : route
      status = result[:status] || 200
      response_headers = result[:headers] || {}
      if status == 204
        FoxLogin::HttpResponse.new(status: status, headers: response_headers)
      else
        FoxLogin::HttpResponse.new(status: status, headers: response_headers, body: JSON.generate(result[:body]))
      end
    end
  end
end
