# frozen_string_literal: true

require "net/http"
require "json"
require "uri"

module FoxLogin
  # A transport only needs to respond to #call(method, url, headers:, body:)
  # and return a FoxLogin::HttpResponse (or anything with #status, #header
  # and #body). Inject your own in tests instead of making real requests.
  class HttpResponse
    attr_reader :status, :body

    def initialize(status:, headers: {}, body: nil)
      @status = status
      @headers = headers.each_with_object({}) { |(k, v), h| h[k.to_s.downcase] = v }
      @body = body
    end

    def header(name)
      @headers[name.to_s.downcase]
    end
  end

  # Default transport: plain Net::HTTP, one connection per call.
  class NetHttpTransport
    def initialize(open_timeout: 10, read_timeout: 30)
      @open_timeout = open_timeout
      @read_timeout = read_timeout
    end

    def call(method, url, headers: {}, body: nil)
      uri = URI.parse(url)
      http = Net::HTTP.new(uri.host, uri.port)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = @open_timeout
      http.read_timeout = @read_timeout

      request_class = Net::HTTP.const_get(method.to_s.capitalize)
      request = request_class.new(uri)
      headers.each { |k, v| request[k] = v }
      request.body = body if body

      response = http.request(request)
      HttpResponse.new(status: response.code.to_i, headers: response.each_header.to_h, body: response.body)
    end
  end

  # JSON request helpers shared by the client and admin client. Not part of
  # the public API.
  module Http
    NO_BODY = :__foxlogin_no_body__

    class << self
      def request(transport, method, url, headers:, json_body: NO_BODY)
        send_headers = { "accept" => "application/json" }.merge(headers)
        body = nil
        if json_body != NO_BODY
          send_headers["content-type"] = "application/json"
          body = JSON.generate(json_body)
        end

        response = perform(transport, method, url, send_headers, body)
        raise_for_error(response)
        parse_json(response)
      end

      def raise_for_error(response)
        return if response.status >= 200 && response.status < 300

        error = parse_error_body(response)
        raise FoxLogin::Error.new(
          status: response.status,
          code: error["code"].is_a?(String) ? error["code"] : "http_error",
          message: error["message"].is_a?(String) ? error["message"] : "HTTP #{response.status}",
          retryable: !!error["retryable"] || response.status == 429 || response.status >= 500,
          retry_after: retry_after(response),
          region: error["region"].is_a?(String) ? error["region"] : nil,
          details: error["details"].is_a?(Hash) ? error["details"] : {}
        )
      end

      def parse_json(response)
        return nil if response.status == 204 || response.body.nil? || response.body.empty?

        JSON.parse(response.body)
      rescue JSON::ParserError
        nil
      end

      private

      def perform(transport, method, url, headers, body)
        transport.call(method, url, headers: headers, body: body)
      rescue FoxLogin::Error
        raise
      rescue StandardError => e
        raise FoxLogin::Error.new(
          status: 0,
          code: "network_error",
          message: "Could not reach Fox Login: #{e.message}",
          retryable: true
        )
      end

      def parse_error_body(response)
        body = parse_json(response)
        body.is_a?(Hash) && body["error"].is_a?(Hash) ? body["error"] : {}
      end

      def retry_after(response)
        value = response.header("retry-after")
        return nil if value.nil?

        Float(value)
      rescue ArgumentError, TypeError
        nil
      end
    end
  end
end
