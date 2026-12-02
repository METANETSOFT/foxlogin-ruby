# frozen_string_literal: true

module FoxLogin
  # Where the session (refresh token and user) is kept between process runs.
  # Any object implementing #get(key), #set(key, value) and #remove(key)
  # works -- there is no base class to inherit from.
  #
  # Keeps the session in memory only: gone when the process exits. The safe
  # default -- nothing is written to disk.
  class MemoryStorage
    def initialize
      @mutex = Mutex.new
      @data = {}
    end

    def get(key)
      @mutex.synchronize { @data[key] }
    end

    def set(key, value)
      @mutex.synchronize { @data[key] = value }
    end

    def remove(key)
      @mutex.synchronize { @data.delete(key) }
    end
  end
end
