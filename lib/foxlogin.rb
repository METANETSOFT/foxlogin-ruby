# frozen_string_literal: true

# Fox Login SDK: hosted login where each user's data is stored in their own
# region (EU or Türkiye).
#
#   require "foxlogin"          # everything (FoxLogin::Client, FoxLogin::Server, ...)
#
# Or one side only:
#
#   require "foxlogin/frontend" # FoxLogin::Frontend (publishable key); features in foxlogin/frontend/*
#   require "foxlogin/server"   # FoxLogin::Server (= FoxLogin::Admin), FoxLogin.verify_token
#
#   fox = FoxLogin::Client.new(publishable_key: "pk_live_tr_...")
#   fox.sign_up(email: email, password: password, country: "TR")
module FoxLogin
end

require_relative "foxlogin/version"
require_relative "foxlogin/constants"
require_relative "foxlogin/errors"
require_relative "foxlogin/region"
require_relative "foxlogin/validate"
require_relative "foxlogin/http"
require_relative "foxlogin/storage"
require_relative "foxlogin/discovery"
require_relative "foxlogin/jwks_cache"
require_relative "foxlogin/server"
require_relative "foxlogin/frontend"
require_relative "foxlogin/client"
require_relative "foxlogin/admin"
