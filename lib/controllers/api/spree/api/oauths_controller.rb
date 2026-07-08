# frozen_string_literal: true

module Spree
  module Api
    class OauthsController < BaseController
      skip_before_action :authenticate_user

      # grant_type => warden strategy to attempt.
      GRANT_STRATEGIES = {
        'password' => :solidus_jwt_password,
        'refresh_token' => :solidus_jwt_refresh_token
      }.freeze

      # grant_type => params that must be present (blank => 400 invalid_request).
      GRANT_REQUIRED_PARAMS = {
        'password' => %i[username password],
        'refresh_token' => %i[refresh_token]
      }.freeze

      # grant_type => i18n message keys (scope: solidus_jwt) for each failure kind.
      # `missing` renders under error_code invalid_request; `rejected` under invalid_grant.
      GRANT_MESSAGE_KEYS = {
        'password' => { missing: :missing_password_credentials, rejected: :invalid_credentials },
        'refresh_token' => { missing: :missing_refresh_token, rejected: :invalid_refresh_token }
      }.freeze

      def token
        grant_type = params[:grant_type].to_s
        strategy = GRANT_STRATEGIES[grant_type]

        return render_token_error(:bad_request, 'unsupported_grant_type', :unsupported_grant_type) if strategy.nil?

        if GRANT_REQUIRED_PARAMS.fetch(grant_type).any? { |name| params[name].blank? }
          return render_token_error(:bad_request, 'invalid_request', GRANT_MESSAGE_KEYS.dig(grant_type, :missing))
        end

        authenticate_and_respond(strategy, grant_type)
      end

      private

      def authenticate_and_respond(strategy, grant_type)
        result = catch(:warden) do
          warden.authenticate(strategy)
        end

        case result
        when Spree::User
          render json: token_response_json(result, grant_type: grant_type)
        when Hash
          # Devise halted authentication with a specific failure (e.g. a locked account).
          # Preserve the gem's original devise.failure message and tag the machine code.
          render status: :unauthorized, json: {
            error: I18n.t(result[:message], scope: 'devise.failure'),
            error_code: 'invalid_grant'
          }
        else
          render_token_error(:unauthorized, 'invalid_grant', GRANT_MESSAGE_KEYS.dig(grant_type, :rejected))
        end
      end

      # `error` is the human-readable, i18n-driven message (consuming apps override copy
      # via their own locale files); `error_code` is the stable machine string.
      def render_token_error(status, error_code, message_key)
        render status: status, json: {
          error: I18n.t(message_key, scope: 'solidus_jwt'),
          error_code: error_code
        }
      end

      def token_response_json(user, grant_type:)
        expires_in = SolidusJwt::Config.jwt_expiration

        {
          token_type: 'bearer',
          access_token: user.generate_jwt(expires_in: expires_in),
          expires_in: expires_in,
          refresh_token: refresh_token_for(user, grant_type: grant_type)
        }
      end

      def refresh_token_for(user, grant_type:)
        # Non-rotating refresh: echo the token the client presented instead of minting a
        # new one, so a client that cannot reliably persist a rotated token is never
        # stranded. The strategy leaves it active in this mode. Any other case (password
        # grant, or rotation enabled) mints a fresh token as before.
        if grant_type == 'refresh_token' && !SolidusJwt::Config.rotate_refresh_tokens
          return params[:refresh_token]
        end

        generate_refresh_token_for(user)
      end

      def generate_refresh_token_for(user)
        token_resource = user.auth_tokens.create!
        token_resource.token
      end
    end
  end
end
