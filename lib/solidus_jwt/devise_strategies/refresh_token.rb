# frozen_string_literal: true

module SolidusJwt
  module DeviseStrategies
    class RefreshToken < Base
      def authenticate!
        return fail!(:invalid) if resource.nil? || resource.user.nil?

        block = proc do
          next false unless resource.honor?

          # When rotation is enabled, mark the refresh token stale for one-time use.
          # When disabled, honor the token but leave it active so it stays reusable
          # (the controller then echoes the same token instead of minting a new one).
          if SolidusJwt::Config.rotate_refresh_tokens
            # rubocop:disable Rails/SkipsModelValidations
            resource.update_columns(active: false)
            # rubocop:enable Rails/SkipsModelValidations
          end

          true
        end

        if resource.user.valid_for_authentication?(&block)
          return success!(resource.user)
        end

        fail!(:invalid)
      end

      private

      def resource
        @resource ||= SolidusJwt::Token.find_by(auth_hash)
      end

      def auth_hash
        { auth_type: :refresh, token: refresh_token }
      end

      def refresh_token
        params[:refresh_token]
      end

      def valid_grant_type?
        grant_type == 'refresh_token'
      end

      def valid_params?
        refresh_token.present?
      end
    end
  end
end

Warden::Strategies.add(:solidus_jwt_refresh_token, SolidusJwt::DeviseStrategies::RefreshToken)
