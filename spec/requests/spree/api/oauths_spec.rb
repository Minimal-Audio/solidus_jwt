# frozen_string_literal: true

require 'spec_helper'
require 'spree/testing_support/factories/user_factory'

RSpec.describe 'Token Retrieval', type: :request do
  subject(:json) { JSON.parse(response.body) }

  let(:user) { FactoryBot.create(:user, password: 'password') }

  describe 'POST /oauth/token' do
    context 'with a missing grant_type' do
      before { post '/oauth/token', params: { username: user.email, password: 'password' } }

      it 'responds 400 with the unsupported_grant_type code' do
        expect(response).to have_http_status(:bad_request)
        expect(json['error_code']).to eq('unsupported_grant_type')
        expect(json['error']).to eq('The provided grant_type is not supported.')
      end
    end

    context 'with an unsupported grant_type' do
      before { post '/oauth/token', params: { grant_type: 'client_credentials' } }

      it 'responds 400 with the unsupported_grant_type code' do
        expect(response).to have_http_status(:bad_request)
        expect(json['error_code']).to eq('unsupported_grant_type')
      end
    end

    context 'with grant_type=password' do
      context 'when username is missing' do
        before { post '/oauth/token', params: { grant_type: 'password', password: 'password' } }

        it 'responds 400 invalid_request' do
          expect(response).to have_http_status(:bad_request)
          expect(json['error_code']).to eq('invalid_request')
          expect(json['error']).to eq('A username and password are required.')
        end
      end

      context 'when password is missing' do
        before { post '/oauth/token', params: { grant_type: 'password', username: user.email } }

        it 'responds 400 invalid_request' do
          expect(response).to have_http_status(:bad_request)
          expect(json['error_code']).to eq('invalid_request')
        end
      end

      context 'when the password is wrong' do
        before { post '/oauth/token', params: { grant_type: 'password', username: user.email, password: 'nope' } }

        it 'responds 401 invalid_grant' do
          expect(response).to have_http_status(:unauthorized)
          expect(json['error_code']).to eq('invalid_grant')
          expect(json['error']).to eq('invalid username or password')
        end
      end

      context 'when the email is unknown' do
        it 'is byte-identical to the wrong-password response (anti-enumeration)' do
          post '/oauth/token', params: { grant_type: 'password', username: user.email, password: 'nope' }
          wrong_password_status = response.status
          wrong_password_body = response.body

          post '/oauth/token', params: { grant_type: 'password', username: 'nobody@example.com', password: 'nope' }

          expect(response.status).to eq(wrong_password_status)
          expect(response.body).to eq(wrong_password_body)
        end
      end

      context 'when a devise strategy halts with a specific failure' do
        before do
          allow_any_instance_of(Spree::Api::OauthsController).to receive(:warden) do # rubocop:disable RSpec/AnyInstance
            throw(:warden, scope: :spree_user, message: :locked)
          end
          post '/oauth/token', params: { grant_type: 'password', username: user.email, password: 'password' }
        end

        it 'preserves the translated devise.failure message under invalid_grant' do
          expect(response).to have_http_status(:unauthorized)
          expect(json['error']).to eq('Your account is locked.')
          expect(json['error_code']).to eq('invalid_grant')
        end
      end

      context 'with valid credentials' do
        before { post '/oauth/token', params: { grant_type: 'password', username: user.email, password: 'password' } }

        it 'responds 200 with an unchanged token payload' do
          expect(response).to have_http_status(:ok)
          expect(json['token_type']).to eq('bearer')
          expect(json['access_token']).to be_present
          expect(json['refresh_token']).to be_present
          expect(json).not_to have_key('error')
        end
      end
    end

    context 'with grant_type=refresh_token' do
      let(:refresh_token) { user.auth_tokens.create! }

      context 'when refresh_token is missing' do
        before { post '/oauth/token', params: { grant_type: 'refresh_token' } }

        it 'responds 400 invalid_request' do
          expect(response).to have_http_status(:bad_request)
          expect(json['error_code']).to eq('invalid_request')
          expect(json['error']).to eq('A refresh token is required.')
        end
      end

      context 'when the refresh token is unknown' do
        before { post '/oauth/token', params: { grant_type: 'refresh_token', refresh_token: 'nope' } }

        it 'responds 401 invalid_grant' do
          expect(response).to have_http_status(:unauthorized)
          expect(json['error_code']).to eq('invalid_grant')
          expect(json['error']).to eq('The refresh token is invalid or has expired.')
        end
      end

      context 'when the refresh token is inactive' do
        before do
          refresh_token.update!(active: false)
          post '/oauth/token', params: { grant_type: 'refresh_token', refresh_token: refresh_token.token }
        end

        it 'responds 401 invalid_grant' do
          expect(response).to have_http_status(:unauthorized)
          expect(json['error_code']).to eq('invalid_grant')
        end
      end

      context 'when rotation is enabled (default)' do
        before { post '/oauth/token', params: { grant_type: 'refresh_token', refresh_token: refresh_token.token } }

        it 'responds 200, mints a new refresh token, and deactivates the presented one' do
          expect(response).to have_http_status(:ok)
          expect(json['access_token']).to be_present
          expect(json['refresh_token']).to be_present
          expect(json['refresh_token']).not_to eq(refresh_token.token)
          expect(refresh_token.reload.active).to be false
        end
      end

      context 'when rotation is disabled' do
        around do |example|
          original = SolidusJwt::Config.rotate_refresh_tokens
          SolidusJwt::Config.rotate_refresh_tokens = false
          example.run
          SolidusJwt::Config.rotate_refresh_tokens = original
        end

        it 'echoes the same token across repeated refreshes and keeps it active' do
          3.times do
            post '/oauth/token', params: { grant_type: 'refresh_token', refresh_token: refresh_token.token }

            expect(response).to have_http_status(:ok)
            expect(json['access_token']).to be_present
            expect(json['refresh_token']).to eq(refresh_token.token)
            expect(refresh_token.reload.active).to be true
          end
        end
      end
    end
  end
end
