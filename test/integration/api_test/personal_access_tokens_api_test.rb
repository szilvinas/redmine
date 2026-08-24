# frozen_string_literal: true

require_relative "../../test_helper"

class Redmine::ApiTest::PersonalAccessTokensApiTest < Redmine::ApiTest::Base
  fixtures :users, :email_addresses, :members, :member_roles, :roles, :projects

  def setup
    Setting.rest_api_enabled = "1"
    @user = User.find(2)
  end

  def teardown
    User.current = nil
  end

  def test_api_should_accept_auth_using_pat_in_x_redmine_api_key_header
    pat = PersonalAccessToken.create!(user: @user, name: "Header PAT")
    assert_nil pat.last_used_at

    get "/users/current.xml", headers: { "X-Redmine-API-Key" => pat.raw_token }
    assert_response :ok
    assert_select "user id", text: @user.id.to_s

    pat.reload
    assert_not_nil pat.last_used_at
    assert_in_delta Time.current.to_i, pat.last_used_at.to_i, 5
  end

  def test_api_should_accept_auth_using_pat_as_query_parameter
    pat = PersonalAccessToken.create!(user: @user, name: "Param PAT")

    get "/users/current.xml?key=#{pat.raw_token}"
    assert_response :ok
    assert_select "user id", text: @user.id.to_s

    pat.reload
    assert_not_nil pat.last_used_at
  end

  def test_api_should_accept_auth_using_pat_in_bearer_authorization_header
    pat = PersonalAccessToken.create!(user: @user, name: "Bearer PAT")

    get "/users/current.xml", headers: { "HTTP_AUTHORIZATION" => "Bearer #{pat.raw_token}" }
    assert_response :ok
    assert_select "user id", text: @user.id.to_s

    pat.reload
    assert_not_nil pat.last_used_at
  end

  def test_api_should_accept_auth_using_pat_in_http_basic_auth
    pat = PersonalAccessToken.create!(user: @user, name: "Basic Auth PAT")

    get "/users/current.xml", headers: credentials(pat.raw_token, "random_password")
    assert_response :ok
    assert_select "user id", text: @user.id.to_s

    pat.reload
    assert_not_nil pat.last_used_at
  end

  def test_api_should_deny_auth_using_expired_pat_in_header
    pat = PersonalAccessToken.create!(user: @user, name: "Expired PAT", expires_at: 1.day.ago)

    get "/users/current.xml", headers: { "X-Redmine-API-Key" => pat.raw_token }
    assert_response :unauthorized
    assert response.headers.has_key?("WWW-Authenticate")

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_api_should_deny_auth_using_expired_pat_as_query_parameter
    pat = PersonalAccessToken.create!(user: @user, name: "Expired Param PAT", expires_at: 1.hour.ago)

    get "/users/current.xml?key=#{pat.raw_token}"
    assert_response :unauthorized

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_api_should_deny_auth_using_expired_pat_in_bearer_header
    pat = PersonalAccessToken.create!(user: @user, name: "Expired Bearer PAT", expires_at: 1.minute.ago)

    get "/users/current.xml", headers: { "HTTP_AUTHORIZATION" => "Bearer #{pat.raw_token}" }
    assert_response :unauthorized

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_api_should_deny_auth_using_expired_pat_in_basic_auth
    pat = PersonalAccessToken.create!(user: @user, name: "Expired Basic PAT", expires_at: 10.minutes.ago)

    get "/users/current.xml", headers: credentials(pat.raw_token, "X")
    assert_response :unauthorized

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_api_should_deny_auth_using_invalid_pat
    get "/users/current.xml", headers: { "X-Redmine-API-Key" => "nonexistent_token_value_abc" }
    assert_response :unauthorized
  end

  def test_api_should_deny_auth_using_pat_for_locked_user
    locked_user = User.find(5)
    assert locked_user.locked?

    pat = PersonalAccessToken.create!(user: locked_user, name: "Locked User PAT")

    get "/users/current.xml", headers: { "X-Redmine-API-Key" => pat.raw_token }
    assert_response :unauthorized

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_legacy_token_api_keys_continue_to_work
    token = Token.create!(user: @user, action: "api")

    get "/users/current.xml", headers: { "X-Redmine-API-Key" => token.value }
    assert_response :ok

    get "/users/current.xml?key=#{token.value}"
    assert_response :ok

    get "/users/current.xml", headers: credentials(token.value, "X")
    assert_response :ok
  end

  def test_api_json_format_with_valid_and_expired_pat
    pat_valid = PersonalAccessToken.create!(user: @user, name: "JSON valid", expires_at: 1.day.from_now)
    get "/users/current.json", headers: { "X-Redmine-API-Key" => pat_valid.raw_token }
    assert_response :ok
    json = JSON.parse(response.body)
    assert_equal @user.id, json["user"]["id"]

    pat_expired = PersonalAccessToken.create!(user: @user, name: "JSON expired", expires_at: 1.day.ago)
    get "/users/current.json", headers: { "X-Redmine-API-Key" => pat_expired.raw_token }
    assert_response :unauthorized
  end

  def test_api_switch_user_header_with_admin_pat
    admin = User.find(1)
    su = User.find(4)
    pat = PersonalAccessToken.create!(user: admin, name: "Admin PAT")

    get "/users/current", headers: { "X-Redmine-API-Key" => pat.raw_token, "X-Redmine-Switch-User" => su.login }
    assert_response :success
    assert_select "h2", text: "#{su.initials} #{su.name}"
  end

  def test_api_switch_user_header_with_invalid_switch_user_for_pat
    admin = User.find(1)
    pat = PersonalAccessToken.create!(user: admin, name: "Admin PAT")

    get "/users/current", headers: { "X-Redmine-API-Key" => pat.raw_token, "X-Redmine-Switch-User" => "invalid_user_login" }
    assert_response :precondition_failed
  end

  def test_api_switch_user_header_ignored_for_non_admin_pat
    non_admin = User.find(2)
    su = User.find(4)
    pat = PersonalAccessToken.create!(user: non_admin, name: "Non-admin PAT")

    get "/users/current", headers: { "X-Redmine-API-Key" => pat.raw_token, "X-Redmine-Switch-User" => su.login }
    assert_response :success
    assert_select "h2", text: "#{non_admin.initials} #{non_admin.name}"
  end

  def test_api_should_deny_pat_auth_when_rest_api_is_disabled
    Setting.rest_api_enabled = "0"
    pat = PersonalAccessToken.create!(user: @user, name: "PAT Disabled API")

    get "/users/current.xml", headers: { "X-Redmine-API-Key" => pat.raw_token }
    assert_response :forbidden
    assert_nil pat.reload.last_used_at
  end

  def test_api_bearer_auth_with_legacy_token
    token = Token.create!(user: @user, action: "api")

    get "/users/current.xml", headers: { "HTTP_AUTHORIZATION" => "Bearer #{token.value}" }
    assert_response :ok
    assert_select "user id", text: @user.id.to_s
  end

  def test_api_bearer_auth_with_invalid_token
    get "/users/current.xml", headers: { "HTTP_AUTHORIZATION" => "Bearer invalid_bearer_token_xyz" }
    assert_response :unauthorized
  end
end
