# frozen_string_literal: true

# Redmine - project management software
# Copyright (C) 2006-  Jean-Philippe Lang
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; either version 2
# of the License, or (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

require_relative '../test_helper'

class PersonalAccessTokenTest < ActiveSupport::TestCase
  fixtures :users

  def setup
    User.current = nil
    @user = User.find(1)
  end

  def test_create_generates_raw_token_and_sha256_hash
    pat = PersonalAccessToken.create!(user: @user, name: 'Test Token')
    assert_not_nil pat.raw_token
    assert_equal 40, pat.raw_token.length
    assert_equal 64, pat.token_hash.length
    assert_equal Digest::SHA256.hexdigest(pat.raw_token), pat.token_hash
    assert_nil pat.last_used_at
    assert pat.active?
    assert !pat.expired?
  end

  def test_raw_token_not_saved_to_database
    pat = PersonalAccessToken.create!(user: @user, name: 'Secret Token')
    raw = pat.raw_token
    assert_not_nil raw

    # Reload from database
    reloaded = PersonalAccessToken.find(pat.id)
    assert_nil reloaded.raw_token
    assert_equal Digest::SHA256.hexdigest(raw), reloaded.token_hash
  end

  def test_token_hash_stored_as_sha256_hex
    pat = PersonalAccessToken.create!(user: @user, name: 'Hash Test')
    expected_hash = Digest::SHA256.hexdigest(pat.raw_token)
    assert_equal expected_hash, pat.token_hash
    assert_not_equal pat.raw_token, pat.token_hash
  end

  def test_validations
    pat = PersonalAccessToken.new
    assert !pat.valid?
    assert pat.errors[:user_id].present? || pat.errors[:user].present?
    assert pat.errors[:name].present?

    # Unique token_hash validation
    pat1 = PersonalAccessToken.create!(user: @user, name: 'Token 1')
    pat2 = PersonalAccessToken.new(user: @user, name: 'Token 2')
    pat2.token_hash = pat1.token_hash
    assert !pat2.valid?
    assert pat2.errors[:token_hash].present?
  end

  def test_expiration_logic
    # No expiration date -> never expires
    pat_no_expiry = PersonalAccessToken.create!(user: @user, name: 'No expiry', expires_at: nil)
    assert !pat_no_expiry.expired?
    assert pat_no_expiry.active?

    # Future expiration date -> active
    pat_future = PersonalAccessToken.create!(user: @user, name: 'Future', expires_at: 30.days.from_now)
    assert !pat_future.expired?
    assert pat_future.active?

    # Past expiration date -> expired
    pat_past = PersonalAccessToken.create!(user: @user, name: 'Past', expires_at: 1.day.ago)
    assert pat_past.expired?
    assert !pat_past.active?
  end

  def test_scopes
    PersonalAccessToken.delete_all

    active1 = PersonalAccessToken.create!(user: @user, name: 'Active 1', expires_at: nil)
    active2 = PersonalAccessToken.create!(user: @user, name: 'Active 2', expires_at: 2.days.from_now)
    expired = PersonalAccessToken.create!(user: @user, name: 'Expired', expires_at: 2.days.ago)

    active_tokens = PersonalAccessToken.active
    assert_includes active_tokens, active1
    assert_includes active_tokens, active2
    assert_not_includes active_tokens, expired

    expired_tokens = PersonalAccessToken.expired
    assert_includes expired_tokens, expired
    assert_not_includes expired_tokens, active1
    assert_not_includes expired_tokens, active2
  end

  def test_find_token
    pat = PersonalAccessToken.create!(user: @user, name: 'Find Token')
    raw = pat.raw_token

    found = PersonalAccessToken.find_token(raw)
    assert_not_nil found
    assert_equal pat.id, found.id

    assert_nil PersonalAccessToken.find_token('invalid_token_value')
    assert_nil PersonalAccessToken.find_token('')
    assert_nil PersonalAccessToken.find_token(nil)
  end

  def test_find_active_user_success_and_updates_last_used_at
    pat = PersonalAccessToken.create!(user: @user, name: 'Active User Token', expires_at: 1.day.from_now)
    raw = pat.raw_token
    assert_nil pat.last_used_at

    authenticated_user = PersonalAccessToken.find_active_user(raw)
    assert_equal @user, authenticated_user

    pat.reload
    assert_not_nil pat.last_used_at
    assert_in_delta Time.current.to_i, pat.last_used_at.to_i, 5
  end

  def test_find_active_user_expired_token_returns_nil_and_does_not_touch_last_used
    pat = PersonalAccessToken.create!(user: @user, name: 'Expired Token', expires_at: 1.hour.ago)
    raw = pat.raw_token

    authenticated_user = PersonalAccessToken.find_active_user(raw)
    assert_nil authenticated_user

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_find_active_user_locked_user_returns_nil_and_does_not_touch_last_used
    locked_user = User.find(5)
    assert locked_user.locked?

    pat = PersonalAccessToken.create!(user: locked_user, name: 'Locked User Token')
    raw = pat.raw_token

    authenticated_user = PersonalAccessToken.find_active_user(raw)
    assert_nil authenticated_user

    pat.reload
    assert_nil pat.last_used_at
  end

  def test_find_active_user_nonexistent_token_returns_nil
    assert_nil PersonalAccessToken.find_active_user('nonexistent_raw_token_hex_12345')
  end

  def test_create_token_helper
    pat = PersonalAccessToken.create_token(user: @user, name: 'Helper Token', expires_at: 7.days.from_now)
    assert pat.persisted?
    assert_not_nil pat.raw_token
    assert_equal 'Helper Token', pat.name
    assert_equal @user.id, pat.user_id
  end

  def test_user_personal_access_tokens_association_and_dependent_destroy
    user = User.generate!
    pat1 = PersonalAccessToken.create!(user: user, name: 'PAT 1')
    pat2 = PersonalAccessToken.create!(user: user, name: 'PAT 2')

    assert_equal 2, user.personal_access_tokens.count
    assert_includes user.personal_access_tokens, pat1
    assert_includes user.personal_access_tokens, pat2

    user_id = user.id
    user.destroy
    assert_equal 0, PersonalAccessToken.where(user_id: user_id).count
  end

  def test_find_token_with_blank_or_non_string_inputs
    assert_nil PersonalAccessToken.find_token(nil)
    assert_nil PersonalAccessToken.find_token("")
    assert_nil PersonalAccessToken.find_token("   ")
    assert_nil PersonalAccessToken.find_token([])
    assert_nil PersonalAccessToken.find_token({})
  end

  def test_hash_token_with_blank_inputs
    assert_nil PersonalAccessToken.hash_token(nil)
    assert_nil PersonalAccessToken.hash_token("")
    assert_nil PersonalAccessToken.hash_token("   ")
  end

  def test_create_with_predefined_token_hash_preserves_hash
    custom_hash = Digest::SHA256.hexdigest("custom_secret_key_999")
    pat = PersonalAccessToken.create!(user: @user, name: "Custom Hash Token", token_hash: custom_hash)
    assert_equal custom_hash, pat.token_hash
    assert_nil pat.raw_token
  end

  def test_authenticate_alias_behaves_identically_to_find_active_user
    pat = PersonalAccessToken.create!(user: @user, name: "Auth Token")
    assert_equal @user, PersonalAccessToken.authenticate(pat.raw_token)
    assert_nil PersonalAccessToken.authenticate("invalid_token")
  end
end
