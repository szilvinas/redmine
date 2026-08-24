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

require 'digest'
require 'securerandom'

class PersonalAccessToken < ApplicationRecord
  belongs_to :user

  attr_accessor :raw_token

  validates :user_id, presence: true
  validates :name, presence: true, length: { maximum: 255 }
  validates :token_hash, presence: true, uniqueness: { case_sensitive: true }

  before_validation :generate_token, on: :create

  scope :active, -> { where("expires_at IS NULL OR expires_at > ?", Time.current) }
  scope :expired, -> { where("expires_at IS NOT NULL AND expires_at <= ?", Time.current) }

  class << self
    def generate_token_value
      SecureRandom.hex(20)
    end

    def hash_token(token)
      return nil if token.blank?

      Digest::SHA256.hexdigest(token.to_s)
    end

    # Creates a new personal access token and returns the instance with raw_token populated
    def create_token(user:, name:, expires_at: nil)
      create(user: user, name: name, expires_at: expires_at)
    end

    # Finds token record matching raw_token and ensures constant-time comparison
    def find_token(raw_token)
      return nil if raw_token.blank?

      hash = hash_token(raw_token)
      token = find_by(token_hash: hash)
      return nil unless token
      return nil unless ActiveSupport::SecurityUtils.secure_compare(token.token_hash, hash)

      token
    end

    # Authenticates and returns user if valid and active, updating last_used_at
    def find_active_user(raw_token)
      token = find_token(raw_token)
      return nil unless token
      return nil if token.expired?
      return nil unless token.user&.active?

      token.touch_last_used
      token.user
    end

    def authenticate(raw_token)
      find_active_user(raw_token)
    end
  end

  def expired?
    expires_at.present? && expires_at <= Time.current
  end

  def active?
    !expired?
  end

  def touch_last_used
    update_column(:last_used_at, Time.current)
  end

  def value
    raw_token
  end

  private

  def generate_token
    if raw_token.blank? && token_hash.blank?
      self.raw_token = self.class.generate_token_value
      self.token_hash = self.class.hash_token(raw_token)
    elsif raw_token.present? && token_hash.blank?
      self.token_hash = self.class.hash_token(raw_token)
    end
  end
end
