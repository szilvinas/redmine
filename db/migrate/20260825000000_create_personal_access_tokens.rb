class CreatePersonalAccessTokens < ActiveRecord::Migration[7.2]
  def change
    create_table :personal_access_tokens do |t|
      t.references :user, null: false, foreign_key: true, index: true
      t.string :name, null: false
      t.string :token_hash, null: false
      t.datetime :expires_at
      t.datetime :last_used_at
      t.timestamps null: false
    end

    add_index :personal_access_tokens, :token_hash, unique: true
  end
end
