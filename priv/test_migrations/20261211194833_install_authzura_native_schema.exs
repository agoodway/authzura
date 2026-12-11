defmodule Authzura.Test.Repo.Migrations.InstallAuthzuraNativeSchema do
  use Ecto.Migration

  alias Authzura.Native.Schema

  def up, do: Schema.up(version: 1)
  def down, do: Schema.down(version: 0, force: true)
end
