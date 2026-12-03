defmodule Host.MetadataRepo do
  @moduledoc "The repo holding `hdb_catalog`, used only to apply metadata."
  use Ecto.Repo, otp_app: :host, adapter: Ecto.Adapters.Postgres
end
