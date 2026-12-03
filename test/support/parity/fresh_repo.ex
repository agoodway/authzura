defmodule Authzura.Test.ParityFreshRepo do
  @moduledoc """
  The fresh-engine parity case's repo, on `authzura_parity_fresh`, a
  database the case creates, bootstraps with `mix authzura.metadata.apply`'s
  writer and drops (`Authzura.Parity.MetadataApply`).

  Like `Authzura.Test.ParityRepo`, it has no `config/test.exs` entry and no
  sandbox pool, so the default test run never touches it.
  """
  use Ecto.Repo, otp_app: :authzura, adapter: Ecto.Adapters.Postgres
end
