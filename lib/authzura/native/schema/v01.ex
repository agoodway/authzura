defmodule Authzura.Native.Schema.V01 do
  @moduledoc false

  use EctoEvolver.Version,
    otp_app: :authzura,
    version: "01",
    sql_path: "authzura/sql/versions"

  import Ecto.Migration, only: [execute: 1, repo: 0]

  alias Authzura.Migration.Error
  alias Authzura.Source
  alias EctoEvolver.Adapters.Postgres

  @impl EctoEvolver.Version
  def down(opts) do
    # Queue the check after prior migration writes and immediately before the drops.
    unless opts[:force] == true do
      prefix = opts |> Keyword.fetch!(:prefix) |> Postgres.escape_identifier()
      execute(fn -> ensure_empty!(repo(), prefix) end)
    end

    super(opts)
  end

  defp ensure_empty!(repo, prefix) do
    unless repo.in_transaction?() do
      raise Error, kind: :no_transaction, message: "native rollback requires a transaction"
    end

    opts = Source.quiet([])

    # A stronger isolation level can retain a snapshot taken before the lock.
    unless repo.query!("SHOW transaction_isolation", [], opts).rows == [["read committed"]] do
      raise Error,
        kind: :would_drop_policy,
        message: "native rollback requires read committed isolation"
    end

    # Permissions and relationships reference these roots by foreign key.
    tables =
      for table <- ~w(roles user_roles audit_events tracked_tables tracked_functions),
          do: "#{prefix}.#{table}"

    repo.query!("LOCK TABLE #{Enum.join(tables, ", ")} IN ACCESS EXCLUSIVE MODE", [], opts)
    sql = "SELECT " <> Enum.map_join(tables, " OR ", &"EXISTS (SELECT FROM #{&1})")

    case repo.query!(sql, [], opts) do
      %{rows: [[false]]} ->
        :ok

      %{rows: [[true]]} ->
        raise Error,
          kind: :would_drop_policy,
          message: "rollback would drop native policy or audit history"
    end
  end
end
