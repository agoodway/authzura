defmodule Authzura.NativePrivilegesTest do
  use Authzura.CommittedCase

  alias Authzura.{Assignments, NativeFixture, Roles}
  alias Authzura.Native.Audit
  alias Authzura.Native.Migration.Runner
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native
  alias DBConnection.ConnectionPool
  alias Postgrex.Error

  defmodule RuntimeRepo do
    @moduledoc false
    use Ecto.Repo, otp_app: :authzura, adapter: Ecto.Adapters.Postgres
  end

  defmodule WriterRepo do
    @moduledoc false
    use Ecto.Repo, otp_app: :authzura, adapter: Ecto.Adapters.Postgres
  end

  defmodule DeployRepo do
    @moduledoc false
    use Ecto.Repo, otp_app: :authzura, adapter: Ecto.Adapters.Postgres
  end

  @quiet [log: false, telemetry_event: nil]
  @policy """
  authzura.roles, authzura.permissions, authzura.relationships, authzura.tracked_tables,
  authzura.tracked_functions, authzura.function_permissions, authzura.user_roles,
  authzura.policy_versions
  """
  @grant %{table: {"public", "articles"}, operation: :select, columns: ["id"]}
  @identity [tenant: "org", subject: {"user", "one"}]
  @system_writes [
    "UPDATE authzura.roles SET description='changed' WHERE is_system",
    """
    UPDATE authzura.permissions SET row_limit=1
    WHERE role_id IN (SELECT id FROM authzura.roles WHERE is_system)
    """
  ]

  setup do
    Fixture.seed!(Repo)
    NativeFixture.system_role(Repo, "reader", [@grant])
    start_repo(RuntimeRepo)
    start_repo(WriterRepo)
    start_repo(DeployRepo)

    for {name, repo} <- [runtime: RuntimeRepo, writer: WriterRepo] do
      start_supervised!(
        {Authzura, name: name, repo: repo, source: {Native, []}, poll_interval: nil}
      )

      assert :ok = Authzura.reload(name)
    end

    :ok
  end

  defp start_repo(repo) do
    name = "authzura_test_" <> Base.encode16(:crypto.strong_rand_bytes(10), case: :lower)
    password = Base.encode16(:crypto.strong_rand_bytes(24))
    sql!("CREATE ROLE #{name} LOGIN PASSWORD '#{password}'")

    # ExUnit stops supervised children before running this callback.
    on_exit(fn ->
      sql!("REVOKE ALL ON ALL TABLES IN SCHEMA authzura FROM #{name}")
      sql!("REVOKE SELECT ON public.articles FROM #{name}")
      sql!("REVOKE USAGE ON SCHEMA authzura FROM #{name}")
      sql!("DROP ROLE #{name}")
    end)

    sql!("GRANT USAGE ON SCHEMA authzura TO #{name}")
    sql!("GRANT SELECT ON public.articles TO #{name}")
    grant(repo, name)

    opts =
      Keyword.merge(Repo.config(),
        username: name,
        password: password,
        pool: ConnectionPool,
        pool_size: 2
      )

    start_supervised!({repo, opts})
    assert [[^name]] = repo.query!("SELECT current_user", [], @quiet).rows
  end

  defp sql!(statement), do: Repo.query!(statement, [], @quiet)

  defp grant(DeployRepo, name), do: sql!("GRANT ALL ON ALL TABLES IN SCHEMA authzura TO #{name}")

  defp grant(WriterRepo, name) do
    grant(RuntimeRepo, name)

    sql!(
      "GRANT INSERT, UPDATE, DELETE ON authzura.roles, authzura.permissions, authzura.user_roles TO #{name}"
    )

    sql!("GRANT INSERT ON authzura.audit_events TO #{name}")
  end

  defp grant(RuntimeRepo, name), do: sql!("GRANT SELECT ON #{@policy} TO #{name}")

  defp forbidden(repo, statement) do
    assert {:error, %Error{postgres: %{code: :insufficient_privilege}}} =
             repo.query(statement, [], @quiet)
  end

  defp version(id) do
    sql = "SELECT version FROM authzura.policy_versions WHERE partition=$1"
    [[version]] = WriterRepo.query!(sql, ["role:" <> id], @quiet).rows
    version
  end

  defp assert_read_only(repo, table) do
    sql = "SELECT has_table_privilege($1::text, 'INSERT, UPDATE, DELETE, TRUNCATE')"
    assert [[false]] = repo.query!(sql, ["authzura." <> table], @quiet).rows
  end

  test "tenant writes bump versions and runtime can resolve and read only" do
    assert {:ok, %{id: id, lock_version: lock}} =
             Roles.create(:writer,
               tenant: "org",
               name: "limited",
               base: "reader",
               permissions: [@grant],
               actor: "owner"
             )

    first = version(id)
    assert first > 0
    grant = Map.put(@grant, :filter, %{"v" => 1, "where" => %{"id" => %{"eq" => 2}}})

    assert {:ok, _} =
             Roles.update(:writer,
               id: id,
               lock_version: lock,
               permissions: [grant],
               actor: "owner"
             )

    assert version(id) > first
    assert {:ok, _} = Assignments.grant(:writer, @identity ++ [role: id, actor: "owner"])
    assert {:ok, session} = Assignments.session(:runtime, @identity)
    assert {:ok, [%{"id" => 2}]} = Authzura.all("articles", session, instance: :runtime)

    for table <- ~w(roles permissions user_roles audit_events) do
      assert_read_only(RuntimeRepo, table)
      forbidden(RuntimeRepo, "DELETE FROM authzura.#{table}")
    end

    forbidden(WriterRepo, "UPDATE authzura.policy_versions SET version=0")
  end

  test "grants protect system-only tables and prevent changes to audit history" do
    for table <- ~w(relationships tracked_tables tracked_functions function_permissions) do
      assert_read_only(WriterRepo, table)
      forbidden(WriterRepo, "DELETE FROM authzura.#{table}")
      forbidden(WriterRepo, "INSERT INTO authzura.#{table} DEFAULT VALUES")
    end

    forbidden(WriterRepo, "UPDATE authzura.audit_events SET reason='edited'")
    forbidden(WriterRepo, "DELETE FROM authzura.audit_events")
    forbidden(WriterRepo, "TRUNCATE authzura.audit_events")
  end

  test "the system guard prevents mistakes but the tenant writer can set the flag" do
    for statement <- @system_writes do
      assert {:error, %Error{postgres: %{code: :raise_exception}}} =
               WriterRepo.query(statement, [], @quiet)
    end

    assert {:ok, [1, 1]} =
             WriterRepo.transaction(fn ->
               WriterRepo.query!("SET LOCAL authzura.system_write='on'", [], @quiet)
               Enum.map(@system_writes, &WriterRepo.query!(&1, [], @quiet).num_rows)
             end)
  end

  test "deploy can migrate system policy and prune the audit trail" do
    step = {{:tracked_function, {"public", "search"}}, from: :absent, to: %{}}
    assert {:ok, :ok} = DeployRepo.transaction(fn -> Runner.run(DeployRepo, [step], :up) end)
    assert %{} = Runner.fetch(DeployRepo, elem(step, 0))
    assert {:ok, :ok} = DeployRepo.transaction(fn -> Runner.run(DeployRepo, [step], :down) end)

    sql!(
      "INSERT INTO authzura.audit_events (kind, occurred_at) VALUES ('grant',now()-interval '1 day')"
    )

    assert {:ok, 1} = Audit.prune(:runtime, repo: DeployRepo, before: DateTime.utc_now())
  end
end
