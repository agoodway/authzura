defmodule Authzura.AssignmentsTest do
  use Authzura.CommittedCase

  import ExUnit.CaptureLog

  alias Authzura.{
    Assignments,
    CommittedCase,
    HasuraFixture,
    NativeFixture,
    Session,
    TelemetryHelper
  }

  alias Authzura.Sources.Native
  alias Authzura.Test.LogRepo
  alias Ecto.Multi

  @subject {"user", "private-subject-123"}
  @identity [tenant: "org", subject: @subject]
  @resolve [:authzura, :assignments, :resolve]

  setup %{test: instance} do
    base =
      NativeFixture.system_role(Repo, "reader", [
        %{table: {"public", "articles"}, operation: :select, columns: ["id"]}
      ])

    role = NativeFixture.tenant_role(Repo, "org", "subset", base, [])
    start(instance, Repo, :table)

    %{
      base: base,
      role: role,
      write: @identity ++ [role: role, actor: "owner", reason: "access change"]
    }
  end

  defp start(instance, repo, mode) do
    start_supervised!(
      {Authzura,
       name: instance,
       repo: Repo,
       source: {Native, [repo: repo]},
       assignments: mode,
       poll_interval: nil}
    )

    assert :ok = Authzura.reload(instance)
  end

  defp assign(id), do: NativeFixture.assign(Repo, "org", @subject, id)

  test "one assignment stamps the session and exposes the base name", %{
    test: instance,
    role: role
  } do
    assign(role)
    vars = %{"X-Authzura-User-Id" => "42", "x-hasura-role" => "other"}

    assert {:ok, %Session{role: ^role, tenant: "org", stamp: {^instance, "org"}, vars: vars}} =
             Assignments.session(instance, @identity ++ [vars: vars])

    assert vars == %{"x-hasura-user-id" => "42", "x-hasura-role" => "reader"}

    assert {:error, :forbidden} =
             Assignments.session(instance, tenant: "elsewhere", subject: @subject)
  end

  test "explicit requests require a live assignment and multiple roles require a choice", ctx do
    TelemetryHelper.forward!(make_ref(), [@resolve], instance: ctx.test)
    assign(ctx.role)

    assert {:error, :forbidden} =
             Assignments.session(ctx.test, @identity ++ [requested_role: "reader"])

    assign(ctx.base)

    assert {:error, {:invalid_session, :role_required, _}} =
             Assignments.session(ctx.test, @identity)

    for {key, id} <- [{"subset", ctx.role}, {ctx.base, ctx.base}] do
      assert {:ok, %Session{role: ^id}} =
               Assignments.session(ctx.test, @identity ++ [requested_role: key])
    end

    assert TelemetryHelper.drain() ==
             Enum.map(
               [:forbidden, :role_required, :ok, :ok],
               &{@resolve, %{instance: ctx.test, result: &1}}
             )
  end

  test "expiry without writes uses statement time even within an open transaction", ctx do
    expires = DateTime.add(DateTime.utc_now(), 1, :second)
    assert {:ok, _} = Assignments.grant(ctx.test, ctx.write ++ [expires_at: expires])

    Repo.transaction(fn ->
      assert {:ok, _} = Assignments.session(ctx.test, @identity)
      Process.sleep(1_100)
      assert {:error, :forbidden} = Assignments.session(ctx.test, @identity)
    end)
  end

  test "revoke takes effect on the next request and each change records actor and reason", ctx do
    assert {:ok, _} = Assignments.grant(ctx.test, ctx.write)
    assert {:ok, _} = Assignments.session(ctx.test, @identity)
    assert {:ok, [row]} = Assignments.list_for_subject(ctx.test, @identity)
    assert row.role_id == ctx.role
    assert {:ok, [^row]} = Assignments.list_for_role(ctx.test, tenant: "org", role: ctx.role)
    assert {:ok, _} = Assignments.revoke(ctx.test, ctx.write)
    assert {:error, :forbidden} = Assignments.session(ctx.test, @identity)
    assert {:ok, []} = Assignments.list_for_subject(ctx.test, @identity)

    assert Repo.query!("SELECT actor, reason FROM authzura.audit_events").rows ==
             List.duplicate(["owner", "access change"], 2)
  end

  test "revoke_subject is idempotent and can be restricted to a tenant", ctx do
    assign(ctx.role)
    NativeFixture.assign(Repo, "other", @subject, ctx.base)
    opts = [subject: @subject, actor: "owner"]
    assert {:ok, _} = Assignments.revoke_subject(ctx.test, [tenant: "org"] ++ opts)
    assert {:error, :forbidden} = Assignments.session(ctx.test, @identity)
    assert {:ok, _} = Assignments.session(ctx.test, tenant: "other", subject: @subject)

    for _ <- 1..2 do
      assert {:ok, _} = Assignments.revoke_subject(ctx.test, opts)

      assert {:error, :forbidden} =
               Assignments.session(ctx.test, tenant: "other", subject: @subject)
    end
  end

  test "revoke_subject never widens a given tenant to every tenant", ctx do
    assign(ctx.role)
    opts = [subject: @subject, actor: "owner"]

    assert {:ok, %{count: 0}} = Assignments.revoke_subject(ctx.test, [tenant: nil] ++ opts)

    assert_raise DBConnection.EncodeError, fn ->
      Assignments.revoke_subject(ctx.test, [tenant: :all] ++ opts)
    end

    assert {:ok, _} = Assignments.session(ctx.test, @identity)
  end

  test "audit rollback through Multi", ctx do
    multi = Assignments.grant(ctx.test, ctx.write ++ [multi: Multi.new()])
    assert [{{:authzura_assignment, _}, _}, {{:authzura_audit, _}, _}] = Multi.to_list(multi)

    assert {:error, :host, :failed, changes} =
             multi |> Multi.run(:host, fn _, _ -> {:error, :failed} end) |> Repo.transaction()

    refute inspect(changes) =~ elem(@subject, 1)
    assert %{rows: []} = Repo.query!("SELECT id FROM authzura.user_roles")
    assert %{rows: []} = Repo.query!("SELECT id FROM authzura.audit_events")
  end

  test "a tenant role of another tenant cannot be granted", ctx do
    assert {:error, :forbidden} =
             Assignments.grant(ctx.test, Keyword.put(ctx.write, :tenant, "other"))

    assert %{rows: []} = Repo.query!("SELECT id FROM authzura.audit_events")
  end

  test "grant against role delete", ctx do
    parent = self()

    {:ok, grant} =
      Repo.transaction(fn ->
        Repo.query!("DELETE FROM authzura.roles WHERE id = $1::text::uuid", [ctx.role],
          log: false,
          telemetry_event: nil
        )

        grant =
          Task.async(fn ->
            send(parent, :grant_started)
            Assignments.grant(ctx.test, ctx.write)
          end)

        assert_receive :grant_started
        assert CommittedCase.blocking?(Repo)
        grant
      end)

    assert {:error, :forbidden} = Task.await(grant)
    assert %{rows: []} = Repo.query!("SELECT id FROM authzura.user_roles")
  end

  test "trusted system sessions read through both assignment modes", ctx do
    start(:trusted_claims, Repo, :claims)

    for instance <- [ctx.test, :trusted_claims] do
      assert {:ok, session} = Assignments.system_session(instance, role: "reader")
      assert {:ok, ["id"]} = Authzura.allowed_columns(session, "articles", instance: instance)
    end

    assert {:ok, plain} = Session.new(%{}, default_role: ctx.base)

    assert {:error, :forbidden} =
             Authzura.allowed_columns(plain, "articles", instance: :trusted_claims)
  end

  test "invalid role ids are refused before the database cast", ctx do
    opts = Keyword.put(ctx.write, :role, "invalid")
    assert {:error, :forbidden} = Assignments.grant(ctx.test, opts)
    assert {:error, :forbidden} = Assignments.revoke(ctx.test, opts)
    assert {:error, :forbidden} = Assignments.list_for_role(ctx.test, opts)
    multi = Assignments.grant(ctx.test, Keyword.put(opts, :multi, Multi.new()))
    assert {:error, _, :forbidden, _} = Repo.transaction(multi)
  end

  test "system_session accepts only system names", %{test: instance, base: base} do
    assert {:error, :forbidden} = Assignments.system_session(instance, role: "subset")

    assert {:ok, %Session{role: ^base, stamp: {^instance, :system}, tenant: nil, vars: vars}} =
             Assignments.system_session(instance,
               role: "reader",
               vars: %{"x-authzura-user-id" => "1"}
             )

    assert vars == %{"x-hasura-role" => "reader", "x-hasura-user-id" => "1"}
  end

  test "no subject id in logs or query telemetry", ctx do
    assign(ctx.role)

    capture_log(fn ->
      start_supervised!(LogRepo)
      start(__MODULE__, LogRepo, :table)
    end)

    events = for repo <- [:log_repo, :repo], do: [:authzura, :test, repo, :query]
    TelemetryHelper.forward!(make_ref(), events, caller_only: true)
    log = capture_log(fn -> assert {:ok, _} = Assignments.session(__MODULE__, @identity) end)
    refute log =~ elem(@subject, 1)
    assert [] == TelemetryHelper.drain()
  end

  test "assignment resolution reports missing, non-native and claims-only instances" do
    assert {:error, :not_ready} = Assignments.session(__MODULE__, @identity)
    HasuraFixture.start_instance!(__MODULE__, Repo, HasuraFixture.metadata([]))
    assert {:error, :not_native} = Assignments.session(__MODULE__, @identity)
    start(:claims_only, Repo, :claims)
    assert {:error, :assignments_disabled} = Assignments.session(:claims_only, @identity)
  end
end
