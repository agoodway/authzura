defmodule Authzura.NativeClaimsTest do
  use Authzura.CommittedCase

  alias Authzura.{NativeFixture, Session, TelemetryHelper}
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native

  setup do
    Fixture.seed!(Repo)
    grant = %{table: {"public", "users"}, operation: :select, columns: ["id"]}
    filter = %{"v" => 1, "where" => %{"role" => %{"eq" => %{"session" => "role"}}}}
    id = NativeFixture.system_role(Repo, "editor", [Map.put(grant, :filter, filter)])
    role = NativeFixture.tenant_role(Repo, "org", "subset", id, [grant])

    start_supervised!(
      {Authzura,
       name: __MODULE__,
       source: {Native, []},
       repo: Repo,
       assignments: :claims,
       poll_interval: nil}
    )

    :ok = Authzura.reload(__MODULE__)
    %{base: id, role: role}
  end

  defp read(name, tenant) do
    {:ok, session} = Session.new(%{}, default_role: name, tenant: tenant)
    Authzura.all("users", session, instance: __MODULE__)
  end

  test "claims mode refuses tenant role names" do
    event = [:authzura, :execute, :start]
    TelemetryHelper.forward!(make_ref(), [event], instance: __MODULE__)
    assert {:error, :forbidden} = read("subset", "org")
    assert_received {:telemetry, ^event, %{role: :tenant_role}}
  end

  test "tenant role ids require the matching tenant", %{role: id} do
    for tenant <- [nil, "other"], do: assert({:error, :forbidden} = read(id, tenant))
  end

  test "a system role is claimed only by name", %{base: id} do
    event = [:authzura, :role_cache, :load]
    TelemetryHelper.forward!(make_ref(), [event], instance: __MODULE__)
    assert {:error, :forbidden} = read(id, "org")
    refute_received {:telemetry, ^event, _}
    assert {:ok, [%{"id" => 1}]} = read("editor", nil)
  end

  test "role variable is the base name", %{role: id} do
    assert {:ok, [%{"id" => 1}]} = read("editor", "org")
    assert {:ok, [%{"id" => 1}]} = read(id, "org")
  end
end
