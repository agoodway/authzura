defmodule Authzura.NativeEntryPointsTest do
  use Authzura.CommittedCase

  alias Authzura.{NativeFixture, Session, TelemetryHelper}
  alias Authzura.Sources.Native
  alias Authzura.Test.Schemas.Article

  @opts [instance: __MODULE__]

  test "inner input spans resolve the system name without exposing the key" do
    id =
      NativeFixture.system_role(Repo, "reader", [
        %{table: {"public", "articles"}, operation: :select, columns: ["id"]}
      ])

    start_supervised!(
      {Authzura, name: __MODULE__, repo: Repo, source: {Native, []}, poll_interval: nil}
    )

    assert :ok = Authzura.reload(__MODULE__)
    events = for phase <- [:start, :stop], do: [:authzura, :input, phase]
    TelemetryHelper.forward!(make_ref(), events, instance: __MODULE__)
    trusted = NativeFixture.stamped_session(__MODULE__, :system, id, "reader", %{})
    assert {:ok, _} = Authzura.all_input("articles", trusted, %{}, @opts)
    assert [{_, %{role: "reader"}}, {_, %{role: "reader"}}] = TelemetryHelper.drain()
  end

  test "unstamped session refused at every entry point" do
    id =
      NativeFixture.system_role(Repo, "admin", [
        %{table: {"public", "articles"}, operation: :select, columns: ["id"]},
        %{table: {"public", "articles"}, operation: :update, columns: ["title"]}
      ])

    Repo.transaction(fn ->
      Repo.query!("SET LOCAL authzura.system_write = 'on'")
      Repo.query!("INSERT INTO authzura.tracked_functions VALUES ('public','search')")
    end)

    start_supervised!(
      {Authzura,
       name: __MODULE__, repo: Repo, source: {Native, []}, admin_role: "admin", poll_interval: nil}
    )

    assert :ok = Authzura.reload(__MODULE__)
    trusted = NativeFixture.stamped_session(__MODULE__, :system, id, "admin", %{})
    assert {:ok, _} = Authzura.permission(trusted, Article, @opts)
    assert {:ok, _} = Authzura.write_scope(Article, trusted, :update, @opts)
    assert :ok = Authzura.authorize_function(trusted, "search", @opts)
    assert Authzura.function_allowed?(trusted, "search", @opts)
    {:ok, plain} = Session.new(%{}, default_role: id, tenant: "org")

    for session <- [
          plain,
          %{plain | stamp: {__MODULE__, "another"}},
          %{plain | stamp: {:other, "org"}}
        ] do
      for enforce <- [
            &Authzura.scope(Article, &1, @opts),
            &Authzura.all(Article, &1, @opts),
            &Authzura.one(Article, &1, @opts),
            &Authzura.get(Article, &1, 1, @opts),
            &Authzura.all_input(Article, &1, %{}, @opts),
            &Authzura.scope_input(Article, &1, %{}, @opts),
            &Authzura.filter_rows(Article, &1, @opts),
            &Authzura.write_scope(Article, &1, :update, @opts),
            &Authzura.permission(&1, Article, @opts),
            &Authzura.allowed_columns(&1, Article, @opts),
            &Authzura.validate_columns(&1, Article, [:id], @opts),
            &Authzura.authorize_function(&1, "search", @opts)
          ] do
        assert {:error, :forbidden} = enforce.(session)
      end

      refute Authzura.function_allowed?(session, "search", @opts)
    end
  end
end
