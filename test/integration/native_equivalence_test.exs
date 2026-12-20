defmodule Authzura.Integration.NativeEquivalenceTest do
  use Authzura.CommittedCase

  alias Authzura.{Convert, HasuraFixture, Telemetry}
  alias Authzura.Native.Migration.Runner
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native
  alias Authzura.Test.Schemas.{Article, Comment, User}

  @hasura Module.concat(__MODULE__, HasuraPolicy)
  @native Module.concat(__MODULE__, NativePolicy)
  @function {"public", "search_comments"}
  @roles ~w(author published lim comment_writer everyone unknown)

  setup do
    Fixture.seed!(Repo)
    document = Fixture.metadata() |> Fixture.with_full_role() |> Fixture.with_function_grant()
    HasuraFixture.put_metadata!(Repo, document)
    roles = convert!()

    start_supervised!(
      {Authzura,
       name: @hasura, repo: Repo, source: {Authzura.Sources.Hasura, []}, poll_interval: nil}
    )

    start_supervised!(
      {Authzura,
       name: @native, repo: Repo, source: {Native, []}, assignments: :claims, poll_interval: nil}
    )

    for instance <- [@hasura, @native], do: assert(:ok = Authzura.reload(instance))
    %{converted: roles}
  end

  # The native rules are the Hasura rules, converted the way a migration does.
  # Returns the converted roles.
  defp convert! do
    assert {:ok, %{steps: steps}} = Convert.steps(Repo, [])
    assert {:ok, :ok} = Repo.transaction(fn -> Runner.run(Repo, steps, :up) end)
    for {{:role, name}, _step} <- steps, do: name
  end

  defp same(role, read) do
    session = HasuraFixture.session!(role, %{"x-hasura-user-id" => "1"})
    expected = read.(session, @hasura) |> classify()
    assert read.(session, @native) |> classify() == expected
    expected
  end

  defp classify({:error, reason}), do: {:error, Telemetry.reason_class(reason)}
  defp classify({:ok, _} = success), do: success

  test "roots apply the same row filters, column projections and limits" do
    query = from(a in Article, order_by: a.id)
    read = &Authzura.all(query, &1, instance: &2)
    assert {:ok, [%{id: 1}, %{id: 2}]} = same("author", read)
    assert {:ok, [%{id: 2}, %{id: 4}]} = same("published", read)
    assert {:ok, [%{id: 1, title: "Alpha"}, %{id: 2, title: "beta"}]} == same("lim", read)
    assert {:error, :forbidden} = same("unknown", read)
  end

  test "preloads enforce the child role's own filter" do
    query = from(a in Article, order_by: a.id)

    assert {:ok, [%{id: 1, comments: [%{"id" => 1}]}, %{id: 2, comments: [%{"id" => 3}]}]} =
             same("author", &Authzura.all(query, &1, instance: &2, preload: [:comments]))

    assert {:error, _} =
             same("published", &Authzura.all(query, &1, instance: &2, preload: [:comments]))
  end

  test "input operators return equivalent rows and errors in each source's syntax" do
    assert {:ok, [%{"id" => 2}]} = same("author", &input(&1, &2, "id", "gt", 1))

    assert {:error, :forbidden_columns} =
             same("author", &input(&1, &2, "internal_notes", "eq", "x"))

    assert {:error, _} = same("author", &input(&1, &2, "id", "unknown", 1))
  end

  defp input(session, instance, column, operator, value) do
    name = if instance == @hasura, do: "_" <> operator, else: operator
    request = %{"columns" => ["id"], "filter" => %{column => %{name => value}}}
    Authzura.all_input("articles", session, request, instance: instance)
  end

  test "primary-key reads cannot distinguish an invisible article from a missing one" do
    assert {:ok, %{id: 1}} = same("author", &Authzura.get(Article, &1, 1, instance: &2))

    for id <- [3, 999] do
      assert {:ok, nil} = same("author", &Authzura.get(Article, &1, id, instance: &2))
    end
  end

  defp session(role), do: HasuraFixture.session!(role, %{"x-hasura-user-id" => "1"})

  # Hasura lists columns in the order of the permission, native in sorted order;
  # the allowed set is what must agree.
  defp write_scope(schema \\ Comment, role, operation, instance) do
    case Authzura.write_scope(schema, session(role), operation, instance: instance) do
      {:ok, scope} -> {:ok, %{scope | columns: Enum.sort(scope.columns)}}
      error -> classify(error)
    end
  end

  # The permission without its role, which the native source keys by id.
  defp described({:ok, %{columns: columns} = permission}),
    do: {:ok, %{permission | role: nil, columns: Enum.sort(columns)}}

  defp described(result), do: result

  test "every converted role reads, describes and writes the same on every table", %{
    converted: roles
  } do
    assert Enum.count_until(roles, 40) == 40 and "full" in roles

    granted =
      for role <- roles, schema <- [Article, Comment, User] do
        query = from(row in schema, order_by: row.id)
        read = same(role, &Authzura.all(query, &1, instance: &2))
        for id <- 1..4, do: same(role, &Authzura.get(schema, &1, id, instance: &2))
        permission = same(role, &(&1 |> Authzura.permission(schema, instance: &2) |> described()))

        writes =
          for operation <- [:insert, :update, :delete] do
            native = write_scope(schema, role, operation, @native)
            assert native == write_scope(schema, role, operation, @hasura)
            native
          end

        for {:ok, _granted} <- [read, permission | writes], do: {role, schema}
      end

    assert {"full", Article} in List.flatten(granted)
  end

  test "write scopes agree for insert, update and delete on comments, granted and refused" do
    for role <- @roles, operation <- [:insert, :update, :delete] do
      assert write_scope(role, operation, @native) == write_scope(role, operation, @hasura)
    end

    for operation <- [:insert, :update, :delete] do
      assert {:ok, _scope} = write_scope("comment_writer", operation, @native)
      assert {:error, :forbidden} = write_scope("author", operation, @native)
    end
  end

  test "function grants agree for every role, with one role allowed and one refused" do
    for role <- @roles do
      assert Authzura.function_allowed?(session(role), @function, instance: @native) ==
               Authzura.function_allowed?(session(role), @function, instance: @hasura)
    end

    assert Authzura.function_allowed?(session("comment_writer"), @function, instance: @native)
    refute Authzura.function_allowed?(session("author"), @function, instance: @native)
  end
end
