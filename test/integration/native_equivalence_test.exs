defmodule Authzura.Integration.NativeEquivalenceTest do
  use Authzura.CommittedCase

  alias Authzura.{HasuraFixture, NativeFixture, Telemetry}
  alias Authzura.Parity.Fixture
  alias Authzura.Sources.Native
  alias Authzura.Test.Schemas.Article

  @hasura Module.concat(__MODULE__, HasuraPolicy)
  @native Module.concat(__MODULE__, NativePolicy)
  @articles {"public", "articles"}
  @comments {"public", "comments"}

  setup do
    Fixture.seed!(Repo)
    HasuraFixture.put_metadata!(Repo, Fixture.metadata())
    install_roles()

    start_supervised!(
      {Authzura,
       name: @hasura, repo: Repo, source: {Authzura.Sources.Hasura, []}, poll_interval: nil}
    )

    start_supervised!(
      {Authzura,
       name: @native, repo: Repo, source: {Native, []}, assignments: :claims, poll_interval: nil}
    )

    for instance <- [@hasura, @native], do: assert(:ok = Authzura.reload(instance))
    :ok
  end

  defp install_roles do
    article = %{table: @articles, operation: :select, columns: Fixture.article_columns()}
    owned = %{"v" => 1, "where" => %{"author_id" => %{"eq" => %{"session" => "user-id"}}}}

    NativeFixture.system_role(Repo, "author", [
      Map.put(article, :filter, owned),
      %{table: @comments, operation: :select, columns: ~w(id article_id body), filter: owned}
    ])

    NativeFixture.system_role(Repo, "lim", [
      %{table: @articles, operation: :select, columns: ~w(id title), row_limit: 2}
    ])

    NativeFixture.system_role(Repo, "published", [
      Map.put(article, :filter, %{"v" => 1, "where" => %{"is_published" => %{"eq" => true}}})
    ])

    {:ok, _} =
      Repo.transaction(fn ->
        Repo.query!("SET LOCAL authzura.system_write = 'on'")

        Repo.query!(
          """
          INSERT INTO authzura.relationships VALUES
            ('public', 'articles', 'comments', 'array', 'public', 'comments', '{id}', '{article_id}')
          """,
          [],
          log: false,
          telemetry_event: nil
        )
      end)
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
end
