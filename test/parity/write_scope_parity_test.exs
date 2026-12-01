defmodule Authzura.Parity.WriteScopeParityTest do
  @moduledoc false
  use Authzura.ParityCase

  import Ecto.Query, only: [where: 3]

  alias Authzura.HasuraFixture
  alias Authzura.Parity.Hasura
  alias Authzura.Test.ParityRepo
  alias Authzura.Test.Schemas.Comment

  @role "comment_writer"
  @vars %{"x-hasura-user-id" => "1"}
  @insert """
  mutation InsertComment($comment: comments_insert_input!) {
    insert_comments(objects: [$comment]) {
      returning { id article_id author_id body }
    }
  }
  """
  @update """
  mutation UpdateComment($fields: comments_set_input!) {
    update_comments(where: {id: {_eq: 1}}, _set: $fields) {
      affected_rows
      returning { id body }
    }
  }
  """

  test "a permitted insert applies the same author preset and checks the resulting row" do
    assert {:ok, scope} = Authzura.write_scope(Comment, session(), :insert, instance: instance())
    assert scope.target == nil
    assert Enum.sort(scope.columns) == ["article_id", "body", "id"]
    assert scope.presets == %{"author_id" => 1}

    attrs = %{id: 70, article_id: 1, body: "Parity insert"}
    id = attrs.id

    assert {:error, local} =
             ParityRepo.transaction(fn ->
               %Comment{id: ^id} =
                 ParityRepo.insert!(
                   struct!(Comment, Map.put(attrs, :author_id, scope.presets["author_id"]))
                 )

               assert ParityRepo.exists?(where(scope.check, [comment], comment.id == ^id))

               %Comment{} = stored = ParityRepo.get!(Comment, id)
               ParityRepo.rollback(Map.take(stored, [:id, :article_id, :author_id, :body]))
             end)

    refute ParityRepo.get(Comment, id)

    try do
      assert {:ok, %{"returning" => [remote]}} =
               Hasura.query(
                 @insert,
                 %{comment: attrs},
                 "insert_comments",
                 impersonate(@role, @vars)
               )

      assert remote == Map.new(local, fn {key, value} -> {Atom.to_string(key), value} end)
    after
      Comment |> where([comment], comment.id == ^id) |> ParityRepo.delete_all()
    end
  end

  test "a target visible before update still fails the independent post-write check" do
    assert {:ok, scope} = Authzura.write_scope(Comment, session(), :update, instance: instance())
    assert scope.columns == ["body"]
    assert scope.presets == %{}

    # A foreign comment satisfies the post-write predicate but cannot be targeted.
    assert ParityRepo.exists?(where(scope.check, [comment], comment.id == 4))
    refute ParityRepo.exists?(where(scope.target, [comment], comment.id == 4))

    before = ParityRepo.get!(Comment, 1).body

    assert {:error, :permission_error} =
             ParityRepo.transaction(fn ->
               assert {1, _} =
                        scope.target
                        |> where([comment], comment.id == 1)
                        |> ParityRepo.update_all(set: [body: "blocked"])

               refute ParityRepo.exists?(where(scope.check, [comment], comment.id == 1))
               ParityRepo.rollback(:permission_error)
             end)

    assert ParityRepo.get!(Comment, 1).body == before

    assert {:error, "permission-error"} =
             Hasura.query(
               @update,
               %{fields: %{body: "blocked"}},
               "update_comments",
               impersonate(@role, @vars)
             )

    assert ParityRepo.get!(Comment, 1).body == before
  end

  defp session, do: HasuraFixture.session!(@role, @vars)
end
