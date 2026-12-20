defmodule Authzura.Test.Repo.Migrations.CreateParitySearchFunction do
  @moduledoc "A tracked function of the parity fixture, granted to one role."
  use Ecto.Migration

  def up do
    execute("""
    CREATE FUNCTION public.search_comments(term text) RETURNS SETOF public.comments
    LANGUAGE sql STABLE AS $$ SELECT * FROM public.comments WHERE body = term $$
    """)
  end

  def down, do: execute("DROP FUNCTION public.search_comments(text)")
end
