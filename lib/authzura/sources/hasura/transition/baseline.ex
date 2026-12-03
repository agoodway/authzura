defmodule Authzura.Sources.Hasura.Transition.Baseline do
  @moduledoc false
  # The creation steps that rebuild a normalized document from
  # `Transition.empty/0`, in this order: sources, tables, functions,
  # relationships, permissions (in `Metadata.operations/0` order), function
  # permissions. Each step is `from: :absent` and carries the stored value at
  # its address, so replaying them with `Transition.replay/1` reproduces the
  # document without normalizing it again. A function permission carries
  # `at:`, its stored index, because function permissions keep their order.

  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Sources.Hasura.Normalize.Parse
  alias Authzura.Sources.Hasura.Transition

  @doc "The creation steps for `document`."
  @spec steps(map()) :: [Transition.step()]
  def steps(%{"sources" => sources}) when is_list(sources) do
    entries = for source <- sources, do: {source["name"], source}
    tables = entries(entries, "tables", "table")
    functions = entries(entries, "functions", "function")

    Enum.concat([
      for(
        {name, source} <- entries,
        do: create({:source, name}, source, ["name", "tables", "functions"])
      ),
      for(
        {source, table, entry} <- tables,
        do: create({:table, source, table}, entry, ["table" | Transition.table_dependents()])
      ),
      for(
        {source, function, entry} <- functions,
        do: create({:function, source, function}, entry, ["function", "permissions"])
      ),
      children(
        tables,
        Metadata.relationship_sections(),
        "name",
        &{:relationship, &1, &2, &3, &4}
      ),
      children(tables, Metadata.operations(), "role", &{:permission, &1, &2, &3, &4}),
      function_permissions(functions)
    ])
  end

  def steps(_document), do: []

  # The entries of each table's `sections`, each section with its own tag.
  defp children(tables, sections, id_key, address) do
    for {source, table, entry} <- tables,
        {section, tag} <- sections,
        child <- Map.get(entry, section, []) do
      create(address.(source, table, tag, child[id_key]), child, [id_key])
    end
  end

  defp function_permissions(functions) do
    for {source, function, entry} <- functions,
        {child, index} <- entry |> Map.get("permissions", []) |> Enum.with_index() do
      {{:function_permission, source, function, child["role"]},
       from: :absent, to: Map.delete(child, "role"), at: index}
    end
  end

  defp create(address, entry, drop), do: {address, from: :absent, to: Map.drop(entry, drop)}

  # `{source, {schema, name}, entry}` for each entry in each source's `list_key`.
  defp entries(sources, list_key, id_key) do
    for {source, document} <- sources, entry <- Map.get(document, list_key, []) do
      {source, Parse.identity_key(entry[id_key]), entry}
    end
  end
end
