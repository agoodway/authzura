defmodule Authzura.Sources.Hasura.Transition.Baseline do
  @moduledoc false
  # The creation steps that rebuild a normalized document from
  # `Transition.empty/0`, in this order: sources, tables, functions,
  # relationships, permissions (in `Metadata.operations/0` order), function
  # permissions. Each step is `from: :absent` and carries the stored value at
  # its address, so replaying them with `Transition.replay/1` reproduces the
  # document without normalizing it again. A function permission carries
  # `at:`, its stored index, because function permissions keep their order.
  #
  # The document is read with the `Normalize.Parse` primitives, so a table or
  # function may be named in any form the engine reads, and a document whose
  # lists, entries or names have another shape raises `Normalize.Error`,
  # which `Parse.run/1` returns.

  import Authzura.Sources.Hasura.Normalize.Parse,
    only: [
      identity_key: 1,
      list!: 3,
      object!: 2,
      optional: 5,
      qualified!: 2,
      required!: 4,
      run: 1,
      string!: 2,
      unique!: 4
    ]

  alias Authzura.Sources.Hasura.Metadata
  alias Authzura.Sources.Hasura.Normalize
  alias Authzura.Sources.Hasura.Normalize.Error
  alias Authzura.Sources.Hasura.Transition

  @doc """
  Whether the stored `document` (nil when nothing is stored) has the shape
  `steps/1` reads and holds only keys `Normalize` reads. The error names the
  path of what does not, never a value.
  """
  @spec check_shape(term()) :: :ok | {:error, Error.t()}
  def check_shape(nil), do: :ok

  def check_shape(document) do
    case run(fn -> steps(document) end) do
      {:ok, _steps} -> Normalize.known_keys(document, :stored)
      {:error, %Error{} = error} -> {:error, %{error | side: :stored}}
    end
  end

  @doc """
  Whether the stored `document` names each source once. The engine keeps the
  last of two sources of one name, so a reader that keeps the first would
  see an empty source where the engine has tables. The error names the path,
  never a value; a document of another shape passes, for `check_shape/1`.
  """
  @spec check_sources(term()) :: :ok | {:error, Error.t()}
  def check_sources(document) do
    case run(fn -> distinct_sources!(document) end) do
      {:ok, :ok} -> :ok
      {:error, %Error{} = error} -> {:error, %{error | side: :stored}}
    end
  end

  defp distinct_sources!(%{"sources" => sources}) when is_list(sources) do
    names = for %{"name" => name} <- sources, do: name
    unique!(names, & &1, ["sources"], "source")
    :ok
  end

  defp distinct_sources!(_document), do: :ok

  @doc "The creation steps for `document`; raises `Normalize.Error` for a malformed one."
  @spec steps(map()) :: [Transition.step()]
  def steps(document) do
    distinct_sources!(document)

    sources =
      for {source, path} <- document |> object!([]) |> entries("sources", []),
          do: {required!(source, "name", path, &string!/2), source, path}

    tables = objects(sources, "tables", "table")
    functions = objects(sources, "functions", "function")

    Enum.concat([
      for(
        {name, source, _path} <- sources,
        do: create({:source, name}, source, ["name", "tables", "functions"])
      ),
      for(
        {source, table, entry, _path} <- tables,
        do: create({:table, source, table}, entry, ["table" | Transition.table_dependents()])
      ),
      for(
        {source, function, entry, _path} <- functions,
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

  # The entries of each table's `sections`, each section with its own tag.
  defp children(tables, sections, id_key, address) do
    for {source, table, entry, path} <- tables,
        {section, tag} <- sections,
        {child, at} <- entries(entry, section, path) do
      id = required!(child, id_key, at, &string!/2)
      create(address.(source, table, tag, id), child, [id_key])
    end
  end

  defp function_permissions(functions) do
    for {source, function, entry, path} <- functions,
        {{child, at}, index} <- entry |> entries("permissions", path) |> Enum.with_index() do
      role = required!(child, "role", at, &string!/2)
      {address, opts} = create({:function_permission, source, function, role}, child, ["role"])
      {address, opts ++ [at: index]}
    end
  end

  defp create(address, entry, drop), do: {address, from: :absent, to: Map.drop(entry, drop)}

  # `{source, {schema, name}, entry, path}` for each entry in each source's `list_key`.
  defp objects(sources, list_key, id_key) do
    for {source, document, path} <- sources, {entry, at} <- entries(document, list_key, path) do
      {source, entry |> required!(id_key, at, &qualified!/2) |> identity_key(), entry, at}
    end
  end

  # `{entry, path}` for each object in the list at `key`; none when it is
  # absent. As in the engine, a null list also reads as absent, except a
  # source's `tables`; null `sources` are refused as well.
  defp entries(object, key, path) when key in ["sources", "tables"],
    do: object |> Map.get(key, []) |> objects!(path ++ [key])

  defp entries(object, key, path), do: optional(object, key, path, &objects!/2, [])

  defp objects!(values, path), do: list!(values, path, &{object!(&1, &2), &2})
end
