defmodule Authzura.Sources.Hasura.Normalize.Parse do
  @moduledoc false
  # Shared parsing primitives for `Authzura.Sources.Hasura.Normalize`. They
  # mirror aeson's `.:` (required, `null` is passed to the parser) and `.:?`
  # (optional, `null` reads as absent), and raise the first failure as an
  # `%Error{}`, which `run/1` returns as `{:error, %Error{}}`.

  alias Authzura.Sources.Hasura.BoolExp
  alias Authzura.Sources.Hasura.Normalize.Error

  @type path :: [String.t()]

  @qualified_keys ~w(schema name)

  # GraphQL names (`Language.GraphQL.Draft.Syntax.mkName`).
  @gql_name ~r/\A[_A-Za-z][_0-9A-Za-z]*\z/

  @doc false
  @spec run((-> term())) :: {:ok, term()} | {:error, Error.t()}
  def run(fun) do
    {:ok, fun.()}
  rescue
    error in Error -> {:error, error}
  end

  @doc false
  @spec fail!(Error.kind(), path()) :: no_return()
  def fail!(kind, path), do: fail!(kind, path, nil, :candidate)

  @doc false
  @spec fail!(Error.kind(), path(), String.t() | nil) :: no_return()
  def fail!(kind, path, detail), do: fail!(kind, path, detail, :candidate)

  @doc false
  @spec fail!(Error.kind(), path(), String.t() | nil, Error.side()) :: no_return()
  def fail!(kind, path, detail, side),
    do: raise(%Error{kind: kind, side: side, path: path, detail: detail})

  @doc false
  @spec invalid!(path(), String.t()) :: no_return()
  def invalid!(path, detail), do: fail!(:invalid, path, detail)

  @doc false
  @spec object!(term(), path()) :: map()
  def object!(%{__struct__: _}, path), do: invalid!(path, "expected plain JSON values")
  def object!(value, _path) when is_map(value), do: value
  def object!(_value, path), do: invalid!(path, "expected an object")

  @doc """
  Raises, naming no key, when `object` (a `what`) has a key that is not one of
  `keys`. A value that is not an object has no keys; the parser of that place
  refuses it.
  """
  @spec known_keys!(term(), [String.t()], path(), String.t()) :: :ok
  def known_keys!(object, keys, path, what) when is_map(object) do
    if Map.keys(object) -- keys == [],
      do: :ok,
      else: invalid!(path, "unexpected keys in #{what}")
  end

  def known_keys!(_object, _keys, _path, _what), do: :ok

  @doc "The objects among `values` when it is a list; none otherwise."
  @spec maps(term()) :: [map()]
  def maps(values) when is_list(values), do: Enum.filter(values, &is_map/1)
  def maps(_values), do: []

  @doc """
  Raises, naming no key, at the first key below `value` that is not a string
  and at the first struct, which JSON does not hold. JSON has only string
  keys, so an atom or number key is a mistake the engine would never read the
  way it is written.
  """
  @spec string_keys!(term(), path()) :: :ok
  def string_keys!(%{__struct__: _} = _value, path),
    do: invalid!(path, "expected plain JSON values")

  def string_keys!(%{} = value, path) do
    for {key, inner} <- value do
      if is_binary(key),
        do: string_keys!(inner, path ++ [key]),
        else: invalid!(path, "keys must be strings")
    end

    :ok
  end

  def string_keys!(values, path) when is_list(values) do
    values
    |> Enum.with_index()
    |> Enum.each(fn {value, i} -> string_keys!(value, path ++ [to_string(i)]) end)
  end

  def string_keys!(_value, _path), do: :ok

  @doc "`.:` - the key must be present; its value goes to `parse`."
  @spec required!(map(), String.t(), path(), (term(), path() -> term())) :: term()
  def required!(object, key, path, parse) do
    case Map.fetch(object, key) do
      {:ok, value} -> parse.(value, path ++ [key])
      :error -> invalid!(path ++ [key], "required key is missing")
    end
  end

  @doc "`.:?` - an absent or `null` key yields `default`."
  @spec optional(map(), String.t(), path(), (term(), path() -> term()), term()) :: term()
  def optional(object, key, path, parse, default \\ nil) do
    case Map.get(object, key) do
      nil -> default
      value -> parse.(value, path ++ [key])
    end
  end

  @doc false
  @spec string!(term(), path()) :: String.t()
  def string!(value, _path) when is_binary(value), do: value
  def string!(_value, path), do: invalid!(path, "expected a string")

  @doc "`NonEmptyText`."
  @spec non_empty!(term(), path()) :: String.t()
  def non_empty!(value, _path) when is_binary(value) and value != "", do: value
  def non_empty!(_value, path), do: invalid!(path, "expected a non-empty string")

  @doc false
  @spec boolean!(term(), path()) :: boolean()
  def boolean!(value, _path) when is_boolean(value), do: value
  def boolean!(_value, path), do: invalid!(path, "expected a boolean")

  @doc false
  @spec integer!(term(), path()) :: integer()
  def integer!(value, _path) when is_integer(value), do: value
  def integer!(_value, path), do: invalid!(path, "expected an integer")

  @doc false
  @spec number!(term(), path()) :: number()
  def number!(value, _path) when is_number(value), do: value
  def number!(_value, path), do: invalid!(path, "expected a number")

  @doc "A GraphQL name (`G.Name`)."
  @spec gql_name!(term(), path()) :: String.t()
  def gql_name!(value, path) do
    if gql_name?(value), do: value, else: invalid!(path, "expected a GraphQL name")
  end

  @doc false
  @spec gql_name?(term()) :: boolean()
  def gql_name?(value), do: is_binary(value) and Regex.match?(@gql_name, value)

  @doc "One of `allowed` (strings or integers), compared with `in`."
  @spec enum!(term(), path(), [String.t() | integer()]) :: String.t() | integer()
  def enum!(value, path, allowed) do
    if value in allowed,
      do: value,
      else: invalid!(path, "expected one of #{Enum.join(allowed, ", ")}")
  end

  @doc "A list of values each read by `parse`."
  @spec list!(term(), path(), (term(), path() -> term())) :: list()
  def list!(values, path, parse) when is_list(values) do
    values
    |> Enum.with_index()
    |> Enum.map(fn {value, i} -> parse.(value, path ++ [to_string(i)]) end)
  end

  def list!(_values, path, _parse), do: invalid!(path, "expected a list")

  @doc """
  A Postgres `QualifiedObject` (`Hasura/Backends/Postgres/SQL/Types.hs:290-300`):
  a bare string is a name in `public`, an object has `name` and an optional
  `schema` defaulting to `public`. Any other key refuses, so a misspelt
  `schema` cannot fall back to `public`. Serialized as `{schema, name}`.
  """
  @spec qualified!(term(), path()) :: map()
  def qualified!(value, path) do
    known_keys!(value, @qualified_keys, path, "an object name")

    case identity(value) do
      {:ok, {schema, name}} -> %{"schema" => schema, "name" => name}
      :error -> invalid!(path, "expected a string or an object with name")
    end
  end

  @doc "The `{schema, name}` of a qualified object, or `:error`."
  @spec identity(term()) :: {:ok, {String.t(), String.t()}} | :error
  def identity(%{"schema" => nil} = value), do: value |> Map.delete("schema") |> identity()
  def identity(value), do: BoolExp.table_ref(value)

  @doc "The sort key of a serialized qualified object (derived `Ord`: schema, then name)."
  @spec identity_key(map()) :: {String.t(), String.t()}
  def identity_key(%{"schema" => schema, "name" => name}), do: {schema, name}

  @doc """
  A `Comment` (`Hasura/RQL/Types/Common.hs:674-683`): `null` is automatic
  (`nil`), a string is explicit and `""` stays `""`.
  """
  @spec comment!(term(), path()) :: String.t() | nil
  def comment!(nil, _path), do: nil
  def comment!(value, path), do: string!(value, path)

  @doc """
  `parseListAsMap` (`Hasura/RQL/Types/Metadata/Common.hs:91-107`): fails when
  two entries share a key.
  """
  @spec unique!(list(), (term() -> term()), path(), String.t()) :: list()
  def unique!(entries, key, path, what) do
    if length(Enum.uniq_by(entries, key)) == length(entries),
      do: entries,
      else: invalid!(path, "multiple declarations of the same #{what}")
  end

  @doc """
  A list of entries read by `parse`, each `key` at most once
  (`parseListAsMap`), sorted by `key` (`listToMaybeOrdPairSort`).
  """
  @spec named_list!(term(), path(), (term(), path() -> map()), String.t(), String.t()) :: [map()]
  def named_list!(values, path, parse, key, what) do
    values
    |> list!(path, parse)
    |> unique!(& &1[key], path, what)
    |> Enum.sort_by(& &1[key])
  end

  @doc """
  `oMapFromL`: entries keyed by `key`, a later duplicate replacing an earlier
  one, then sorted by `key` (`listToMaybeOrdPairSort`).
  """
  @spec last_wins_sorted(list(), (term() -> term())) :: list()
  def last_wins_sorted(entries, key) do
    entries |> Map.new(&{key.(&1), &1}) |> Map.values() |> Enum.sort_by(key)
  end

  @doc "Adds `key` unless `value` is `nil`."
  @spec put_present(map(), String.t(), term()) :: map()
  def put_present(map, _key, nil), do: map
  def put_present(map, key, value), do: Map.put(map, key, value)

  @doc "Adds `key` unless `value` is an empty list or map (`listToMaybeOrdPair`)."
  @spec put_non_empty(map(), String.t(), term()) :: map()
  def put_non_empty(map, _key, empty) when empty == [] or empty == %{}, do: map
  def put_non_empty(map, key, value), do: put_present(map, key, value)

  @doc "Adds `key => true` only when `value` is true."
  @spec put_true(map(), String.t(), boolean()) :: map()
  def put_true(map, key, true), do: Map.put(map, key, true)
  def put_true(map, _key, false), do: map
end
