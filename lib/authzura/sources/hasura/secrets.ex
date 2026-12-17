defmodule Authzura.Sources.Hasura.Secrets do
  @moduledoc false
  # Where stored metadata may hold a credential in clear, and the one check
  # every writer of files uses before it writes: the dump, the converter and
  # the migration generator. Each function raises `Normalize.Error` naming
  # the place (a path), never a value, and the key of an unknown setting is
  # never part of a path.
  #
  #   * a source holds its credentials by reference: `from_env` or
  #     `dynamic_from_file`, never a `database_url` string, a `password`, or a
  #     URL or `password=` pair in any other setting;
  #   * a permission's `validate_input` holds no header `value` and no URL
  #     with userinfo or a query string. A token in the path of a URL is not
  #     caught.

  import Authzura.Sources.Hasura.Normalize.Parse,
    only: [invalid!: 2, maps: 1, run: 1]

  alias Authzura.Sources.Hasura.{Metadata, Normalize, Transition}
  alias Authzura.Sources.Hasura.Normalize.{Connection, Source}

  # A URL, or a `password=` pair of a PostgreSQL connection string.
  @connection_string ~r{://|password\s*=}i

  @variable ~r/\A[A-Za-z_][A-Za-z0-9_]*\z/

  # An `@` before the first `/`, `?` or `#` that follows an optional `...//`
  # prefix: userinfo, whatever the scheme or template in front of it.
  @userinfo ~r{\A(?:[^/?#]*//)?[^/?#@]*@}

  # Settings the reader knows and leaves out of its result when empty: the
  # source's own, and those of its connections.
  @optional Source.optional_keys() ++ Connection.optional_keys()

  # Values the reader accepts and the engine does not store.
  @unstored_defaults Connection.unstored_defaults()

  @inline "may hold a credential inline; use from_env or dynamic_from_file"
  @header "may hold a credential inline; use value_from_env"
  @url "may hold a credential in its userinfo or query string; keep it out of the URL"
  @unread "holds a setting the metadata reader does not know, which may be a credential"

  @permission_sections Map.new(Metadata.operations(), fn {key, op} -> {op, key} end)

  @doc """
  What to do about a refusal, for the writers of Elixir files: a step is
  Elixir, so a value that must not be in the file is read at migration time.
  """
  @spec way_out() :: String.t()
  def way_out do
    ~s|Write the value in the step by hand as System.fetch_env!("NAME"), which reads it | <>
      "when the migration runs, or move it to value_from_env or from_env in the metadata"
  end

  @doc """
  Raises unless every connection of the stored `source` entry names its
  credentials by reference. `path` ends with the source's label.
  """
  @spec source!(map(), Normalize.Parse.path()) :: :ok
  def source!(source, path) do
    read = source |> Map.put("tables", []) |> Source.parse!(0)
    by_reference!(Map.drop(source, ["tables", "functions"]), read, path)
  end

  @doc """
  Raises when a permission of the stored `table` entry, whose label ends
  `path`, holds a credential in its `validate_input`.
  """
  @spec table!(map(), Normalize.Parse.path()) :: :ok
  def table!(table, path) do
    for {section, _op} <- Metadata.operations(),
        %{"role" => role} = entry <- maps(Map.get(table, section)) do
      permission!(entry, path ++ [section, role])
    end

    :ok
  end

  @doc "`:ok`, or the first refusal among the values of `steps`, for the writers of step files."
  @spec steps([Transition.step()]) :: :ok | {:error, Normalize.Error.t()}
  def steps(steps) when is_list(steps) do
    case run(fn -> Transition.each_value!(steps, &value!/3) end) do
      {:ok, :ok} -> :ok
      {:error, %Normalize.Error{} = error} -> {:error, error}
    end
  end

  defp value!({:source, name}, value, path), do: source!(Map.put(value, "name", name), path)

  defp value!({:permission, _source, _table, op, role}, value, path)
       when is_map_key(@permission_sections, op),
       do: permission!(Map.put(value, "role", role), path)

  defp value!(_address, _value, _path), do: :ok

  defp permission!(
         %{"permission" => %{"validate_input" => %{"definition" => %{} = definition}}},
         path
       ) do
    at = path ++ ["permission", "validate_input", "definition"]

    case definition["url"] do
      url when is_binary(url) ->
        if Regex.match?(@userinfo, url) or String.contains?(url, "?"),
          do: invalid!(at ++ ["url"], @url)

      _other ->
        :ok
    end

    for {%{"value" => value}, i} when value != nil <-
          definition |> Map.get("headers") |> maps() |> Enum.with_index() do
      invalid!(at ++ ["headers", to_string(i)], @header)
    end

    :ok
  end

  defp permission!(_entry, _path), do: :ok

  # `read` is `stored` as the normalizer reads it, so a setting missing from
  # it is one no reader knows. Error paths hold only keys the normalizer knows:
  # an unknown key may itself be a secret.
  defp by_reference!(%{} = stored, %{} = read, path),
    do: Enum.each(stored, &setting!(&1, read, path))

  defp by_reference!([_ | _] = stored, read, path) do
    [stored, read]
    |> Enum.zip()
    |> Enum.with_index(fn {value, inner}, i -> by_reference!(value, inner, path ++ ["#{i}"]) end)
  end

  defp by_reference!(value, _read, path) when is_binary(value),
    do: if(Regex.match?(@connection_string, value), do: invalid!(path, @inline))

  defp by_reference!(_value, _read, _path), do: :ok

  defp setting!({"database_url", url}, _read, path) when is_binary(url),
    do: invalid!(path ++ ["database_url"], @inline)

  defp setting!({"from_env", name}, %{"from_env" => _name}, path) do
    unless Regex.match?(@variable, name),
      do: invalid!(path ++ ["from_env"], "is not the name of an environment variable")
  end

  defp setting!({"password", password}, _read, path) when password != nil,
    do: invalid!(path ++ ["password"], @inline)

  defp setting!({key, value}, read, path) when is_map_key(read, key),
    do: by_reference!(value, Map.fetch!(read, key), path ++ [key])

  defp setting!({key, value} = setting, _read, path) do
    cond do
      setting in @unstored_defaults -> :ok
      key in @optional and value in [nil, []] -> :ok
      key in @optional and is_map(value) -> by_reference!(value, %{}, path ++ [key])
      true -> invalid!(path, @unread)
    end
  end
end
