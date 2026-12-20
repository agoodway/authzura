defmodule Authzura.Native.Dump do
  @moduledoc """
  Writes the native system policy to readable JSON files, so the rules can be
  kept in a repository, read and reviewed.

  The files sit under a directory of your choice:

    * `roles.json` - the format and its version, which mark the directory as a
      dump, and the system roles, sorted by name
    * `tables/<schema>.<table>.json` - one tracked table: its relationships and
      its grants per operation and role name
    * `functions/<schema>.<function>.json` - one tracked function and the names
      of the roles allowed to run it

  Each file holds keys sorted at every depth, a two-space indent and one
  trailing newline, so the same rules always give the same bytes. Grants are
  keyed by role name and role ids appear only in `roles.json`. A filter, a
  check and the presets are the stored documents. An operation without a grant
  is an empty object.

  Only system roles and their grants are dumped. Tenant roles and assignments
  are data, not policy.

  ## The directory

  `write/3` owns the `tables/` and `functions/` folders: it deletes every other
  `.json` file directly inside them, in any letter case, and reports each as
  `deleted: <path>`. It also deletes the `.authzura-tmp` files an interrupted
  write left. It writes only to a directory an earlier dump wrote: its
  `roles.json` must hold this format's marker, or there must be no `roles.json`
  and no `.json` file in `tables/` or `functions/`; and there must be no
  `source.json`, the file of a metadata dump. Any other `roles.json` is a
  foreign file and is never overwritten. `check/3` writes and deletes nothing.
  Neither follows a symbolic link, the directory itself included.

  A filter, a check or a preset keeps the exact value of every number and writes
  it as a number, never as a string. A number cannot be read, and is refused as
  `{:invalid_json, permission}`, when it has a decimal point or an exponent and
  more than 34 digits (leading zeros not counted), when its exponent is beyond
  about 6,100 in size, or when a whole number has more than 1,024 digits.

  ## Refusals

  Everything is checked before the first file is written or deleted.

    * `:no_directory` - the directory is `""`
    * `{:not_a_dump, dir}` - `write/3` only: `dir/roles.json` has no marker,
      there is none and `tables/` or `functions/` holds a `.json` file, or there
      is a `source.json`
    * `{:unsafe_path, path}` - `path` is a symbolic link, or not the plain file
      or folder it must be
    * `{:unsafe_name, :table | :function}` - a schema or name holds anything but
      ASCII letters, digits and `_`
    * `{:name_clash, :table | :function}` - two entries would be written to one
      file name, ignoring letter case
    * `{:invalid_json, %{role: name, table: {schema, name}, operation: operation}}` -
      a number in that permission is too long to read exactly (see above); the
      error holds no stored value
    * `:native_schema_not_installed`, or another database error kind
    * `File.Error` and `File.RenameError`
  """

  alias Authzura.Dump.Files
  alias Authzura.Native.Policy
  alias Authzura.Source
  alias Authzura.Sources.Native
  alias Authzura.Sources.Native.Loader
  alias Authzura.Util

  @operations ~w(select insert update delete)
  @roles_file "roles.json"
  @format "authzura.native"
  @version 1
  @folders ["tables", "functions"]

  @typedoc "Why a dump or a check was refused or failed; see the moduledoc."
  @type error ::
          :no_directory
          | {:not_a_dump, Path.t()}
          | {:unsafe_path, Path.t()}
          | {:unsafe_name, :table | :function}
          | {:name_clash, :table | :function}
          | {:invalid_json,
             %{role: String.t(), table: {String.t(), String.t()}, operation: String.t()}}
          | atom()
          | %File.Error{}
          | %File.RenameError{}

  @doc """
  Writes the policy `repo` stores to `dir`, creating it when it is missing, and
  deletes the stale files it owns. Returns the number of files the policy has.

  Options:

    * `:prefix` - the native schema (default `"authzura"`)
    * `:output` - receives each `deleted:` line (default `&IO.puts/1`)
  """
  @spec write(module(), Path.t(), keyword()) :: {:ok, non_neg_integer()} | {:error, error()}
  def write(repo, dir, opts \\ []) do
    with_files(repo, dir, opts, fn files, present, output ->
      Files.replace(dir, files, present, output, {@roles_file, &marked?/1})
    end)
  end

  defp marked?(json),
    do: match?({:ok, %{"format" => @format, "version" => @version}}, Jason.decode(json))

  @doc """
  Compares `dir` with the policy `repo` stores, writing nothing. `:stale` lists,
  sorted and relative to `dir`, each file that differs, is missing, or is one
  `write/3` would delete. Takes the options of `write/3`.
  """
  @spec check(module(), Path.t(), keyword()) :: :ok | {:stale, [Path.t()]} | {:error, error()}
  def check(repo, dir, opts \\ []),
    do:
      with_files(repo, dir, opts, fn files, present, _output ->
        Files.stale(dir, files, present)
      end)

  defp with_files(_repo, "", _opts, _work), do: {:error, :no_directory}

  defp with_files(repo, dir, opts, work) do
    opts = Keyword.validate!(opts, prefix: "authzura", output: &IO.puts/1)

    Files.guarded(fn ->
      with {:ok, files} <- files(repo, opts[:prefix]),
           :ok <- Files.plain_paths(dir, @folders, Files.paths(files)) do
        work.(files, Files.present(dir, @folders), opts[:output])
      end
    end)
  end

  # Reading.

  defp files(repo, prefix) do
    cfg = Native.config(repo: repo, prefix: prefix)

    with {:ok, policy} <- policy(repo, cfg),
         {:ok, tables} <- named(table_files(policy), :table),
         {:ok, functions} <- named(function_files(policy), :function) do
      {:ok,
       Enum.sort_by(
         [
           {@roles_file, Files.json(roles(policy))}
           | tables ++ functions
         ],
         &elem(&1, 0)
       )}
    end
  end

  defp policy(repo, cfg),
    do: Native.safe(fn -> Source.read_only(repo, fn -> read(cfg) end) end)

  defp read(cfg) do
    roles = Policy.system_roles(cfg)

    names = Map.new(roles, fn [id, name, _description] -> {id, name} end)
    rows = Policy.permission_rows(cfg, :system)

    with {:ok, permissions} <- Util.map_ok(rows, &decoded(&1, names)) do
      {:ok,
       %{
         roles: roles,
         tables: Policy.tracked_tables(cfg),
         relationships: Policy.relationships(cfg),
         functions:
           for(
             [schema, name, ids] <- Policy.tracked_functions(cfg),
             do: [schema, name, ids |> Enum.map(&names[&1]) |> Enum.sort()]
           ),
         permissions: permissions
       }}
    end
  end

  # A grant under its role's name, with the filter, check and presets read as
  # documents. A number too long to read exactly is refused, naming
  # the permission.
  defp decoded([id, schema, table, operation, columns, filter, check, presets | rest], names) do
    documents = Enum.map([filter, check, presets], &parse/1)

    if :invalid_json in documents do
      error = %{role: names[id], table: {schema, table}, operation: operation}
      {:error, {:invalid_json, error}}
    else
      {:ok, [names[id], schema, table, operation, columns | documents] ++ rest}
    end
  end

  defp parse(json) do
    case Loader.decode(json) do
      :invalid_json -> :invalid_json
      document -> exact(document)
    end
  end

  # A number a float cannot hold is a `Decimal`: written as the exact JSON
  # number it holds, never as a string.
  defp exact(%Decimal{} = number), do: Jason.Fragment.new(Decimal.to_string(number, :normal))
  defp exact(%{} = map), do: Map.new(map, fn {key, value} -> {key, exact(value)} end)
  defp exact(list) when is_list(list), do: Enum.map(list, &exact/1)
  defp exact(other), do: other

  defp roles(%{roles: roles}) do
    roles =
      for [id, name, description] <- Enum.sort_by(roles, &Enum.at(&1, 1)),
          do: %{"id" => id, "name" => name, "description" => description}

    %{"format" => @format, "version" => @version, "roles" => roles}
  end

  defp table_files(%{tables: tables} = policy) do
    for [schema, name] <- tables do
      {"tables", schema, name,
       %{
         "table" => ref(schema, name),
         "relationships" => relationships(policy.relationships, schema, name),
         "permissions" => permissions(policy.permissions, schema, name)
       }}
    end
  end

  defp relationships(rows, schema, table) do
    for [^schema, ^table, name, kind, target_schema, target, local, remote] <- rows do
      %{
        "name" => name,
        "kind" => kind,
        "target" => ref(target_schema, target),
        "local_columns" => local,
        "remote_columns" => remote
      }
    end
    |> Enum.sort_by(& &1["name"])
  end

  defp permissions(rows, schema, table) do
    granted =
      for [role, ^schema, ^table, operation | grant] <- rows, do: {operation, role, grant}

    Map.new(@operations, fn operation ->
      {operation, for({^operation, role, grant} <- granted, into: %{}, do: {role, grant(grant)})}
    end)
  end

  defp grant([
         columns,
         filter,
         check,
         presets,
         row_limit,
         aggregations,
         root_fields,
         backend_only
       ]) do
    %{
      "columns" => Enum.sort(columns),
      "filter" => filter,
      "check" => check,
      "presets" => presets,
      "row_limit" => row_limit,
      "allow_aggregations" => aggregations,
      "root_fields" => root_fields,
      "backend_only" => backend_only
    }
  end

  defp function_files(%{functions: functions}) do
    for [schema, name, roles] <- functions,
        do: {"functions", schema, name, %{"function" => ref(schema, name), "roles" => roles}}
  end

  defp ref(schema, name), do: %{"schema" => schema, "name" => name}

  # File names.

  # `{folder, schema, name, entry}` as `{path, json}`, refusing a name that is
  # no safe file name, and two names one file holds on a case-folding system.
  defp named(entries, kind) do
    with :ok <- Util.first_error(entries, &safe_name(&1, kind)),
         files = Enum.map(entries, &file/1),
         :ok <- distinct(files, kind) do
      {:ok, files}
    end
  end

  defp safe_name({_folder, schema, name, _entry}, kind),
    do:
      if(Files.name?(schema) and Files.name?(name), do: :ok, else: {:error, {:unsafe_name, kind}})

  defp file({folder, schema, name, entry}),
    do: {Path.join(folder, "#{schema}.#{name}.json"), Files.json(entry)}

  defp distinct(files, kind) do
    paths = Enum.map(files, &(&1 |> elem(0) |> String.downcase()))
    if paths == Enum.uniq(paths), do: :ok, else: {:error, {:name_clash, kind}}
  end
end
