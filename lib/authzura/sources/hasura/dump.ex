defmodule Authzura.Sources.Hasura.Dump do
  @moduledoc """
  Writes the metadata stored in `hdb_catalog.hdb_metadata` to readable JSON
  files, one per table and function, so the current rules can be kept in a
  repository, read and reviewed.

  The files hold one source, under a directory of your choice:

    * `source.json` - the source entry without its tables and functions
    * `tables/<schema>.<table>.json` - one tracked table's entry
    * `functions/<schema>.<function>.json` - one tracked function's entry

  Each file holds the stored entry: keys sorted at every depth, two-space
  indent, one trailing newline, and lists in their stored order. The same
  metadata always gives the same bytes.

  ## What the files do not cover

  Only the one source is dumped, so `check/3` says nothing about the rest of
  the stored metadata. Inherited roles change what a role may read, so a
  database that stores any is refused. Every other top-level section that is
  not empty, and every other source, is reported by name to `:output` as
  `not covered: <name>`, by both functions.

  ## The directory

  `write/3` owns the `tables/` and `functions/` folders: it deletes every
  other `.json` file directly inside them, whatever the letter case of its
  name, and a symbolic link with such a name (the link, never its target). It
  also deletes the `.authzura-tmp` files an interrupted write left, in those
  folders and in the directory itself (`.source.json.authzura-tmp`). It
  deletes no other file, and reports each as `deleted: <path>`. It first makes sure an earlier dump of the same
  source wrote the directory: `source.json` must hold the source's name, or,
  when there is none, the two folders must hold no `.json` file.

  `check/3` compares the directory with the database and writes nothing. Both
  only read the database. Neither follows a symbolic link at `tables`,
  `functions` or the path of a file it writes: they refuse it.

  Each file is written under a temporary name and renamed, so no file is ever
  half written. A write that fails can leave a partial dump, which `check/3`
  reports as stale; run it again.

  ## Refusals

  Everything is checked before the first file is written or deleted. An error
  names a place in the metadata or a path, never a metadata value:

    * `:no_metadata` - the database stores no metadata
    * `:source_not_found` - the database stores metadata, but no such source
    * `Authzura.Sources.Hasura.Normalize.Error`:
        * the source may hold a credential inline: a `database_url` that is a
          string, a `password` in `connection_parameters`, a `from_env` that
          is no environment variable name, a setting that holds a URL or a
          `password=` pair, or a setting the metadata reader does not know.
          The main connection, every read replica and every connection set
          member are checked
        * a permission's `validate_input` holds a header with a literal `value`, or
          a `url` with userinfo or a query string. A token in the path of a
          URL is not caught
        * a table or function entry, or a permission in it, has a key the
          metadata reader does not know, which the engine ignores: a rule
          that holds one can read tighter than it is
        * the stored entry is malformed
        * the database stores inherited roles, or the source holds a section
          Authzura does not write, such as event triggers, whose headers may
          hold a secret
        * a schema, table or function name holds anything but ASCII letters,
          digits and `_`, or two entries would be written to one file (names
          are compared ignoring letter case, as some file systems do)
    * `Authzura.Sources.Hasura.Catalog.Error` - the catalog cannot be read
    * `:no_directory` - the directory is `""`
    * `{:not_a_dump, dir}` - `write/3` only: `dir/source.json` names another
      source, or there is no `source.json` and `tables/` or `functions/` holds a
      `.json` file
    * `{:unsafe_path, path}` - `path` is a symbolic link, or not the plain
      file or folder it must be
    * `{:database, kind, line}` - a database failure's bounded kind, and a
      line naming it
    * `File.Error` and `File.RenameError` - a file or folder could not be
      read, written, renamed or deleted

  ## Secrets it does not catch

  Read the first dump before you commit it. These are written as stored:

    * a literal in a permission filter, a check or a column preset
    * the free text of any `comment`
    * the text of a `connection_template`
    * a token in the path of a `validate_input` URL
    * a credential in the `username`, `host` or `database` of
      `connection_parameters`, or in `dynamic_from_file`, unless it looks like
      a URL or a `password=` pair
    * a password given as a `from_env` name, when it is letters, digits and `_`
  """

  import Authzura.Sources.Hasura.Normalize.Parse,
    only: [
      fail!: 4,
      invalid!: 2,
      list!: 3,
      object!: 2,
      optional: 5,
      qualified!: 2,
      required!: 4,
      unique!: 4
    ]

  alias Authzura.Sources.Hasura.{Apply, Catalog, Metadata, MigrationRunner, Normalize, Secrets}
  alias Authzura.Sources.Hasura.Normalize.{Parse, Sections, Source, Table}
  alias Authzura.Store
  alias Authzura.Util

  # The folders `write/3` owns: each source section dumped one file per entry,
  # and the key that names the entry.
  @sections [{"tables", "table"}, {"functions", "function"}]

  @source_file "source.json"

  # Ends the name a file has until it is whole.
  @partial ".authzura-tmp"

  @name ~r/\A[A-Za-z0-9_]+\z/

  @typedoc "Why a dump or a check was refused or failed; see the moduledoc."
  @type error ::
          :no_metadata
          | :source_not_found
          | Normalize.Error.t()
          | Catalog.Error.t()
          | :no_directory
          | {:not_a_dump, Path.t()}
          | {:unsafe_path, Path.t()}
          | {:database, Store.error_kind(), String.t()}
          | %File.Error{}
          | %File.RenameError{}

  @doc """
  The files of `source` in the metadata `document`, sorted by path. Paths are
  relative to the dump's directory.
  """
  @spec files(document :: map(), source :: String.t()) ::
          {:ok, [{Path.t(), iodata()}]} | {:error, error()}
  def files(document, source) do
    case Parse.run(fn -> document |> source!(source) |> source_files!() end) do
      {:ok, []} -> {:error, :source_not_found}
      {:ok, files} -> {:ok, files}
      {:error, %Normalize.Error{} = error} -> {:error, %{error | side: :stored}}
    end
  end

  @doc """
  Writes the metadata `repo` stores to `dir`, creating it when it is missing,
  and deletes the stale files it owns (see the moduledoc). Returns
  the number of files the source has, unchanged ones included.

  Options:

    * `:source_name` - the source to write (default: the configured
      `config :authzura, metadata_source:`, else `"default"`)
    * `:output` - receives each `not covered:` and `deleted:` line (default
      `&IO.puts/1`)
  """
  @spec write(module(), Path.t(), keyword()) :: {:ok, non_neg_integer()} | {:error, error()}
  def write(repo, dir, opts \\ []) do
    with_files(repo, dir, opts, fn files, present, %{source_name: source, output: output} ->
      if dump_of?(dir, source, present),
        do: replace!(dir, files, present -- paths(files), output),
        else: {:error, {:not_a_dump, dir}}
    end)
  end

  # Stale files go first: on a file system that ignores letter case, a stale
  # name may be the same file as a current one. Then `source.json`: it marks
  # what a failed write leaves as a dump the next run may complete.
  defp replace!(dir, files, stale, output) do
    Enum.each(stale, fn path ->
      dir |> Path.join(path) |> File.rm!()
      output.("deleted: " <> path)
    end)

    files
    |> Enum.sort_by(fn {path, _json} -> path != @source_file end)
    |> Enum.each(fn {path, json} -> put!(Path.join(dir, path), json) end)

    {:ok, length(files)}
  end

  @doc """
  Compares `dir` with the metadata `repo` stores, writing nothing. `:stale`
  lists, sorted and relative to `dir`, each file that differs, is missing, or
  is one `write/3` would delete. Takes the options of `write/3`.

  `:ok` covers the one source only: other sources and top-level sections are
  reported to `:output`, not compared, and stored inherited roles are refused.
  """
  @spec check(module(), Path.t(), keyword()) :: :ok | {:stale, [Path.t()]} | {:error, error()}
  def check(repo, dir, opts \\ []) do
    with_files(repo, dir, opts, fn files, present, _opts ->
      outdated = for {path, json} <- files, read(dir, path) != IO.iodata_to_binary(json), do: path

      case outdated ++ (present -- paths(files)) do
        [] -> :ok
        stale -> {:stale, Enum.sort(stale)}
      end
    end)
  end

  # Runs `work` with the files to hold, the paths `present/2` finds and the
  # options, once nothing is refused.
  defp with_files(_repo, "", _opts, _work), do: {:error, :no_directory}

  defp with_files(repo, dir, opts, work) do
    opts =
      opts
      |> Keyword.validate!(source_name: MigrationRunner.source_name(), output: &IO.puts/1)
      |> Map.new()

    with {:ok, baseline} <- Apply.guarded(fn -> Catalog.baseline(repo) end),
         {:ok, document} <- stored(baseline),
         {:ok, files} <- files(document, opts.source_name),
         :ok <-
           Util.first_error(@sections, fn {folder, _key} -> plain(dir, folder, :directory) end),
         :ok <- Util.first_error(paths(files), &plain(dir, &1, :regular)) do
      document |> uncovered(opts.source_name) |> Enum.each(&opts.output.("not covered: " <> &1))
      present = present(dir, "") ++ Enum.flat_map(@sections, &present(dir, elem(&1, 0)))
      work.(files, Enum.sort(present), opts)
    end
  rescue
    error in [File.Error, File.RenameError] -> {:error, error}
  end

  defp paths(files), do: Enum.map(files, &elem(&1, 0))

  defp stored(%{document: nil}), do: {:error, :no_metadata}
  defp stored(%{document: document}), do: {:ok, document}

  # Reading the metadata.

  # The names of the sections and sources of `document` the files leave out,
  # each printable on one line.
  defp uncovered(document, source) do
    sections = document |> Map.drop(["version", "sources"]) |> Sections.present()

    others =
      for {entry, index} <- Enum.with_index(document["sources"]),
          name = Sections.source_label(entry, index),
          name != source,
          do: name

    Enum.map(sections ++ others, &(&1 |> inspect() |> String.slice(1..-2//1)))
  end

  # The entry of `name`, as a list of at most one.
  defp source!(document, name) do
    document = object!(document, [])

    unless Sections.empty?(document["inherited_roles"]),
      do: fail!(:unsupported_section, ["inherited_roles"], nil, :stored)

    document
    |> optional("sources", [], &list!(&1, &2, fn source, at -> object!(source, at) end), [])
    |> Enum.filter(&match?(%{"name" => ^name}, &1))
    |> unique!(& &1["name"], ["sources"], "source")
  end

  defp source_files!([]), do: []

  defp source_files!([%{"name" => name} = source]) do
    path = ["sources", name]
    Sections.check!(%{"sources" => [source]}, :stored)

    entry = Map.drop(source, Enum.map(@sections, &elem(&1, 0)))
    Secrets.source!(source, path)

    # Hasura always stores `tables`; a source without it is not read as empty.
    required!(source, "tables", path, &list!(&1, &2, fn _table, _at -> :ok end))

    entries =
      for {section, key} <- @sections,
          file <- optional(source, section, path, &section_files!(&1, &2, section, key), []),
          do: file

    [{@source_file, entry} | entries]
    |> Enum.sort_by(&elem(&1, 0))
    |> Enum.map(fn {file, entry} -> {file, json(entry)} end)
  end

  defp section_files!(entries, path, section, key) do
    files =
      list!(entries, path, fn entry, at ->
        {Path.join(section, file_name!(entry, key, at) <> ".json"), entry}
      end)

    case files -- Enum.uniq_by(files, fn {file, _entry} -> String.downcase(file) end) do
      [] ->
        files

      [{_file, entry} | _] ->
        refuse_name!(entry, key, path, "names another #{key}'s file, ignoring letter case")
    end
  end

  # The `schema.name` of an entry that the reader knows every key of.
  defp file_name!(entry, key, path) do
    %{"schema" => schema, "name" => name} =
      entry |> object!(path) |> required!(key, path, &qualified!/2)

    unless Enum.all?([schema, name], &Regex.match?(@name, &1)),
      do: refuse_name!(entry, key, path, "may hold only ASCII letters, digits and _")

    label = Metadata.label({schema, name})
    known_entry!(key, entry, List.replace_at(path, -1, label))
    label
  end

  @spec refuse_name!(map(), String.t(), Parse.path(), String.t()) :: no_return()
  defp refuse_name!(entry, key, path, rule),
    do: invalid!(path, "#{entry |> Sections.object_label(key, 0) |> inspect()} #{rule}")

  defp known_entry!("table", entry, path) do
    Table.parse!(entry, path)
    Table.known_keys!(entry, path)
    Secrets.table!(entry, path)
  end

  # `Source.parse!/2` has read the entry.
  defp known_entry!("function", entry, path), do: Source.known_function!(entry, path)

  defp json(entry),
    do: [entry |> Util.sort_keys() |> Jason.encode_to_iodata!(pretty: true), "\n"]

  # The directory. The bang functions raise `File.Error` and
  # `File.RenameError`, which `with_files/4` returns.

  # `:ok` when `path` is missing or of `type` itself, not through a link.
  defp plain(dir, path, type) do
    path = Path.join(dir, path)

    case unless_missing(fn -> File.lstat!(path).type end) do
      found when found in [nil, type] -> :ok
      _other -> {:error, {:unsafe_path, path}}
    end
  end

  # Whether `dir` is a dump of `source`, or holds nothing a write would
  # delete or overwrite but what an interrupted one left.
  defp dump_of?(dir, source, present) do
    case read(dir, @source_file) do
      nil -> Enum.all?(present, &String.ends_with?(&1, @partial))
      json -> match?({:ok, %{"name" => ^source}}, Jason.decode(json))
    end
  end

  # The files and links a dump owns directly inside `folder`: those with a
  # `.json` name in any letter case, except in `dir` itself (`""`), and those
  # an interrupted write left.
  defp present(dir, folder) do
    path = Path.join(dir, folder)

    for name <- unless_missing(fn -> File.ls!(path) end) || [],
        String.ends_with?(name, @partial) or (folder != "" and json?(name)),
        File.lstat!(Path.join(path, name)).type in [:regular, :symlink],
        do: Path.join(folder, name)
  end

  defp json?(name), do: name |> String.downcase() |> String.ends_with?(".json")

  defp read(dir, path), do: unless_missing(fn -> dir |> Path.join(path) |> File.read!() end)

  # The result of `fun`, or `nil` when its path does not exist.
  defp unless_missing(fun) do
    fun.()
  rescue
    error in File.Error ->
      if error.reason == :enoent, do: nil, else: reraise(error, __STACKTRACE__)
  end

  # A file appears whole or not at all: it is written under another name in
  # its folder, which must not exist, and renamed.
  defp put!(path, json) do
    folder = Path.dirname(path)
    partial = Path.join(folder, "." <> Path.basename(path) <> @partial)
    File.mkdir_p!(folder)
    File.write!(partial, json, [:exclusive])
    File.rename!(partial, path)
  end
end
