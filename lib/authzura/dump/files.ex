defmodule Authzura.Dump.Files do
  @moduledoc false
  # The directory side of a dump: which files it owns, what is stale, and how
  # files are written whole. Policy dumps decide what the files hold; this
  # module never follows a symbolic link and never half writes a file.
  #
  # The bang functions raise `File.Error` and `File.RenameError`; `guarded/1`
  # returns them as errors.

  alias Authzura.Util

  # The file that marks each kind of dump.
  @markers ["roles.json", "source.json"]

  # Ends the name a file has until it is whole.
  @partial ".authzura-tmp"

  @doc "Runs `fun`, returning a failed file operation as `{:error, error}`."
  @spec guarded((-> result)) :: result | {:error, Exception.t()} when result: term()
  def guarded(fun) do
    fun.()
  rescue
    error in [File.Error, File.RenameError] -> {:error, error}
  end

  @doc """
  `:ok` when `dir` is no symbolic link, and each of `folders` and each file of
  `paths` is missing or the plain folder or file it must be. Anything else is
  refused as `{:unsafe_path, path}`.
  """
  @spec plain_paths(Path.t(), [String.t()], [Path.t()]) ::
          :ok | {:error, {:unsafe_path, Path.t()}}
  def plain_paths(dir, folders, paths) do
    with :ok <- plain(dir, "", [:directory, :regular]),
         :ok <- Util.first_error(folders, &plain(dir, &1, [:directory])) do
      Util.first_error(paths, &plain(dir, &1, [:regular]))
    end
  end

  @doc """
  The sorted paths a dump owns in `dir`: the files and links directly inside
  `folders` with a `.json` name in any letter case, and the partial files an
  interrupted write left in them and in `dir`.
  """
  @spec present(Path.t(), [String.t()]) :: [Path.t()]
  def present(dir, folders),
    do: Enum.sort(listed(dir, "") ++ Enum.flat_map(folders, &listed(dir, &1)))

  @doc "The text of a file: `entry` with keys sorted at every depth, indented, one trailing newline."
  @spec json(term()) :: iodata()
  def json(entry), do: [entry |> Util.sort_keys() |> Jason.encode_to_iodata!(pretty: true), "\n"]

  # Whether `dir` is free, or a dump of the same kind: `accept` is called with
  # the text of `marker` when it exists; without it, `present` may hold only
  # partial files. The marker of another kind of dump is never accepted.
  defp dump?(dir, marker, present, accept) do
    own? =
      case read(dir, marker) do
        nil -> Enum.all?(present, &String.ends_with?(&1, @partial))
        json -> accept.(json)
      end

    own? and not Enum.any?(@markers -- [marker], &File.exists?(Path.join(dir, &1)))
  end

  @doc """
  Deletes the `present` paths `files` no longer holds, reporting each to
  `output`, then writes `files` with `marker` leading. `{:not_a_dump, dir}`
  when `dir` is neither free nor a dump of the same kind: `accept` tells from
  the text of `marker`.

  Stale files go first: on a file system that ignores letter case, a stale
  name may be the same file as a current one. `marker` marks what a failed
  write leaves as a dump the next run may complete.
  """
  @spec replace(Path.t(), [{Path.t(), iodata()}], [Path.t()], fun(), {Path.t(), fun()}) ::
          {:ok, non_neg_integer()} | {:error, {:not_a_dump, Path.t()}}
  def replace(dir, files, present, output, {marker, accept}) do
    if dump?(dir, marker, present, accept),
      do: replace!(dir, files, present, output, marker),
      else: {:error, {:not_a_dump, dir}}
  end

  defp replace!(dir, files, present, output, first) do
    Enum.each(present -- paths(files), fn path ->
      dir |> Path.join(path) |> File.rm!()
      output.("deleted: " <> path)
    end)

    files
    |> Enum.sort_by(fn {path, _json} -> path != first end)
    |> Enum.each(fn {path, json} -> put!(Path.join(dir, path), json) end)

    {:ok, length(files)}
  end

  @doc """
  `:ok` when `dir` holds exactly `files`, else `{:stale, paths}`: the sorted
  paths that differ, are missing, or are in `present` and not in `files`.
  """
  @spec stale(Path.t(), [{Path.t(), iodata()}], [Path.t()]) :: :ok | {:stale, [Path.t()]}
  def stale(dir, files, present) do
    outdated = for {path, json} <- files, read(dir, path) != IO.iodata_to_binary(json), do: path

    case outdated ++ (present -- paths(files)) do
      [] -> :ok
      stale -> {:stale, Enum.sort(stale)}
    end
  end

  @name ~r/\A[A-Za-z0-9_]+\z/

  @doc "Whether `name` may be part of a file name: ASCII letters, digits and `_`."
  @spec name?(String.t()) :: boolean()
  def name?(name), do: Regex.match?(@name, name)

  @doc "The paths of `files`."
  @spec paths([{Path.t(), iodata()}]) :: [Path.t()]
  def paths(files), do: Enum.map(files, &elem(&1, 0))

  # `:ok` when `path` is missing or of one of `types` itself, not through a link.
  defp plain(dir, path, types) do
    path = Path.join(dir, path)

    if unless_missing(fn -> File.lstat!(path).type end) in [nil | types],
      do: :ok,
      else: {:error, {:unsafe_path, path}}
  end

  # The files and links a dump owns directly inside `folder`: those with a
  # `.json` name in any letter case, except in `dir` itself (`""`), and those
  # an interrupted write left.
  defp listed(dir, folder) do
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
