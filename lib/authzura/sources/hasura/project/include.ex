defmodule Authzura.Sources.Hasura.Project.Include do
  @moduledoc false

  # YAML reading and `!include` resolution for Hasura metadata directories,
  # within the limits of one read run (a `%Include{}`).
  #
  # Two spellings are accepted: the tag form `key: !include "x.yaml"` and the
  # string form `key: "!include x.yaml"`. In both, the text after `!include `
  # is trimmed of `"` and resolved against the including file's directory; a
  # file whose extension is not `.yaml` is inlined as raw text.
  #
  # An include must name a relative path that resolves, symlinks followed, to
  # a file under the run's root directory. Every file read must be a regular
  # file of at most `file_bytes`. Per run, each included file is read once and
  # its resolved value reused, the bytes read are capped by `total_bytes`, the
  # include references by `includes`, and the YAML nodes built, aliases and
  # reused includes counted in full, by `nodes`.

  alias Authzura.Sources.Hasura.Project.Error
  alias Authzura.Sources.Hasura.Project.Include.Reader

  @limits %{
    file_bytes: 10 * 1024 * 1024,
    total_bytes: 100 * 1024 * 1024,
    includes: 100_000,
    nodes: 1_000_000
  }

  # Symlinks followed while resolving one path, as Linux's `MAXSYMLINKS`.
  @max_links 40

  @enforce_keys [:root, :real_root, :limits]
  defstruct [:root, :real_root, :limits, cache: %{}, bytes: 0, includes: 0, nodes: 0]

  @type t :: %__MODULE__{
          root: Path.t(),
          real_root: Path.t(),
          limits: %{atom() => non_neg_integer()},
          cache: %{Path.t() => {term(), non_neg_integer()}},
          bytes: non_neg_integer(),
          includes: non_neg_integer(),
          nodes: non_neg_integer()
        }

  @doc """
  A run rooted at `root`. `limits` overrides any of `:file_bytes`,
  `:total_bytes`, `:includes` and `:nodes`.
  """
  @spec new(Path.t(), keyword()) :: t()
  def new(root, limits \\ []) do
    root = Path.expand(root)

    %__MODULE__{
      root: root,
      real_root: real_path(root),
      limits: Map.merge(@limits, Map.new(limits))
    }
  end

  @doc """
  Reads the file at `path` as text. A missing file is `{:error, :enoent}`;
  a file that is not regular, unreadable or over a byte limit is an
  `%Error{}`.
  """
  @spec read_file(Path.t(), t()) :: {:ok, String.t(), t()} | {:error, :enoent | Error.t()}
  def read_file(path, run) do
    with {:ok, size} <- regular_size(path),
         :ok <- check_bytes(size, run, path),
         {:ok, text} <- read_bounded(path, run.limits.file_bytes),
         :ok <- check_bytes(byte_size(text), run, path) do
      {:ok, text, %{run | bytes: run.bytes + byte_size(text)}}
    end
  end

  @doc """
  Reads and parses the YAML file at `path`.

  A file with no content or no YAML document (only comments) parses to
  `nil`; a file with several documents reads the first, though a malformed
  later document still refuses the file. Errors are those of `read_file/2`,
  or `%Error{kind: :parse}` for invalid YAML.
  """
  @spec read_yaml(Path.t(), t()) :: {:ok, term(), t()} | {:error, :enoent | Error.t()}
  def read_yaml(path, run) do
    with {:ok, text, run} <- read_file(path, run) do
      if String.trim(text) == "", do: {:ok, nil, run}, else: parse(text, path, run)
    end
  end

  @doc """
  Replaces every `!include` reference inside `value` with the content it
  names. `base` is the directory relative paths resolve against, `includer`
  the file `value` came from, and `stack` the expanded paths of the files
  currently being read.
  """
  @spec resolve(term(), Path.t(), Path.t(), [Path.t()], t()) ::
          {:ok, term(), t()} | {:error, Error.t()}
  def resolve("!include " <> relative, base, includer, stack, run),
    do: include(String.trim(relative, "\""), base, includer, stack, run)

  def resolve(list, base, includer, stack, run) when is_list(list),
    do: map_reduce_ok(list, run, &resolve(&1, base, includer, stack, &2))

  def resolve(map, base, includer, stack, run) when is_map(map) do
    with {:ok, pairs, run} <-
           map_reduce_ok(Map.to_list(map), run, &resolve_pair(&1, base, includer, stack, &2)) do
      {:ok, Map.new(pairs), run}
    end
  end

  def resolve(other, _base, _includer, _stack, run), do: {:ok, other, run}

  @doc """
  Maps `fun` over `list` threading `acc`, stopping at the first error.
  `fun` returns `{:ok, value, acc}` or an error.
  """
  @spec map_reduce_ok(list(), acc, (term(), acc -> {:ok, term(), acc} | error)) ::
          {:ok, list(), acc} | error
        when acc: term(), error: term()
  def map_reduce_ok(list, acc, fun) do
    Enum.reduce_while(list, {:ok, [], acc}, fn item, {:ok, values, acc} ->
      case fun.(item, acc) do
        {:ok, value, acc} -> {:cont, {:ok, [value | values], acc}}
        error -> {:halt, error}
      end
    end)
    |> case do
      {:ok, values, acc} -> {:ok, Enum.reverse(values), acc}
      error -> error
    end
  end

  defp resolve_pair({key, value}, base, includer, stack, run) do
    with {:ok, resolved, run} <- resolve(value, base, includer, stack, run),
         do: {:ok, {key, resolved}, run}
  end

  defp include(relative, base, includer, stack, run) do
    path = base |> Path.join(relative) |> Path.expand()
    run = %{run | includes: run.includes + 1}

    cond do
      run.includes > run.limits.includes ->
        {:error, parse_error(includer, "too many !include references")}

      Path.type(relative) != :relative or not inside_root?(path, run) ->
        {:error, %Error{kind: :include_outside_root, file: includer, detail: relative}}

      path in stack ->
        {:error, %Error{kind: :include_cycle, file: includer, detail: path}}

      Map.has_key?(run.cache, path) ->
        reuse(run.cache[path], includer, run)

      Path.extname(path) != ".yaml" ->
        read_raw(path, includer, run)

      true ->
        read_nested(path, includer, stack, run)
    end
  end

  defp reuse({value, nodes}, includer, run) do
    with {:ok, run} <- add_nodes(run, nodes, includer), do: {:ok, value, run}
  end

  defp read_raw(path, includer, run) do
    with {:ok, text, run} <- included(read_file(path, run), path, includer),
         {:ok, run} <- add_nodes(run, 1, includer) do
      {:ok, text, cache(run, path, text, 1)}
    end
  end

  defp read_nested(path, includer, stack, run) do
    before = run.nodes

    with {:ok, value, run} <- included(read_yaml(path, run), path, includer),
         {:ok, value, run} <- resolve(value, Path.dirname(path), path, [path | stack], run) do
      {:ok, value, cache(run, path, value, run.nodes - before)}
    end
  end

  defp included({:error, :enoent}, path, includer),
    do: {:error, %Error{kind: :missing_include, file: includer, detail: path}}

  defp included(result, _path, _includer), do: result

  defp cache(run, path, value, nodes),
    do: %{run | cache: Map.put(run.cache, path, {value, nodes})}

  defp add_nodes(run, nodes, file) do
    if run.nodes + nodes > run.limits.nodes,
      do: {:error, too_many_nodes(file)},
      else: {:ok, %{run | nodes: run.nodes + nodes}}
  end

  # The expanded path must lie under the root, and so must its target with
  # every symlink resolved.
  defp inside_root?(path, run),
    do: under?(path, run.root) and under?(real_path(path), run.real_root)

  defp under?(path, root), do: path == root or String.starts_with?(path, root <> "/")

  # `path` (absolute) with every symlink in it resolved. Components that do
  # not exist are kept as written.
  defp real_path(path) do
    [first | parts] = Path.split(path)
    resolve_links(parts, first, 0)
  end

  defp resolve_links(parts, resolved, depth) when depth > @max_links,
    do: Path.join([resolved | parts])

  defp resolve_links([], resolved, _depth), do: resolved

  defp resolve_links([part | rest], resolved, depth) do
    candidate = Path.join(resolved, part)

    case File.read_link(candidate) do
      {:ok, target} ->
        [first | parts] = target |> Path.expand(resolved) |> Path.split()
        resolve_links(parts ++ rest, first, depth + 1)

      {:error, _reason} ->
        resolve_links(rest, candidate, depth)
    end
  end

  defp regular_size(path) do
    case File.stat(path) do
      {:ok, %File.Stat{type: :regular, size: size}} -> {:ok, size}
      {:ok, %File.Stat{}} -> {:error, parse_error(path, "not a regular file")}
      {:error, :enoent} -> {:error, :enoent}
      {:error, _reason} -> {:error, parse_error(path, "cannot read file")}
    end
  end

  defp check_bytes(size, run, path) do
    cond do
      size > run.limits.file_bytes ->
        {:error, %Error{kind: :file_too_large, file: path, detail: nil}}

      run.bytes + size > run.limits.total_bytes ->
        {:error, %Error{kind: :file_too_large, file: path, detail: "total read limit reached"}}

      true ->
        :ok
    end
  end

  # Reads at most one byte past `cap`, so a file that grew after `File.stat`
  # is still caught by `check_bytes/3`.
  defp read_bounded(path, cap) do
    case File.open(path, [:read, :binary], &IO.binread(&1, cap + 1)) do
      {:ok, :eof} -> {:ok, ""}
      {:ok, text} when is_binary(text) -> {:ok, text}
      _error -> {:error, parse_error(path, "cannot read file")}
    end
  end

  defp parse(text, path, run) do
    case Reader.read_string(text, run.limits.nodes - run.nodes) do
      {:ok, value, nodes} -> {:ok, value, %{run | nodes: run.nodes + nodes}}
      {:error, reason} -> {:error, parse_error(path, detail(reason))}
    end
  end

  defp detail(:merge_key), do: "merge keys (<<) are not supported"
  defp detail(:key_prefix), do: "keys starting with << are not supported"
  defp detail(:include_tag), do: "!include must tag a scalar"
  defp detail(:anchor_placement), do: "anchor placement not supported"
  defp detail(:too_large), do: "document too large after expanding aliases"
  defp detail(error), do: location(error)

  defp location(%{line: line, column: column}) when is_integer(line) and is_integer(column),
    do: "invalid YAML at line #{line}, column #{column}"

  defp location(_), do: "invalid YAML"

  defp too_many_nodes(file), do: parse_error(file, detail(:too_large))

  defp parse_error(path, detail), do: %Error{kind: :parse, file: path, detail: detail}
end
