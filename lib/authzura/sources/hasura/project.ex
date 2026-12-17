defmodule Authzura.Sources.Hasura.Project do
  @moduledoc false

  # Reads a Hasura v2 metadata directory (config v3) into the document the
  # Hasura CLI would send to the server, with string keys and before any
  # normalization.
  #
  # Each object comes from one file under the directory; a missing file
  # leaves its key out. `!include` references under a source's `tables` and
  # `functions` are resolved within the directory and the read limits of
  # `Authzura.Sources.Hasura.Project.Include`.
  #
  # Requires the optional `yaml_elixir` dependency.

  alias Authzura.Sources.Hasura.Project.{Error, Include}
  alias Authzura.Sources.Hasura.Project.Include.Reader

  # {key, file, value used when the file has no content}
  @objects [
    {"remote_schemas", "remote_schemas.yaml", []},
    {"query_collections", "query_collections.yaml", []},
    {"cron_triggers", "cron_triggers.yaml", []},
    {"rest_endpoints", "rest_endpoints.yaml", []},
    {"inherited_roles", "inherited_roles.yaml", []},
    {"network", "network.yaml", %{}},
    {"opentelemetry", "opentelemetry.yaml", %{}},
    {"backend_configs", "backend_configs.yaml", %{}},
    {"api_limits", "api_limits.yaml", %{}},
    {"graphql_schema_introspection", "graphql_schema_introspection.yaml", %{}},
    {"metrics_config", "metrics_config.yaml", %{}}
  ]

  @doc "Reads the metadata directory `dir`; see `read/2`."
  @spec read(Path.t()) :: {:ok, map()} | {:error, Error.t()}
  def read(dir), do: read(dir, [])

  @doc """
  Reads the metadata directory `dir`.

  ## Options

    * `:skip_actions` - ignore `actions.yaml` and `actions.graphql`. The
      result carries `"__skipped_actions" => true`, so the stored actions
      and custom types stay, whether the directory defines actions or not.
      Without it, a directory that defines actions returns
      `{:error, %Error{kind: :actions_present}}`. An actions file that exists
      but cannot be read or parsed is an error either way.
    * `:limits` - overrides read limits (see `Include.new/2`); for tests.
  """
  @spec read(Path.t(), keyword()) :: {:ok, map()} | {:error, Error.t()}
  def read(dir, opts) do
    run = Include.new(dir, Keyword.get(opts, :limits, []))

    with :ok <- ensure_yaml(),
         {:ok, doc, run} <- read_objects(dir, run) do
      check_actions(doc, dir, run, Keyword.get(opts, :skip_actions, false))
    end
  end

  defp ensure_yaml do
    with {:loaded, true} <- {:loaded, Code.ensure_loaded?(YamlElixir)},
         :ok <- Reader.start() do
      :ok
    else
      {:loaded, false} ->
        {:error, %Error{kind: :yaml_unavailable, file: nil, detail: nil}}

      {:error, {:unsupported_yamerl, vsn}} ->
        detail = "unsupported yamerl version #{vsn}; needs 0.10.x"
        {:error, %Error{kind: :yaml_unavailable, file: nil, detail: detail}}
    end
  end

  defp read_objects(dir, run) do
    with {:ok, doc, run} <- read_version(dir, %{}, run),
         {:ok, doc, run} <- read_sources(dir, doc, run),
         {:ok, doc, run} <- read_allowlist(dir, doc, run),
         {:ok, pairs, run} <- Include.map_reduce_ok(@objects, run, &read_object(dir, &1, &2)) do
      doc = Enum.reduce(pairs, doc, fn {key, value}, acc -> put_present(acc, key, value) end)
      {:ok, doc, run}
    end
  end

  defp read_version(dir, doc, run) do
    with {:ok, content, run} <- yaml(Path.join(dir, "version.yaml"), :absent, run) do
      {:ok, put_present(doc, "version", unwrap_version(content)), run}
    end
  end

  defp unwrap_version(%{"version" => version}), do: version
  defp unwrap_version(other), do: other

  defp read_sources(dir, doc, run) do
    file = Path.join([dir, "databases", "databases.yaml"])

    with {:ok, sources, run} <- yaml(file, [], run),
         {:ok, sources, run} <- resolve_sources(sources, file, run) do
      {:ok, put_present(doc, "sources", sources), run}
    end
  end

  defp resolve_sources(sources, file, run) when is_list(sources),
    do: Include.map_reduce_ok(sources, run, &resolve_source(&1, file, &2))

  defp resolve_sources(other, _file, run), do: {:ok, other, run}

  defp resolve_source(source, file, run) when is_map(source) do
    with {:ok, source, run} <- resolve_key(source, "tables", file, run) do
      resolve_key(source, "functions", file, run)
    end
  end

  defp resolve_source(source, _file, run), do: {:ok, source, run}

  # The stack starts with databases.yaml itself, so including it is a cycle.
  defp resolve_key(source, key, file, run) do
    case source do
      %{^key => value} ->
        stack = [Path.expand(file)]

        with {:ok, resolved, run} <- Include.resolve(value, Path.dirname(file), file, stack, run) do
          {:ok, Map.put(source, key, resolved), run}
        end

      _ ->
        {:ok, source, run}
    end
  end

  defp read_allowlist(dir, doc, run) do
    file = Path.join(dir, "allow_list.yaml")

    # A file with no content is an error: the CLI's decoder reports end of input.
    case Include.read_yaml(file, run) do
      {:ok, nil, _run} -> {:error, %Error{kind: :empty_allowlist, file: file}}
      {:ok, value, run} -> {:ok, put_present(doc, "allowlist", value), run}
      {:error, :enoent} -> {:ok, doc, run}
      {:error, %Error{}} = error -> error
    end
  end

  defp read_object(dir, {key, file, empty}, run) do
    with {:ok, value, run} <- yaml(Path.join(dir, file), empty, run) do
      {:ok, {key, value}, run}
    end
  end

  # An absent file yields :absent; a file with no content yields `empty`.
  defp yaml(file, empty, run) do
    case Include.read_yaml(file, run) do
      {:ok, nil, run} -> {:ok, empty, run}
      {:ok, value, run} -> {:ok, value, run}
      {:error, :enoent} -> {:ok, :absent, run}
      {:error, %Error{}} = error -> error
    end
  end

  defp put_present(doc, _key, :absent), do: doc
  defp put_present(doc, "rest_endpoints", []), do: doc
  defp put_present(doc, "metrics_config", map) when map == %{}, do: doc
  defp put_present(doc, key, value), do: Map.put(doc, key, value)

  defp check_actions(doc, dir, run, skip?) do
    case defined_actions(dir, run) do
      {:ok, _defined} when skip? ->
        {:ok, Map.put(doc, "__skipped_actions", true)}

      {:ok, nil} ->
        {:ok, doc}

      {:ok, {file, sections}} ->
        {:error, %Error{kind: :actions_present, file: file, sections: sections}}

      {:error, %Error{}} = error ->
        error
    end
  end

  # `{file, sections}` for the first actions file that defines something and
  # the sorted names of the sections the files define, or nil.
  defp defined_actions(dir, run) do
    yaml_file = Path.join(dir, "actions.yaml")
    graphql_file = Path.join(dir, "actions.graphql")

    with {:ok, sections, run} <- actions_yaml_sections(yaml_file, run),
         {:ok, graphql?} <- graphql_defined?(graphql_file, run) do
      all = if graphql?, do: Enum.uniq(["actions" | sections]), else: sections

      cond do
        sections != [] -> {:ok, {yaml_file, Enum.sort(all)}}
        graphql? -> {:ok, {graphql_file, all}}
        true -> {:ok, nil}
      end
    end
  end

  defp actions_yaml_sections(file, run) do
    case Include.read_yaml(file, run) do
      {:ok, %{} = content, run} ->
        {:ok, for({key, value} <- content, defined?(value), do: key), run}

      {:ok, _content, run} ->
        {:ok, [], run}

      {:error, :enoent} ->
        {:ok, [], run}

      {:error, %Error{}} = error ->
        error
    end
  end

  defp graphql_defined?(file, run) do
    case Include.read_file(file, run) do
      {:ok, text, _run} -> {:ok, String.trim(text) != ""}
      {:error, :enoent} -> {:ok, false}
      {:error, %Error{}} = error -> error
    end
  end

  defp defined?(value) when is_list(value), do: value != []
  defp defined?(%{} = value), do: Enum.any?(value, fn {_key, inner} -> defined?(inner) end)
  defp defined?(nil), do: false
  defp defined?(_), do: true
end
