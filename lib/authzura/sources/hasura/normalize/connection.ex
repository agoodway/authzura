defmodule Authzura.Sources.Hasura.Normalize.Connection do
  @moduledoc false
  # A Postgres source `configuration` as the engine parses and stores it
  # (`Hasura/Backends/Postgres/Connection/Settings.hs`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Normalize.Parse

  @isolation_levels ["read-committed", "repeatable-read", "serializable"]
  @ssl_modes ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]

  # The settings left out of the parsed configuration when absent or `null`.
  @optional_keys ~w(read_replicas extensions_schema connection_template connection_set
                    pool_settings ssl_configuration from_env connection_parameters
                    dynamic_from_file password max_connections total_max_connections
                    idle_timeout retries pool_timeout connection_lifetime
                    sslcert sslkey sslrootcert sslpassword)

  # `defaultPostgresExtensionsSchema`, `Settings.hs:400-401`.
  @default_extensions_schema "public"

  # `connection_lifetime` 0 turns the lifetime off and is not stored.
  @no_lifetime 0

  # The keys the parsers below read (`Settings.hs:114-127`, `242-280`,
  # `384-398`, `457-470`, `525-535`, `556-569`).
  @configuration_keys ~w(connection_info read_replicas extensions_schema connection_template
                         connection_set)
  @connection_info_keys ~w(database_url use_prepared_statements isolation_level pool_settings
                           ssl_configuration)
  @pool_keys ~w(max_connections total_max_connections idle_timeout retries pool_timeout
                connection_lifetime)
  @ssl_keys ~w(sslmode sslcert sslkey sslrootcert sslpassword)
  @cert_vars ~w(sslcert sslkey sslrootcert sslpassword)
  @cert_var_keys ~w(from_env)
  @url_keys ~w(from_env connection_parameters dynamic_from_file)
  @parameter_keys ~w(host username password port database)
  @template_keys ~w(version template)
  @member_keys ~w(name connection_info)

  @doc """
  Raises for a key no parser of a source `configuration` reads: the
  configuration, each connection's settings, its pool, its TLS settings and
  their certificate variables, its credential objects (`database_url` and
  `connection_parameters`), and the template and connection set. The error
  names the place, never the key.
  """
  @spec known_keys!(term(), Parse.path()) :: :ok
  def known_keys!(configuration, path) when is_map(configuration) do
    known_keys!(configuration, @configuration_keys, path, "a connection")
    known_info!(Map.get(configuration, "connection_info"), path ++ ["connection_info"])

    for {info, i} <- configuration |> Map.get("read_replicas") |> maps() |> Enum.with_index(),
        do: known_info!(info, path ++ ["read_replicas", to_string(i)])

    known_keys!(
      Map.get(configuration, "connection_template"),
      @template_keys,
      path,
      "a connection"
    )

    for {member, i} <- configuration |> Map.get("connection_set") |> maps() |> Enum.with_index() do
      at = path ++ ["connection_set", to_string(i)]
      known_keys!(member, @member_keys, at, "a connection")
      known_info!(Map.get(member, "connection_info"), at ++ ["connection_info"])
    end

    :ok
  end

  def known_keys!(_configuration, _path), do: :ok

  defp known_info!(info, path) when is_map(info) do
    known_keys!(info, @connection_info_keys, path, "a connection")
    known_keys!(Map.get(info, "pool_settings"), @pool_keys, path, "a connection")
    known_keys!(Map.get(info, "ssl_configuration"), @ssl_keys, path, "a connection")
    known_credentials!(Map.get(info, "database_url"), path)
    known_certificates!(Map.get(info, "ssl_configuration"), path)
  end

  defp known_info!(_info, _path), do: :ok

  defp known_credentials!(url, path) when is_map(url) do
    known_keys!(url, @url_keys, path, "a connection")
    known_keys!(Map.get(url, "connection_parameters"), @parameter_keys, path, "a connection")
  end

  defp known_credentials!(_url, _path), do: :ok

  defp known_certificates!(ssl, path) when is_map(ssl) do
    for key <- @cert_vars,
        do: known_keys!(Map.get(ssl, key), @cert_var_keys, path, "a connection")
  end

  defp known_certificates!(_ssl, _path), do: :ok

  @doc "The `{setting, value}` pairs `configuration!/2` accepts and leaves out of its result."
  @spec unstored_defaults() :: [{String.t(), term()}]
  def unstored_defaults,
    do: [{"extensions_schema", @default_extensions_schema}, {"connection_lifetime", @no_lifetime}]

  @doc "The names of the settings `configuration!/2` reads and may leave out of its result."
  @spec optional_keys() :: [String.t()]
  def optional_keys, do: @optional_keys

  @doc """
  `FromJSON PostgresConnConfiguration` (`Settings.hs:556-569`) and its
  `ToJSON` (`Settings.hs:571-578`): the default `extensions_schema` is not
  stored, optional parts only when present.
  """
  @spec configuration!(term(), Parse.path()) :: map()
  def configuration!(value, path) do
    object = object!(value, path)

    %{"connection_info" => required!(object, "connection_info", path, &connection_info!/2)}
    |> put_present("read_replicas", optional(object, "read_replicas", path, &read_replicas!/2))
    |> put_present(
      "extensions_schema",
      optional(object, "extensions_schema", path, &extensions_schema!/2)
    )
    |> put_present(
      "connection_template",
      optional(object, "connection_template", path, &template!/2)
    )
    |> put_present("connection_set", optional(object, "connection_set", path, &connection_set!/2))
  end

  # `FromJSON PostgresSourceConnInfo`, `Settings.hs:384-398`:
  # `use_prepared_statements` defaults to false and `isolation_level` to
  # read-committed, and both are stored (`omitNothingFields` only drops
  # `Maybe` fields, `Settings.hs:380-382`).
  defp connection_info!(value, path) do
    object = object!(value, path)

    %{
      "database_url" => required!(object, "database_url", path, &url!/2),
      "use_prepared_statements" =>
        optional(object, "use_prepared_statements", path, &boolean!/2, false),
      "isolation_level" =>
        optional(
          object,
          "isolation_level",
          path,
          &enum!(&1, &2, @isolation_levels),
          "read-committed"
        )
    }
    |> put_present("pool_settings", optional(object, "pool_settings", path, &pool_settings!/2))
    |> put_present("ssl_configuration", optional(object, "ssl_configuration", path, &ssl!/2))
  end

  # `FromJSON UrlConf` (`Hasura/RQL/Types/Common.hs:487-503`): a URL string,
  # or an object with exactly one of `from_env`, `connection_parameters`
  # and `dynamic_from_file`.
  defp url!(url, _path) when is_binary(url), do: url

  defp url!(%{} = object, path) do
    parts =
      for {key, parse} <- [
            {"from_env", &string!/2},
            {"connection_parameters", &connection_parameters!/2},
            {"dynamic_from_file", &string!/2}
          ],
          value = optional(object, key, path, parse),
          value != nil,
          into: %{},
          do: {key, value}

    if map_size(parts) == 1,
      do: parts,
      else:
        invalid!(
          path,
          "expected exactly one of from_env, connection_parameters or dynamic_from_file"
        )
  end

  defp url!(_value, path), do: invalid!(path, "expected a string or an object")

  # `PGConnectionParams`, `Hasura/RQL/Types/Common.hs:394-445`.
  defp connection_parameters!(value, path) do
    object = object!(value, path)

    %{
      "host" => required!(object, "host", path, &string!/2),
      "username" => required!(object, "username", path, &string!/2),
      "port" => required!(object, "port", path, &integer!/2),
      "database" => required!(object, "database", path, &string!/2)
    }
    |> put_present("password", optional(object, "password", path, &string!/2))
  end

  # `FromJSON PostgresPoolSettings` (`Settings.hs:114-127`), stored with
  # `omitNothingFields`. An absent `connection_lifetime` becomes 600 and 0
  # turns it off (`parseConnLifeTime`, `Hasura/Server/Utils.hs:180-184`).
  defp pool_settings!(value, path) do
    object = object!(value, path)

    settings =
      for {key, parse} <- [
            {"max_connections", &integer!/2},
            {"total_max_connections", &integer!/2},
            {"idle_timeout", &integer!/2},
            {"retries", &integer!/2},
            {"pool_timeout", &number!/2}
          ],
          value = optional(object, key, path, parse),
          value != nil,
          into: %{},
          do: {key, value}

    case optional(object, "connection_lifetime", path, &number!/2, 600) do
      zero when zero == @no_lifetime -> settings
      lifetime -> Map.put(settings, "connection_lifetime", lifetime)
    end
  end

  # `PGClientCerts CertVar CertVar` (`Settings.hs:242-280`): `sslmode` is
  # required, the rest stored when present.
  defp ssl!(value, path) do
    object = object!(value, path)

    Enum.reduce(
      @cert_vars,
      %{"sslmode" => required!(object, "sslmode", path, &enum!(&1, &2, @ssl_modes))},
      fn key, acc -> put_present(acc, key, optional(object, key, path, &cert_var!/2)) end
    )
  end

  # `CertVar`, `Settings.hs:227-231`.
  defp cert_var!(value, path),
    do: %{"from_env" => required!(object!(value, path), "from_env", path, &string!/2)}

  # `NonEmpty PostgresSourceConnInfo`.
  defp read_replicas!([_ | _] = replicas, path), do: list!(replicas, path, &connection_info!/2)
  defp read_replicas!(_replicas, path), do: invalid!(path, "expected a non-empty list")

  defp extensions_schema!(@default_extensions_schema, _path), do: nil
  defp extensions_schema!(schema, path), do: string!(schema, path)

  # `FromJSON ConnectionTemplate`, `Settings.hs:457-470`: version 1 only,
  # always stored.
  defp template!(value, path) do
    object = object!(value, path)
    version = optional(object, "version", path, &enum!(&1, &2, [1]), 1)
    %{"version" => version, "template" => required!(object, "template", path, &string!/2)}
  end

  # `FromJSON PostgresConnectionSet`, `Settings.hs:525-535`: non-empty, names
  # unique. A `HashSet`, whose order `Normalize` settles against the stored
  # baseline.
  defp connection_set!([_ | _] = members, path) do
    members
    |> list!(path, &set_member!/2)
    |> unique!(& &1["name"], path, "connection set member")
  end

  defp connection_set!(_members, path), do: invalid!(path, "expected a non-empty list")

  defp set_member!(value, path) do
    object = object!(value, path)

    %{
      "name" => required!(object, "name", path, &non_empty!/2),
      "connection_info" => required!(object, "connection_info", path, &connection_info!/2)
    }
  end
end
