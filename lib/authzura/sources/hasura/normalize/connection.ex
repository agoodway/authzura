defmodule Authzura.Sources.Hasura.Normalize.Connection do
  @moduledoc false
  # A Postgres source `configuration` as the engine parses and stores it
  # (`Hasura/Backends/Postgres/Connection/Settings.hs`).

  import Authzura.Sources.Hasura.Normalize.Parse

  alias Authzura.Sources.Hasura.Normalize.Parse

  @isolation_levels ["read-committed", "repeatable-read", "serializable"]
  @ssl_modes ["disable", "allow", "prefer", "require", "verify-ca", "verify-full"]

  # `defaultPostgresExtensionsSchema`, `Settings.hs:400-401`.
  @default_extensions_schema "public"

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
      zero when zero == 0 -> settings
      lifetime -> Map.put(settings, "connection_lifetime", lifetime)
    end
  end

  # `PGClientCerts CertVar CertVar` (`Settings.hs:242-280`): `sslmode` is
  # required, the rest stored when present.
  defp ssl!(value, path) do
    object = object!(value, path)

    Enum.reduce(
      ["sslcert", "sslkey", "sslrootcert", "sslpassword"],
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
