defmodule Authzura.MixProject do
  use Mix.Project

  @version "0.2.0"
  @source_url "https://github.com/agoodway/authzura"

  def project do
    [
      app: :authzura,
      version: @version,
      elixir: "~> 1.19",
      start_permanent: Mix.env() == :prod,
      deps: deps(),
      elixirc_paths: elixirc_paths(Mix.env()),
      test_ignore_filters: [
        ~r{^test/parity/reviewed_divergences\.exs$},
        # Host projects the host_app tests build, not test files.
        ~r{^test/fixtures/}
      ],
      aliases: aliases(),
      test_coverage: [tool: ExCoveralls],

      # Hex
      description: description(),
      package: package(),

      # Dialyzer
      dialyzer: [plt_add_apps: [:mix, :ex_unit]],

      # Docs
      name: "Authzura",
      source_url: @source_url,
      docs: docs()
    ]
  end

  def cli do
    [
      preferred_envs: [
        quality: :test,
        coveralls: :test,
        "coveralls.html": :test,
        "coveralls.json": :test,
        "coveralls.lcov": :test,
        "authzura.bench": :bench,
        "authzura.bench.seed": :bench,
        "authzura.bench.micro": :bench
      ]
    ]
  end

  def application do
    [extra_applications: [:logger]]
  end

  defp elixirc_paths(env) when env in [:test, :bench], do: ["lib", "test/support", "bench/lib"]
  defp elixirc_paths(_), do: ["lib"]

  defp deps do
    [
      # Core
      {:ecto, "~> 3.13"},
      {:ecto_evolver, "~> 0.1.0"},
      {:ecto_sql, "~> 3.13"},
      {:postgrex, "~> 0.19 or ~> 1.0"},
      {:jason, "~> 1.4"},
      {:telemetry, "~> 1.0"},
      {:nimble_options, "~> 1.0"},

      # Optional
      {:jose, "~> 1.11", optional: true},
      # Pinned to the minor releases the metadata reader is checked against.
      {:yaml_elixir, "~> 2.12.0", optional: true},
      {:yamerl, "~> 0.10.0", optional: true},
      # The metadata migration generators run as Igniter tasks.
      {:igniter, "~> 0.8", optional: true},

      # Dev/Test
      # Used by the tests and benches; optional with no :only, because
      # Igniter depends on it in every environment.
      {:req, "~> 0.5", optional: true},
      {:excoveralls, "~> 0.18.5", only: :test},
      {:stream_data, "~> 1.1", only: [:test, :bench]},
      {:benchee, "~> 1.5", only: [:test, :bench]},
      {:ex_doc, "~> 0.40.4", only: :dev, runtime: false},
      {:credo, "~> 1.7.19", only: [:dev, :test], runtime: false},
      {:dialyxir, "~> 1.4.9", only: [:dev, :test], runtime: false},
      {:doctor, "~> 0.23.0", only: [:dev, :test], runtime: false},
      {:ex_slop, "~> 0.4.5", only: [:dev, :test], runtime: false},
      {:sobelow, "~> 0.19.0", only: [:dev, :test], runtime: false},
      {:ex_dna, "~> 1.5.4", only: [:dev, :test], runtime: false},
      {:pgrest,
       github: "agoodway/pgrest", ref: "ec8e88df0801eab1cf22a08fe6a9d93867fe31b5", only: :test}
    ]
  end

  defp aliases do
    [
      test: [
        "ecto.create --quiet -r Authzura.Test.Repo",
        "ecto.migrate --quiet -r Authzura.Test.Repo --migrations-path priv/test_migrations",
        "test"
      ],
      # Run to check the quality of your code
      quality: [
        "compile --warnings-as-errors",
        "deps.unlock --unused",
        "format --check-formatted",
        "sobelow --config",
        "ex_dna",
        "doctor",
        "credo --strict",
        "dialyzer"
      ]
    ]
  end

  defp description do
    "Database-first role-based access control for Ecto and PostgreSQL, with Hasura compatibility."
  end

  defp package do
    [
      maintainers: ["Chase Pursley"],
      licenses: ["MIT"],
      links: %{"GitHub" => @source_url, "Changelog" => "#{@source_url}/blob/main/CHANGELOG.md"},
      files:
        ~w(lib priv/authzura mix.exs README.md CHANGELOG.md usage-rules.md LICENSE .formatter.exs)
    ]
  end

  defp docs do
    [
      main: "readme",
      extras: [
        "README.md",
        "docs/guides/native.md",
        "docs/guides/querying.md",
        "docs/guides/configuration.md",
        "docs/guides/security.md",
        "docs/guides/hasura.md",
        "docs/guides/compatibility.md",
        "docs/guides/metadata-apply.md",
        "docs/guides/metadata-migrations.md",
        "CHANGELOG.md"
      ],
      groups_for_extras: [
        Guides: ~r{docs/guides/}
      ],
      groups_for_modules: [
        "Entry points": [
          Authzura,
          Authzura.Options,
          Authzura.Session,
          Authzura.JWT,
          Authzura.Input,
          Authzura.Get,
          Authzura.Preload.Tree
        ],
        Errors: [Authzura.Error],
        Telemetry: [Authzura.Telemetry],
        Behaviours: [Authzura.Source, Authzura.Adapter],
        "Model structs": ~r/^Authzura\.Model\./,
        "Sources and adapters": [
          Authzura.Sources.Hasura,
          Authzura.Compare,
          Authzura.Compare.Difference,
          Authzura.Adapters.Postgres,
          Authzura.Adapters.Postgres.Citext
        ],
        "Native policy": [
          Authzura.Native.Schema,
          Authzura.Native.Migration,
          Authzura.Native.Dump
        ],
        "Metadata apply": [
          Authzura.Sources.Hasura.Apply,
          Authzura.Sources.Hasura.Apply.Result,
          Authzura.Sources.Hasura.Catalog.Error,
          Authzura.Sources.Hasura.Project.Error,
          Authzura.Sources.Hasura.Normalize.Error
        ],
        "Metadata migrations": [
          Authzura.Migration,
          Authzura.Migration.Error,
          Authzura.Sources.Hasura.Dump
        ],
        "Mix tasks": [
          Mix.Tasks.Authzura.Check,
          Mix.Tasks.Authzura.Metadata.Apply,
          Mix.Tasks.Authzura.Metadata.Convert,
          Mix.Tasks.Authzura.Metadata.Dump,
          Mix.Tasks.Authzura.Native.Convert,
          Mix.Tasks.Authzura.Native.Dump,
          Mix.Tasks.Authzura.Gen.MetadataMigration,
          Mix.Tasks.Authzura.Gen.NativeMigration
        ],
        "Internals (implementation reference)": ~r/^Authzura\./
      ],
      source_ref: "v#{@version}"
    ]
  end
end
