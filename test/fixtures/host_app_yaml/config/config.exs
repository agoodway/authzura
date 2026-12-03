import Config

config :host, ecto_repos: [Host.Repo]

repo_opts = [
  username: "postgres",
  password: "postgres",
  hostname: "localhost",
  port: String.to_integer(System.get_env("AUTHZURA_TEST_PORT", "5432")),
  database: System.get_env("AUTHZURA_TEST_DATABASE", "authzura_test")
]

config :host, Host.Repo, repo_opts

# A deployment would connect this repo as a dedicated deploy role.
config :host, Host.MetadataRepo, repo_opts
