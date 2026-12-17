# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## 0.1.1 (2026-12-17)

### Changed

- An instance whose native tables are missing now fails to load with
  `:native_schema_not_installed`, and the log says which migration to run.

### Fixed

- The release example in the metadata guide passes the `:metadata` setting, so it
  no longer overwrites permissions that migrations manage.
- The test configuration example works with the native source.

## 0.1.0 (2026-12-17)

First release: database-first role-based access control for Ecto and PostgreSQL.

### Added

- **Reads.** `Authzura.all/3`, `one/3`, `get/4` and `scope/3` apply a role's row
  filter, columns, limit, root fields and relationship permissions to Ecto
  queries. Anything that cannot be enforced is denied.
- **Untrusted input.** `all_input/4` and `scope_input/4` take filters, sorting
  and paging from a request and keep them from reading hidden rows.
- **Writes and functions.** `write_scope/4` compiles insert, update and delete
  permissions into Ecto queries. `authorize_function/3` checks execute grants.
- **Integration.** `filter_rows/3` adds only the row filter, for libraries that
  build their own queries.
- **Sessions.** `Authzura.Session.new/2` and `Authzura.JWT.verify/2`.
- **Native source**, the default. PostgreSQL tables for system roles and permissions, tenant
  roles that can only narrow a system role, role assignments with expiry, and an
  audit trail, with `Authzura.Native.Migration`, `Authzura.Roles` and
  `Authzura.Assignments`.
- **Hasura adapter.** `source: {Authzura.Sources.Hasura, []}` reads Hasura v2 metadata from `hdb_catalog`, polls for
  changes and refuses reads when the permissions are stale.
- **Metadata without a Hasura server.** `mix authzura.metadata.apply`, `dump`
  and `convert`, and `Authzura.Migration` to change permissions from Ecto
  migrations with exact rollback. `mix authzura.gen.metadata_migration` writes
  them from the stored values.
- **Checks.** `mix authzura.check` lists every denied or narrowed Hasura
  permission, for CI.
- **Telemetry** for loads, scopes, queries, input and preloads, with bounded
  metadata and no permission values.

### Compatibility

- Elixir 1.19 or later. Tested on PostgreSQL 18.
- The Hasura source is compared with Hasura v2.51.6 by an opt-in parity suite
  and a randomized differential suite. See the
  [Compatibility guide](docs/guides/compatibility.md) for reviewed differences.
- Checked against the metadata of a real application: 240 tables, 982 select
  permissions, 55 functions, 0 denials, 10 warnings.
