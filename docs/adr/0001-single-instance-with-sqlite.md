# 0001. Run a single instance with SQLite

## Status

Accepted.

## Context

The first installation needs durable storage for user accounts and setup state. Creating the first administrator and closing setup must commit together. Operators need to be able to start the service on a clean volume and upgrade it without running schema changes by hand.

## Decision

Run one instance per deployment and store its durable state in SQLite on a persistent local filesystem. The Go binary includes the SQLite driver and applies embedded, versioned migrations at startup. Each migration commits its schema changes and version together. The first administrator and completion of setup also commit in one transaction.

SQLite gives the service transactions and durable storage without a separate database process. A single instance keeps the deployment and update procedure small and lets the application serialize writes through one database connection.

Local runs default to in-memory storage. This mode keeps accounts and setup state for the lifetime of the process. Select `storage: sqlite` and set `dataDir` for persistent deployments.

## Consequences

- Mount or provision a persistent data directory writable by the service account. Keep the SQLite database and its journal on that filesystem. Use a directory such as `0700` whose path is protected from replacement by other users. The service rejects a data directory writable by its group or by other users.
- Stop the old process before starting an upgraded instance. This entails downtime and gives migrations exclusive access to the database.
- For an offline backup, stop the instance before copying its persistent data. Keep the backup access-restricted because the database contains account data and password hashes.

## When to revisit

Revisit this decision when deployments need service availability during upgrades, failover across hosts, multiple active replicas, or write concurrency beyond what a single instance can sustain. Evaluate how the replacement handles transactions, migrations, backups, and existing account identifiers before adopting it.
