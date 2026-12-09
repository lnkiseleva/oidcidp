# oidcidp
Easy to use oidc identity provider for developers

## Run locally

1. Install Go 1.27.4 and open a terminal in the repository root.
2. Create a configuration file with owner-only access.

   ```sh
   mkdir -p "$HOME/.config/oidcidp"
   chmod 700 "$HOME/.config/oidcidp"
   touch "$HOME/.config/oidcidp/config.yaml"
   chmod 600 "$HOME/.config/oidcidp/config.yaml"
   ```

3. Open `~/.config/oidcidp/config.yaml`, add the settings below, and replace the example password with your own.

   ```yaml
   storage: memory
   startAdminUsername: operator
   startAdminPassword: "replace with your password"
   ```

4. Start the app.

   ```sh
   go run ./cmd/oidcidp -config "$HOME/.config/oidcidp/config.yaml"
   ```

5. Open `http://127.0.0.1:8080/` in your browser. Confirm the configured password to create the first administrator, then sign in with the configured username and password.

The default `memory` storage resets on restart. Keep both setup settings in the YAML file to create the administrator after each restart.

### Create a user account

Sign in as the administrator. On the Administration page, enter a unique username and a temporary password, then select **Create user**. Check that the username appears under **Users** and share the username and temporary password with the user through a secure channel. User sign-in and changing the temporary password at first sign-in are planned for the next milestone.

### Keep data between runs

To use SQLite, change `storage` and add `dataDir` to the same YAML file before running setup.

```yaml
storage: sqlite
dataDir: data
```

The app creates `data` next to the configuration file and applies SQLite migrations on startup. Keep this directory between runs. Existing configurations with `dataDir` and no `storage` setting continue to use SQLite. Remove `dataDir` when selecting `memory` explicitly.

After SQLite setup, stop the app with Ctrl+C, remove `startAdminUsername` and `startAdminPassword` from the YAML file, and run the same command again. Sign in with the same credentials. SQLite retains the account and keeps setup closed.
