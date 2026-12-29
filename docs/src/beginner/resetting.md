# Resetting between runs

## Start over

Stop `wrangler dev`, then delete the simulated services and create the
database again:

```sh
rm -rf .wrangler/state
wrangler d1 migrations apply cesauth --local
```

This removes everything: users, clients, sessions, tokens and the audit log.
`.dev.vars` and your key stay.

Afterwards repeat from [First local run](./first-local-run.md):

1. Step 3, register the public key.
2. Step 4, start. `make build-frontend` is not needed again.
3. Step 6, register the application.

## Remove one user

```sh
wrangler d1 execute cesauth --local \
  --command "DELETE FROM users WHERE email = 'bob@example.com';"
```

Sessions and refresh tokens of that user are in Durable Objects and remain.
Deleting rows from `grants` or `user_sessions` does not end them either. If
that matters for your test, start over.
