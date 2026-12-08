# Cadence API v1

The public API lives under `/api/v1`. Requests and responses are JSON.

## Authentication

Send an API token as a bearer token:

```
Authorization: Bearer ck_3f9a...
```

Tokens always start with `ck_`. The full token is shown once, when it is
created; Cadence only stores a hash of it.

There are two kinds of token:

- **Workspace tokens** are created by an Admin or Owner under
  *Settings → API*. A workspace token acts on one workspace.
- **Personal tokens** are created by any user under *Profile → API tokens*.
  A personal token can access the workspaces its owner is a member of.

Tokens can be given an expiry date and can be revoked at any time. Revoked or
expired tokens are rejected with `401`.

## Scopes

| Scope   | Allows                                   |
|---------|------------------------------------------|
| `read`  | `GET` requests                           |
| `write` | `POST`, `PATCH` and `DELETE` requests    |

A request with a token that lacks the needed scope is rejected with `403`.

## Errors

Errors use a consistent shape:

```json
{ "error": "Not found" }
```

Validation errors include a `details` object describing each invalid field.

## Pagination

List endpoints accept `page` (default 1) and `perPage` (default 25, max 100).

## Resources

| Method | Path                              | Scope   |
|--------|-----------------------------------|---------|
| GET    | `/api/v1/projects`                | `read`  |
| POST   | `/api/v1/projects`                | `write` |
| GET    | `/api/v1/projects/:id`            | `read`  |
| PATCH  | `/api/v1/projects/:id`            | `write` |
| GET    | `/api/v1/projects/:id/tasks`      | `read`  |
| POST   | `/api/v1/projects/:id/tasks`      | `write` |
| GET    | `/api/v1/tasks/:id`               | `read`  |
| PATCH  | `/api/v1/tasks/:id`               | `write` |
| GET    | `/api/v1/time-entries`            | `read`  |
| POST   | `/api/v1/time-entries`            | `write` |
| GET    | `/api/v1/clients`                 | `read`  |
| GET    | `/api/v1/invoices`                | `read`  |

Every response only includes records from the workspaces the token can
access.
