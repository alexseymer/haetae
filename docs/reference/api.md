# API

The HTTP API is the same one the web app uses. `GET /api/openapi.json` returns an OpenAPI 3.1 document of every route. That request needs no sign-in, and the response is `application/json`.

## Sign in

Two credentials are accepted.

A browser session is the cookie `haetae_session`. `POST /api/login` sets it. The cookie is HttpOnly and SameSite=Strict, and it is sent only over HTTPS unless the server is running in plain-HTTP development. Send it back on later requests the way a browser does.

An API token is the header `Authorization: Bearer hae_…`. Create one with `POST /api/tokens` while signed in as an administrator in the browser. The secret is returned once and is not shown again. If a request carries an Authorization header, that header is the only credential: a session cookie on the same request is ignored. A bearer token that is not valid is rejected, even when the cookie would have been accepted.

Either credential may call the read routes. A write depends on the user's role and, for a token, on its scope (`read`, `restart`, `update` or `admin`). Listing, creating and revoking tokens needs an administrator's browser session. A token cannot manage tokens, sign out or change a password.

These routes are public: `GET /healthz`, `GET /api/status`, `POST /api/setup`, `POST /api/login` and `GET /api/openapi.json`.

## The CSRF header

Every request whose method is not GET, HEAD or OPTIONS must send two things:

- the header `X-Haetae-Request: 1`
- a body whose `Content-Type` starts with `application/json`

The server answers 403 when the header is missing and 415 when the content type is wrong. The header is not a secret. A cross-site form or fetch cannot set it without a CORS preflight, and this server allows none. Bearer requests follow the same rule.

## The document

`GET /api/openapi.json` is the document. Paths use the same `{id}` placeholders as the routes. It describes the API; it is not a generated client.
