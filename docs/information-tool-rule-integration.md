# Information Tool Rule Integration

AssetX distributes HaE-compatible rules and accepts passive match results. It does not execute rules, validators, or target requests.

## Authentication

Use the ingest token assigned to the information-collection tool:

```http
Authorization: Bearer <ingest-token>
```

The token's configured `source` is authoritative. Payloads cannot claim a different source.

## 1. Check The Rule Version

```http
GET /api/v1/rules/manifest
```

Example response:

```json
{
  "version": "2026-08-30T10:00:00.000Z",
  "checksum": "sha256-of-effective-rules",
  "count": 39
}
```

Persist `checksum` locally. Download rules only when it changes.

## 2. Download Rules

HaE-compatible YAML:

```http
GET /api/v1/rules/export?format=hae-yaml
```

JSON with the same `rules -> group -> rule` structure:

```http
GET /api/v1/rules/export?format=json
```

Each rule contains:

- `name`
- `loaded`
- `f_regex`
- `s_regex`
- `format`
- `color`
- `scope`
- `engine` (`dfa` or `nfa`)
- `sensitive`（HaE 原字段，表示正则是否区分大小写）
- optional `validator`

HaE expects extracted content to be inside capturing parentheses. `s_regex`, when present, is applied to the first-stage result by the collection tool. AssetX never executes these expressions or validator commands.

## 3. Upload Matches

```http
POST /api/v1/rule-matches
Content-Type: application/json
Authorization: Bearer <ingest-token>
```

```json
{
  "source": "ghost",
  "matches": [
    {
      "group": "Fingerprint",
      "name": "Swagger UI",
      "host": "portal.example.com",
      "url": "https://portal.example.com/swagger-ui.html",
      "task_id": 42,
      "scope": "response body",
      "matched_value": "Swagger UI",
      "context": {
        "offset_start": 120,
        "offset_end": 130
      },
      "observed_at": "2026-08-30T10:00:00.000Z",
      "metadata": {
        "method": "GET",
        "status_code": 200,
        "content_type": "text/html"
      }
    }
  ]
}
```

Rules can be identified by `rule_key`, or by `group/group_name` plus `name/rule_name`. Assets can be located through `asset_id`, `host`, `url`, or `ip`. A match is retained even when no asset can currently be resolved.

Response:

```json
{
  "inserted": 1,
  "updated": 0,
  "skipped": 0,
  "total": 1
}
```

- `inserted`: new logical matches
- `updated`: an existing match received newer context or observation time
- `skipped`: exact duplicates or unknown/mismatched rules

Maximum batch size is 5000. `matched_value`, context, metadata, and raw data have server-side size limits.

## Sensitive Rules

The tool should preserve the rule's `sensitive` flag as its case-sensitivity setting. AssetX separately derives a `protected` classification for credentials, personal data, and other protected match categories. This does not change the exported HaE rule format.

AssetX stores the reported match, but:

- `viewer` receives a fixed masked value and no context or metadata.
- `admin` and `operator` can view the match and bounded context.
- Raw match payloads are never returned by query APIs.

## Upstream Attribution

The bundled default snapshot comes from HaENet under Apache-2.0. Source metadata and the unmodified rule file are in `server/resources/hae/`.
