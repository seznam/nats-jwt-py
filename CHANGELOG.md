# Changelog

## 0.3.0 (2026-12-17)

## What's Changed
* feat(python): require Python 3.11+ and adopt Release Please by @thejoeejoee in https://github.com/seznam/nats-jwt-py/pull/13
* fix: populate validation issues and handle all documented levels by @caspervonb in https://github.com/seznam/nats-jwt-py/pull/12
* fix: exclude the previous token ID when re-encoding claims by @caspervonb in https://github.com/seznam/nats-jwt-py/pull/11
* fix: preserve the encoded NKey when loading a public key by @caspervonb in https://github.com/seznam/nats-jwt-py/pull/9
* Generate release notes from merged PRs and keep the newest release first by @thejoeejoee in https://github.com/seznam/nats-jwt-py/pull/17
* chore(deps): bump marshmallow from 3.21.1 to 3.26.2 by @dependabot[bot] in https://github.com/seznam/nats-jwt-py/pull/19
* Test Python claim serialization against Go NATS JWT fixtures by @thejoeejoee in https://github.com/seznam/nats-jwt-py/pull/18
* fix(claims): preserve JetStream memory limits and tiers in account JSON by @thejoeejoee in https://github.com/seznam/nats-jwt-py/pull/25

## New Contributors
* @caspervonb made their first contribution in https://github.com/seznam/nats-jwt-py/pull/12
* @dependabot[bot] made their first contribution in https://github.com/seznam/nats-jwt-py/pull/19

**Full Changelog**: https://github.com/seznam/nats-jwt-py/compare/0.2.2...v0.3.0

## v0.2.2 (2025-02-04)

### Fix

- update to nkey 0.2.1 by @pjennings chore: remove from test unused libraries

## v0.2.1 (2025-02-04)

### Fix

- Update to nkeys 0.2.1

## v0.2.0 (2024-04-18)

### Feat

- release

## v0.1.1 (2024-04-18)

### Fix

- Description

## v0.1.0 (2024-04-18)

### Feat

- gh ci

### Fix

- prettify ci workflow
- prettify ci workflow
- ci
- remove unused imports
- minor prep for release
- missing decorators for Import and Export types
- add imports and exports for an account
- bump cz
- drop caches
- unfroze objects
- use nats_jwt instead jwt
- import annotations for lower py versions
- commitzen
- add group test
- add commitzen
- upd pyproject.toml
- cleanup README.md
- cleanup
- poetry update packages and lock
- remove untested code
- CustomException type

## v0.0.0 (2023-12-08)
