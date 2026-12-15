<!--
SPDX-License-Identifier: Apache-2.0
SPDX-FileCopyrightText: 2025 The Linux Foundation
-->

# Tag Validation Action - Quick Reference

## Basic Usage

### Auto-detect from tag push event

```yaml
on:
  push:
    tags: ['*']

jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: lfreleng-actions/tag-validate-action@v1
```

### Check string format

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    tag_string: "1.2.3"
```

### Check remote tag

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    tag_location: "owner/repo/v1.0.0"
```

## Inputs Cheat Sheet

<!-- markdownlint-disable MD013 -->

| Input                     | Values                                      | Default      | Description                       |
| ------------------------- | ------------------------------------------- | ------------ | --------------------------------- |
| `tag_location`            | `ORG/REPO/TAG`                              | `''`         | Remote tag path                   |
| `tag_string`              | Any string                                  | `''`         | Tag string to check               |
| `require_type`            | `semver`, `calver`, `none`                  | `none`       | Required format                   |
| `require_signed`          | `true`, `ssh`, `gpg`, `false`, `ambivalent` | `ambivalent` | SSH/GPG must verify               |
| `require_cnsa_compliance` | `true`, `false`                             | `false`      | Apply CNSA preset to unset checks |
| `require_key_type`        | Key types, or `any`                         | `''`         | Signing-key types accepted        |
| `require_rsa_bits`        | Bits, or `0`                                | `''`         | Smallest RSA key accepted         |
| `require_hash`            | Hashes, or `any`                            | `''`         | Signature hashes accepted         |
| `permit_missing`          | `true`, `false`                             | `false`      | Allow missing tags                |
| `token`                   | GitHub token                                | `''`         | Token for authenticated API calls |

<!-- markdownlint-enable MD013 -->

## Outputs Cheat Sheet

<!-- markdownlint-disable MD013 -->

| Output             | Values                                                                 | Description             |
| ------------------ | ---------------------------------------------------------------------- | ----------------------- |
| `valid`            | `true`, `false`                                                        | Check passed?           |
| `tag_type`         | `semver`, `calver`, `unknown`                                          | Detected version format |
| `signing_type`     | `unsigned`, `ssh`, `gpg`, `gpg-unverifiable`, `lightweight`, `invalid` | Signature type          |
| `signing_key_type` | `rsa`, `ecdsa-p384`, `ed25519`, ... or empty                           | Signing-key type        |
| `signing_key_bits` | RSA size in bits, or empty                                             | RSA key size            |
| `signing_hash`     | `sha256`, `sha512`, ... or empty                                       | Signature hash          |
| `development_tag`  | `true`, `false`                                                        | Contains dev keywords?  |
| `version_prefix`   | `true`, `false`                                                        | Has v/V prefix?         |
| `tag_name`         | String                                                                 | Tag under inspection    |

<!-- markdownlint-enable MD013 -->

## Common Recipes

### Require SemVer + GPG signature

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    require_type: semver
    require_signed: gpg
```

### Require CalVer + any signature

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    require_type: calver
    require_signed: true
```

### Check format (no signature)

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    tag_string: "1.0.0"
    require_type: semver
```

### Detect properties without requirements

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  id: detect
  with:
    permit_missing: true

- run: |
    echo "Type: ${{ steps.detect.outputs.tag_type }}"
    echo "Signed: ${{ steps.detect.outputs.signing_type }}"
    echo "Dev: ${{ steps.detect.outputs.development_tag }}"
```

### Check private repository tag

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    tag_location: "my-org/private-repo/v1.0.0"
    require_type: semver
    token: ${{ secrets.GITHUB_TOKEN }}
```

### Increase API rate limits

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    tag_location: "owner/repo/v1.0.0"
    token: ${{ secrets.GITHUB_TOKEN }}
```

### Conditional logic based on tag type

```yaml
- uses: lfreleng-actions/tag-validate-action@v1
  id: tag-check

- name: "Production release"
  if: |
    steps.tag-check.outputs.tag_type == 'semver' &&
    steps.tag-check.outputs.development_tag == 'false'
  run: ./deploy-production.sh

- name: "Development release"
  if: steps.tag-check.outputs.development_tag == 'true'
  run: ./deploy-staging.sh
```

## Check Rules

### Type Checks

```text
require_type: semver + tag_type: semver  = ✅ Pass
require_type: semver + tag_type: calver  = ❌ Fail
require_type: calver + tag_type: calver  = ✅ Pass
require_type: calver + tag_type: semver  = ❌ Fail
require_type: none   + tag_type: any     = ✅ Pass
```

### Signature Checks

```text
require_signed: ambivalent + any signature    = ✅ Pass
require_signed: true       + unsigned         = ❌ Fail
require_signed: true       + verified ssh/gpg = ✅ Pass
require_signed: true       + unverified ssh   = ❌ Fail
require_signed: ssh        + verified ssh     = ✅ Pass
require_signed: ssh        + unverified ssh   = ❌ Fail
require_signed: ssh        + gpg/unsigned     = ❌ Fail
require_signed: gpg        + verified gpg     = ✅ Pass
require_signed: gpg        + ssh/unsigned     = ❌ Fail
require_signed: false      + unsigned         = ✅ Pass
require_signed: false      + ssh/gpg          = ❌ Fail
```

### Signing-Key Policy Checks

Applies when `require_signed` demands a signature and the tag carries one.
With no new policy inputs, no key, size or hash check is applied. The
`require_cnsa_compliance: true` preset checks:

```text
require_key_type: rsa,ecdsa-p384,ecdsa-p521
require_rsa_bits: 3072
require_hash: sha384,sha512
```

| Suite              | Signatures                      | Hash             |
| ------------------ | ------------------------------- | ---------------- |
| CNSA 2.0 (target)  | ML-DSA-87                       | SHA-384, SHA-512 |
| CNSA 1.0 (interim) | RSA >= 3072 bits, ECDSA P-384   | SHA-384          |

A non-empty individual input overrides the preset; `any` or `0`
turns that check off. A Secure Enclave key (for example, Secretive) is ECDSA
P-256 and fails the preset. The preset checks the CNSA 1.0 interim suite.
The `mldsa-44`, `mldsa-65` and `mldsa-87` names are reserved because key
extraction is not supported yet; listing one is accepted with a warning but
matches no signature. The policy does not apply when `require_signed` is
empty or `unsigned`, though signing-key facts are still reported.

An active policy requires a verified signature. SSH needs an allowed-signers
file (`.ssh-allowed-signers`, `gpg.ssh.allowedSignersFile` or
`~/.ssh/allowed_signers`), or `require_github` to verify against the account's
GitHub SSH signing keys; GPG needs the signer's public key (for example,
`trusted_gpg_keys`). Facts from an unverified signature are its claims, not
confirmed facts.

## Input Priority

```text
tag_location (highest priority)
    ↓
tag_string
    ↓
Git context (GITHUB_REF)
    ↓
No tag found → check permit_missing
```

## Valid Version Formats

### SemVer Examples

```text
✅ 1.0.0
✅ v2.3.1
✅ 0.1.0-alpha.1
✅ 1.0.0-beta+exp.sha.5114f85
❌ 1.0 (missing patch)
❌ 01.0.0 (leading zero)
```

### CalVer Examples

```text
✅ 2025.01.15
✅ 2025.02
✅ 24.04
✅ 25.1.0
✅ v2025.1.0-beta
❌ 2025 (missing month)
❌ 2025.13.01 (invalid month)
```

## Development Keywords

Detected as `development_tag: true`:

- `dev`, `pre`, `alpha`, `beta`, `rc`
- `snapshot`, `nightly`, `canary`, `preview`

Examples:

```text
v1.0.0-dev      → development_tag: true
2025.01-BETA.1  → development_tag: true
1.0.0-rc.1      → development_tag: true
v1.0.0          → development_tag: false
```

## Troubleshooting

### "Tag not found" on tag push

```yaml
# ❌ Missing fetch-depth
- uses: actions/checkout@v4
- uses: lfreleng-actions/tag-validate-action@v1

# ✅ Correct
- uses: actions/checkout@v4
  with:
    fetch-depth: 0
- uses: lfreleng-actions/tag-validate-action@v1
```

### Signature always "unsigned"

**Causes:**

1. Using `tag_string` (no signature check in string mode)
2. Not in git repository
3. Tag doesn't exist locally

**Solution:** Use tag push event or `tag_location`

### Remote tag rate limiting

```yaml
# Add GitHub token as input
- uses: lfreleng-actions/tag-validate-action@v1
  with:
    tag_location: "owner/repo/v1.0.0"
    token: ${{ secrets.GITHUB_TOKEN }}
```

## Error Messages

```text
❌ Invalid tag_location format
   → Use ORG/REPO/TAG format

❌ Tag type mismatch
   → require_type doesn't match detected type

❌ Tag was NOT signed
   → require_signed set but tag has no signature

❌ Tag has GPG signature
   → require_signed: ssh but tag is GPG-signed

❌ Tag signing key is ed25519; require_key_type allows rsa, ecdsa-p384, ...
   → Sign with an accepted key, or set require_key_type

❌ Remote tag not found
   → Tag doesn't exist at specified location

❌ No tag found
   → Not a tag push event and no inputs provided
```

## Migration from Old Actions

### From tag-validate-semantic-action

<!-- markdownlint-disable MD013 -->

```yaml
# Old
- uses: lfreleng-actions/tag-validate-semantic-action@v1
  with:
    string: ${{ github.ref_name }}
    exit_on_fail: 'true'

# New
- uses: lfreleng-actions/tag-validate-action@0000000000000000000000000000000000000000  # REPLACE: vX.Y.Z
  with:
    tag_string: ${{ github.ref_name }}
    require_type: semver
```

<!-- markdownlint-enable MD013 -->

### From tag-validate-calver-action

<!-- markdownlint-disable MD013 -->

```yaml
# Old
- uses: lfreleng-actions/tag-validate-calver-action@v1
  with:
    string: ${{ github.ref_name }}
    exit_on_fail: 'true'

# New
- uses: lfreleng-actions/tag-validate-action@0000000000000000000000000000000000000000  # REPLACE: vX.Y.Z
  with:
    tag_string: ${{ github.ref_name }}
    require_type: calver
```

<!-- markdownlint-enable MD013 -->

**Output changes:** `dev_version` → `development_tag`

See [Migration from Previous Actions](README.md#migration-from-previous-actions)
for the full input and output mappings and the differences in behaviour.

## Complete Example

```yaml
name: Tag Check
on:
  push:
    tags:
      - 'v*'
      - '[0-9]+.*'

jobs:
  check-and-release:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0

      - name: "Check tag"
        id: check
        uses: lfreleng-actions/tag-validate-action@v1
        with:
          require_type: semver
          require_signed: gpg

      - name: "Show outputs"
        run: |
          echo "Valid: ${{ steps.check.outputs.valid }}"
          echo "Type: ${{ steps.check.outputs.tag_type }}"
          echo "Signed: ${{ steps.check.outputs.signing_type }}"
          echo "Dev: ${{ steps.check.outputs.development_tag }}"
          echo "Prefix: ${{ steps.check.outputs.version_prefix }}"
          echo "Tag: ${{ steps.check.outputs.tag_name }}"

      - name: "Production release"
        if: steps.check.outputs.development_tag == 'false'
        run: |
          echo "Deploying production release..."
          ./scripts/release-production.sh

      - name: "Development release"
        if: steps.check.outputs.development_tag == 'true'
        run: |
          echo "Deploying to staging..."
          ./scripts/release-staging.sh
```

## Links

- [Full Documentation](README.md)
- [Implementation Guide](IMPLEMENTATION.md)
- [GitHub Repository](https://github.com/lfreleng-actions/tag-validate-action)
