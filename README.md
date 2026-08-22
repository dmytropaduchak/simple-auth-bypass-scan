# simple-auth-bypass-scan

Warn when auth-bypass flags or dangerous allow patterns are added in a PR.

## Usage

```yaml
name: Simple Auth Bypass Scan
on:
  pull_request:

permissions:
  contents: read
  pull-requests: write

jobs:
  simple-auth-bypass-scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: dmytropaduchak/simple-auth-bypass-scan@v0.1.0
        with:
          github-token: ${{ secrets.GITHUB_TOKEN }}
```

## Develop

```bash
npm install && npm run build
```
