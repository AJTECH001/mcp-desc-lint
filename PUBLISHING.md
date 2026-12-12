# Publishing checklist (for the maintainer)

Order matters: GitHub → PyPI → MCP Registry → GitHub Marketplace. The registry only stores metadata and
checks that the PyPI package exists and names your server.

## 0. Namespace
GitHub user `ajtech001` → registry name `io.github.ajtech001/mcp-desc-lint` (in `README.md`'s
`mcp-name:` marker, `server.json`, `pyproject.toml`). If `mcp-publisher publish` rejects the namespace,
match the case it reports (your GitHub login shows as `AJTECH001`).

## 1. GitHub
```bash
git init && git add . && git commit -m "mcp-desc-lint 0.1.0"
gh repo create mcp-desc-lint --public --source . --push
```
Check that the CI workflow goes green (unit tests + the three Action dogfood jobs).

## 2. PyPI
1. Create an account at pypi.org, turn on 2FA, create an API token.
2. Build and upload:
   ```bash
   python3 -m pip install build twine
   python3 -m build
   python3 -m twine upload dist/*
   ```
3. Check that `uvx mcp-desc-lint@0.1.0 --version` works from a clean shell.

The README is the PyPI description, so the `mcp-name:` marker goes up with it. That is how the registry
verifies you own the package.

## 3. Official MCP Registry
```bash
brew install mcp-publisher
mcp-publisher validate          # checks server.json
mcp-publisher login github      # browser device flow
mcp-publisher publish
curl "https://registry.modelcontextprotocol.io/v0.1/servers?search=mcp-desc-lint"
```
- `name` must start with `io.github.<your-username>/`.
- `description` max 100 chars (currently 76).
- The registry is in preview, and its schema changes. If `validate` complains about `packageArguments`
  or the `$schema` date, follow its message.

## 4. GitHub Marketplace (the Action)
1. `git tag -a v0.1.0 -m v0.1.0 && git tag -f v0 && git push --tags --force`
   (`v0` is the moving major tag people reference as `@v0`).
2. On GitHub: Releases → Draft a new release → v0.1.0 → tick "Publish this Action to the GitHub
   Marketplace" → accept the agreement → choose category "Security".

## 5. Every later release
Bump the version in `pyproject.toml`, `src/mcp_desc_lint/__init__.py` and both places in `server.json`, then
repeat steps 2–4.

## Launch post assets
- `PYTHONPATH=src python3 -m mcp_desc_lint audit-config`: a real-world demo (blur the key prefixes).
- `DEMO_MODE=poisoned PYTHONPATH=src python3 -m mcp_desc_lint scan --server-cmd "python3 examples/demo_server.py"`
- The Excalidraw diagrams 04/05/06 map one-to-one to the rule families.
