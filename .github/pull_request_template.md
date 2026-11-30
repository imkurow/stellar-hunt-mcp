## Change

## Checklist
- [ ] No credentials, real customer data, real hostnames/IPs/IDs in code, tests, fixtures or docs
- [ ] New data-lake queries go through `build_search` / `enforce_time_filter` (time bound, tenant lock, size cap)
- [ ] New output fields with PII are covered by `fields.yaml` `pii_fields` or masking tests
- [ ] Write tools (if any) are registered with `write=True`
- [ ] `uv run ruff check . && uv run pytest` passes
