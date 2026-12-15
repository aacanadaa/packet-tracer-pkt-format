## Summary

<!-- Briefly describe what this PR changes and why. -->

## Related Issues

<!-- e.g. Fixes #123 -->

## Checklist

- [ ] `python -m mypy --strict src/pkt_core` passes with 0 errors
- [ ] `ruff check src/pkt_core tests` passes with 0 errors
- [ ] `python -m pytest tests/ -p no:cacheprovider --cov=pkt_core` passes (>= 90% coverage)
- [ ] Documentation / `CHANGELOG.md` updated if user-facing behavior changed
