## Summary

<!-- What does this change and why? Link the issue if there is one. -->

## Testing

<!-- Exact commands you ran and their results, e.g. `cargo test` in cookie-jar/.
     "Not tested" is acceptable if stated honestly. -->

## Security checklist

- [ ] No real cookies, age keys/identities, auth tokens, passwords, or encrypted bundles in the diff, logs, or screenshots (dummy data only)
- [ ] Plaintext cookies are still never written to disk except via the explicit export/materialize paths
- [ ] Encryption still happens in the browser before transport; decryption stays on-demand/in-memory
- [ ] Docs/README updated if behaviour, commands, or install steps changed
