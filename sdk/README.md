# Python expression SDK v1

Create plugins/my_report/manifest.json and plugins/my_report/plugin.py inside the installation. Use a lowercase directory name with digits and underscores. The desktop reads installed manifests each time **Плагины** opens. Select a saved report first.

```json
{"api":1,"permission":"rows","title":"Review only"}
```

```python
[{"name":r["name"][:200], "info":r["status"]} for r in report["rows"] if r["status"]=="Review"]
```

The worker starts with Python -I -S, receives a JSON projection on stdin and returns a JSON array with at most 5,000 objects. Each object contains two strings, name and info, each up to 500 characters. The host checks a one-run approval against the SHA-256 of both files. Changes require new approval.

- summary grants kind, summary and count.
- rows adds rows with name, info and status.
- details also includes each row's detail.

API 1 accepts one expression. Use lists, dictionaries, indexing, slicing, comparisons, a conditional expression and up to two comprehension clauses. Functions are len, str, sorted, set and sum. Attribute access, imports, file operations and extra calls are unavailable. The limit is 250 syntax nodes, 16 KiB of source and eight seconds. Trust and review the code before installing. The separate process is not an operating-system sandbox. The bundled overview example counts selected observation types.

To test a plugin, run a synthetic timeline first. The resulting Plugin report links back to the original and records the permission, API version and digest. Project archives cannot install plugins.