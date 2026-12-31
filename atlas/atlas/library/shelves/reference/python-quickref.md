# Python 3 Standard Library Quick Reference

ATLAS ships with a zero-dependency Python 3.10+ standard library architecture so it can run directly from portable storage on Windows, macOS, and Linux.

## Core Modules
- `pathlib.Path`: Cross-platform filesystem paths. Always resolve and verify containment with `os.path.realpath` before writing.
- `sqlite3`: Embedded relational database with `FTS5` full-text search and `bm25()` ranking.
- `hashlib` & `hmac`: `SHA-256` content hashing and `HMAC-SHA256` message authentication for tamper-evident ledgers.
- `ast`: Static Python Abstract Syntax Tree inspection for deterministic code gates before execution.
- `json`: Structured serialization with `sort_keys=True` for canonical hash calculation.
- `subprocess`: Always pass argument lists (`shell=False`), explicit timeouts, and validated executable paths.
- `unittest`: Built-in test discovery (`python3 -m unittest discover -v`).

## Safe File Write Pattern
Write to a temporary sibling file, flush and `fsync`, then atomically swap with `os.replace(tmp_path, dest_path)`.

## SQLite FTS5 Pattern
```sql
CREATE VIRTUAL TABLE docs_fts USING fts5(path, shelf, body, tokenize='porter unicode61');
SELECT path, shelf, bm25(docs_fts) AS rank, snippet(docs_fts, 2, '[', ']', '...', 18)
FROM docs_fts WHERE docs_fts MATCH ? ORDER BY rank LIMIT 5;
```
