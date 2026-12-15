# Fixed primary-source encoding evidence

Repository: jupyter-server/jupyter_server. Blob 5b83a5ff8e88d258822f825ebbbf06e41725cc7f; file jupyter_server/services/contents/fileio.py, 21629 bytes, SHA256 32415aef9bd4eed0c786106d87b4b73cf6310e554179878f26d8d03127373844.

The synchronous and asynchronous file-reading paths use Python base64.encodebytes, which inserts ASCII LF. The old client directly passed this string to b64decode(validate=True). The new fixture reproduces that protocol incompatibility with synthetic bytes. The original remote response body was not retained, so this does not retrospectively establish its exact format or the unique live root cause.

Relevant synchronous lines:

```python
            except UnicodeError as e:
                if format == "text":
                    raise HTTPError(
                        400,
                        "%s is not UTF-8 encoded" % os_path,
                        reason="bad format",
                    ) from e
        return (
            (encodebytes(bcontent).decode("ascii"), "base64", bcontent)
            if raw
            else (
                encodebytes(bcontent).decode("ascii"),
                "base64",
            )
        )
```

Relevant asynchronous lines:

```python
                    raise HTTPError(
                        400,
                        "%s is not UTF-8 encoded" % os_path,
                        reason="bad format",
                    ) from e
        return (
            (encodebytes(bcontent).decode("ascii"), "base64", bcontent)
            if raw
            else (encodebytes(bcontent).decode("ascii"), "base64")
        )

```
