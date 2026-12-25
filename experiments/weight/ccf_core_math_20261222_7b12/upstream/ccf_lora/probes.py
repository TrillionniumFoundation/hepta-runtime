"""Probe formatting and tokenization helpers for Contrastive Covariance Filtering."""

from __future__ import annotations

import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, Union


class TokenizerLike(Protocol):
    """Minimal protocol satisfied by HuggingFace tokenizers (and lightweight test doubles)."""

    def __call__(self, text: str, **kwargs: Any) -> Any: ...


ChatMessages = Sequence[Mapping[str, Any]]
ProbeItem = Union[str, tuple[str, str], ChatMessages, "EncodedProbe"]


@dataclass(frozen=True)
class EncodedProbe:
    """A single tokenized probe sequence with an optional prompt-end decision index."""

    input_ids: list[int]
    decision_index: int | None = None


def _extract_ids(tokenized: Any) -> list[int]:
    if isinstance(tokenized, dict):
        ids = tokenized["input_ids"]
    elif hasattr(tokenized, "input_ids"):
        ids = tokenized.input_ids
    else:
        ids = tokenized
    if ids and isinstance(ids[0], list):
        ids = ids[0]
    return [int(t) for t in ids]


def encode_probe(
    item: ProbeItem,
    tokenizer: TokenizerLike | None = None,
    *,
    max_length: int = 8192,
    chat_template_kwargs: Mapping[str, Any] | None = None,
) -> EncodedProbe:
    """Convert a probe item into an ``EncodedProbe``.

    Supported inputs:
    - ``EncodedProbe``: passed through (truncated to ``max_length``).
    - ``str``: raw text sequence (no prompt/response boundary, ``decision_index=None``).
    - ``(prompt, response)`` tuple of strings: ``decision_index = len(prompt_ids) - 1``.
    - ``list[dict]`` chat messages (at least two turns ending with an assistant turn):
      formatted via ``tokenizer.apply_chat_template`` when available, with
      ``decision_index`` set to the final prompt token before the assistant response.
    """
    if isinstance(item, EncodedProbe):
        ids = list(item.input_ids[:max_length])
        dec = item.decision_index
        if dec is not None:
            dec = max(0, min(dec, len(ids) - 1))
        return EncodedProbe(input_ids=ids, decision_index=dec)

    if tokenizer is None:
        raise ValueError("A tokenizer is required unless probes are already EncodedProbe objects.")

    if isinstance(item, str):
        ids = _extract_ids(tokenizer(item, add_special_tokens=True))[:max_length]
        if not ids:
            raise ValueError("Encoded probe sequence is empty.")
        return EncodedProbe(input_ids=ids, decision_index=None)

    if (
        isinstance(item, tuple)
        and len(item) == 2
        and isinstance(item[0], str)
        and isinstance(item[1], str)
    ):
        prompt, response = item[0], item[1]
        p_ids = _extract_ids(tokenizer(prompt, add_special_tokens=True))
        r_ids = _extract_ids(tokenizer(response, add_special_tokens=False))
        full = (p_ids + r_ids)[:max_length]
        if not full:
            raise ValueError("Encoded (prompt, response) probe is empty.")
        dec = max(0, min(len(p_ids) - 1, len(full) - 1)) if p_ids else None
        return EncodedProbe(input_ids=full, decision_index=dec)

    if isinstance(item, Sequence) and item and isinstance(item[0], Mapping):
        apply_fn = getattr(tokenizer, "apply_chat_template", None)
        if apply_fn is None:
            raise ValueError(
                "Chat message probes require a tokenizer with an `apply_chat_template` method."
            )
        kwargs = dict(chat_template_kwargs or {})
        prompt_msgs = list(item[:-1])
        full_msgs = list(item)
        p_ids = _extract_ids(
            apply_fn(prompt_msgs, tokenize=True, add_generation_prompt=True, **kwargs)
        )
        full_ids = _extract_ids(
            apply_fn(full_msgs, tokenize=True, add_generation_prompt=False, **kwargs)
        )[:max_length]
        if not full_ids:
            raise ValueError("Encoded chat probe is empty.")
        dec = max(0, min(len(p_ids) - 1, len(full_ids) - 1)) if p_ids else None
        return EncodedProbe(input_ids=full_ids, decision_index=dec)

    raise TypeError(
        f"Unsupported probe item of type {type(item).__name__}. "
        "Expected str, (prompt, response), list[dict] messages, or EncodedProbe."
    )


def encode_probes(
    probes: Sequence[ProbeItem],
    tokenizer: TokenizerLike | None = None,
    *,
    max_length: int = 8192,
    chat_template_kwargs: Mapping[str, Any] | None = None,
) -> list[EncodedProbe]:
    """Encode a sequence of probe items."""
    if not probes:
        raise ValueError("Probe list must be non-empty.")
    return [
        encode_probe(
            item,
            tokenizer,
            max_length=max_length,
            chat_template_kwargs=chat_template_kwargs,
        )
        for item in probes
    ]


def load_probes_jsonl(path: str | Path, *, limit: int | None = None) -> list[ProbeItem]:
    """Load probes from a JSONL file.

    Recognized row schemas:
    - ``{"messages": [...]}`` -> chat messages
    - ``{"prompt": "...", "response": "..."}`` or ``{"prompt_text": "...", "response_text": "..."}`` -> pair
    - ``{"text": "..."}`` -> raw text
    """
    out: list[ProbeItem] = []
    with Path(path).open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            row = json.loads(line)
            if "messages" in row:
                out.append(row["messages"])
            elif "prompt" in row and "response" in row:
                out.append((str(row["prompt"]), str(row["response"])))
            elif "prompt_text" in row and "response_text" in row:
                out.append((str(row["prompt_text"]), str(row["response_text"])))
            elif "text" in row:
                out.append(str(row["text"]))
            else:
                raise ValueError(
                    f"Unrecognized JSONL probe row keys: {sorted(row.keys())}. "
                    "Expected `messages`, `prompt`/`response`, `prompt_text`/`response_text`, or `text`."
                )
            if limit is not None and len(out) >= limit:
                break
    return out


def load_no_robots_probes(
    n: int = 128,
    *,
    split: str = "train",
    dataset_name: str = "HuggingFaceH4/no_robots",
) -> list[list[dict[str, Any]]]:
    """Optional helper to load chat-formatted general probes from HuggingFaceH4/no_robots.

    Requires the optional ``datasets`` dependency (``pip install ccf-lora[datasets]``).
    """
    try:
        from datasets import load_dataset
    except ImportError as exc:
        raise ImportError(
            "Loading No-Robots requires `datasets`. Install with `pip install ccf-lora[datasets]`."
        ) from exc

    ds = load_dataset(dataset_name, split=split)
    out: list[list[dict[str, Any]]] = []
    for row in ds:
        msgs = row.get("messages")
        if isinstance(msgs, list) and len(msgs) >= 2 and msgs[-1].get("role") == "assistant":
            out.append(msgs)
            if len(out) >= n:
                break
    return out
